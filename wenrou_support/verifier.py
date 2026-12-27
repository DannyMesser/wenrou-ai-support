"""Deterministic 7-gate quality & security verifier for isolated WenRou worktrees."""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from typing import Any, Callable

from .security import OutputRedactor, WorkspaceJail, build_sanitized_env

_GATE_LINE_RE = re.compile(
    r"-->\s*\[(?P<label>[^\]]+)\]\s+(?P<status>PASS|FAIL)\s*\(rc=(?P<rc>-?\d+),\s*(?P<dt>[0-9.]+)s\)",
    re.IGNORECASE,
)


def parse_run_all_tests_output(output: str) -> list[dict[str, Any]]:
    """Parse structured per-gate pass/fail metrics emitted by WenRou's run_all_tests.py."""
    gates: list[dict[str, Any]] = []
    for m in _GATE_LINE_RE.finditer(output or ""):
        gates.append(
            {
                "name": m.group("label").strip(),
                "passed": m.group("status").upper() == "PASS",
                "returncode": int(m.group("rc")),
                "duration_s": float(m.group("dt")),
            }
        )
    return gates


def _popen_flags() -> int:
    if os.name == "nt":
        return getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    return 0


class ReleaseVerifier:
    """Runs security diff audit, syntax pre-check, and WenRou's full 7-gate suite."""

    def __init__(self, python_executable: str, *, timeout_s: int = 420) -> None:
        self.python_executable = python_executable
        self.timeout_s = max(30, int(timeout_s))

    def _syntax_precheck(
        self,
        worktree_dir: Path,
        changed_files: list[str],
        env: dict[str, str],
    ) -> tuple[bool, list[str]]:
        errors: list[str] = []
        node_bin = shutil.which("node")
        for rel in changed_files:
            fpath = worktree_dir / rel
            if not fpath.is_file():
                continue
            ext = fpath.suffix.lower()
            if ext == ".py":
                r = subprocess.run(
                    [self.python_executable, "-m", "py_compile", str(fpath)],
                    cwd=str(worktree_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    creationflags=_popen_flags(),
                )
                if r.returncode != 0:
                    errors.append(f"py_compile failed for {rel}: {(r.stderr or r.stdout).strip()[:300]}")
            elif ext in (".js", ".cjs", ".mjs") and node_bin:
                r = subprocess.run(
                    [node_bin, "--check", str(fpath)],
                    cwd=str(worktree_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    creationflags=_popen_flags(),
                )
                if r.returncode != 0:
                    errors.append(f"node --check failed for {rel}: {(r.stderr or r.stdout).strip()[:300]}")
        return (len(errors) == 0), errors

    def verify_worktree(
        self,
        worktree_dir: Path,
        jail: WorkspaceJail,
        *,
        diff_text: str,
        changed_files: list[str],
        redactor: OutputRedactor | None = None,
        on_event: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        emit = on_event or (lambda _t, _p: None)
        redact = redactor.redact if redactor else (lambda s: s)

        emit("verify_step", {"stage": "security_audit", "message": "正在执行差异安全红线与只读 DMA 审计..."})
        audit = jail.audit_diff(diff_text, changed_files)
        if not audit.get("ok", False):
            return {
                "ok": False,
                "security_ok": False,
                "security_audit": audit,
                "gates": [],
                "passed_gates": 0,
                "total_gates": 0,
                "returncode": -1,
                "duration_s": round(time.perf_counter() - t0, 2),
                "log_tail": redact("\n".join(audit.get("violations", []))),
                "summary": "安全红线审计未通过：" + "; ".join(audit.get("violations", [])[:3]),
            }

        if not changed_files:
            return {
                "ok": False,
                "security_ok": True,
                "security_audit": audit,
                "gates": [],
                "passed_gates": 0,
                "total_gates": 0,
                "returncode": -1,
                "duration_s": round(time.perf_counter() - t0, 2),
                "log_tail": "No files were modified in the worktree.",
                "summary": "沙箱工作区无任何代码修改，无需发布。",
            }

        env = build_sanitized_env({"WENROU_TEST_MODE": "1", "WENROU_SANDBOX_VERIFY": "1", "PYTHONDONTWRITEBYTECODE": "1"})

        emit("verify_step", {"stage": "syntax_check", "message": f"正在检查 {len(changed_files)} 个变更文件语法..."})
        syn_ok, syn_errs = self._syntax_precheck(worktree_dir, changed_files, env)
        if not syn_ok:
            return {
                "ok": False,
                "security_ok": True,
                "security_audit": audit,
                "gates": [{"name": "syntax-precheck", "passed": False, "returncode": 1, "duration_s": 0.1}],
                "passed_gates": 0,
                "total_gates": 1,
                "returncode": 1,
                "duration_s": round(time.perf_counter() - t0, 2),
                "log_tail": redact("\n".join(syn_errs)),
                "summary": "语法预检未通过：" + syn_errs[0][:160],
            }

        runner = worktree_dir / "run_all_tests.py"
        if runner.is_file():
            cmd = [self.python_executable, str(runner)]
            runner_label = "run_all_tests.py (7 大发布门禁)"
        else:
            cmd = [self.python_executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"]
            runner_label = "unittest discover (tests)"

        emit("verify_step", {"stage": "full_suite", "message": f"正在沙箱副本运行 {runner_label}..."})
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(worktree_dir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_s,
                creationflags=_popen_flags(),
            )
            combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
            rc = int(proc.returncode)
        except subprocess.TimeoutExpired as exc:
            out_s = str(exc.stdout or "") + "\n" + str(exc.stderr or "")
            return {
                "ok": False,
                "security_ok": True,
                "security_audit": audit,
                "gates": parse_run_all_tests_output(out_s),
                "passed_gates": 0,
                "total_gates": 0,
                "returncode": -2,
                "duration_s": round(time.perf_counter() - t0, 2),
                "log_tail": redact(out_s[-24000:]),
                "summary": f"核验超时（>{self.timeout_s}s）",
            }

        gates = parse_run_all_tests_output(combined)
        if not gates:
            gates = [
                {
                    "name": runner_label,
                    "passed": rc == 0,
                    "returncode": rc,
                    "duration_s": round(time.perf_counter() - t0, 2),
                }
            ]
        passed_gates = sum(1 for g in gates if g["passed"])
        total_gates = len(gates)
        ok = (rc == 0) and (passed_gates == total_gates) and total_gates > 0
        dt = round(time.perf_counter() - t0, 2)
        summary = (
            f"全部 {passed_gates}/{total_gates} 项质量门禁与安全红线通过（耗时 {dt:.1f}s）"
            if ok
            else f"门禁未全绿：{passed_gates}/{total_gates} 通过（rc={rc}，耗时 {dt:.1f}s）"
        )
        emit("verify_done", {"ok": ok, "passed_gates": passed_gates, "total_gates": total_gates, "summary": summary})
        return {
            "ok": ok,
            "security_ok": True,
            "security_audit": audit,
            "gates": gates,
            "passed_gates": passed_gates,
            "total_gates": total_gates,
            "returncode": rc,
            "duration_s": dt,
            "log_tail": redact(combined[-24000:]),
            "summary": summary,
        }
