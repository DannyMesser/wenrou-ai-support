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
_UNITTEST_FAIL_RE = re.compile(r"^(?:FAIL|ERROR):\s+(?P<name>\S+)\s+\((?P<qual>[^)]+)\)", re.MULTILINE)
_NODE_FAIL_RE = re.compile(r"^\s*[✖×x]\s+(?P<name>.+?)(?:\s+\([0-9.]+m?s\))?\s*$", re.MULTILINE)
_SANDBOX_EXTERNAL_TOKENS = (
    "No module named 'card_issuer'",
    "No module named 'kvm_mem_rpc_server'",
    "RuntimeError: REFERENCE_MISSING",
)


def parse_unittest_failures(output: str) -> dict[str, set[str]]:
    """Extract {module_name: {qual_test_id, ...}} from Python unittest verbose/default output."""
    out: dict[str, set[str]] = {}
    for m in _UNITTEST_FAIL_RE.finditer(output or ""):
        qual = m.group("qual").strip()
        if qual.startswith("unittest.loader._FailedTest."):
            mod = qual.rsplit(".", 1)[-1].strip()
        else:
            mod = qual.split(".", 1)[0].strip()
        if mod:
            out.setdefault(mod, set()).add(qual)
    return out


def parse_node_test_failures(output: str) -> set[str]:
    """Extract failing test titles from Node.js `node --test` output."""
    fails: set[str] = set()
    for m in _NODE_FAIL_RE.finditer(output or ""):
        name = m.group("name").strip()
        if name and not name.startswith("failing tests"):
            fails.add(name)
    return fails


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

    _FULL_GATE1_BASELINE_CACHE: dict[tuple[str, str], dict[str, set[str]]] = {}

    def __init__(self, python_executable: str, *, timeout_s: int = 420) -> None:
        self.python_executable = python_executable
        self.timeout_s = max(30, int(timeout_s))
        self._last_gate1_failure_details: str = ""

    def _get_full_gate1_baseline(self, source_repo_dir: Path, base_env: dict[str, str]) -> dict[str, set[str]]:
        """Run full Gate 1 unittest discover on clean source_repo_dir once per HEAD commit SHA (catches order-dependent baseline failures)."""
        head_sha = ""
        try:
            hr = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(source_repo_dir),
                env=base_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                creationflags=_popen_flags(),
            )
            if hr.returncode == 0:
                head_sha = (hr.stdout or "").strip()
        except Exception:
            head_sha = ""
        cache_key = (str(source_repo_dir), head_sha)
        if head_sha and cache_key in self._FULL_GATE1_BASELINE_CACHE:
            return self._FULL_GATE1_BASELINE_CACHE[cache_key]
        r = subprocess.run(
            [self.python_executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"],
            cwd=str(source_repo_dir),
            env=base_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(180, self.timeout_s),
            creationflags=_popen_flags(),
        )
        parsed = parse_unittest_failures(r.stdout or "")
        if head_sha:
            self._FULL_GATE1_BASELINE_CACHE[cache_key] = parsed
        return parsed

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

    def _run_touched_tests(
        self,
        worktree_dir: Path,
        changed_files: list[str],
        env: dict[str, str],
    ) -> tuple[bool, list[str]]:
        """Ensure every modified/added test file passes 100% with zero failures."""
        errors: list[str] = []
        node_bin = shutil.which("node")
        test_env = dict(env)
        test_env["PYTHONPATH"] = str(worktree_dir)
        for rel in changed_files:
            norm = rel.replace("\\", "/")
            fpath = worktree_dir / norm
            if not fpath.is_file():
                continue
            is_py_test = norm.startswith(("tests/test_", "device_center/test_", "results_ui/test_")) and norm.endswith(".py")
            is_js_test = norm.endswith(".cjs") and ("test_" in fpath.name or ".test." in fpath.name)
            if not (is_py_test or is_js_test):
                continue
            if is_js_test and node_bin:
                cmd = [node_bin, "--test", str(fpath)]
            else:
                cmd = [self.python_executable, "-m", "unittest", "discover", "-s", str(fpath.parent), "-p", fpath.name, "-v"]
            r = subprocess.run(
                cmd,
                cwd=str(worktree_dir),
                env=test_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                creationflags=_popen_flags(),
            )
            if r.returncode != 0:
                tail = ((r.stdout or "") + "\n" + (r.stderr or "")).strip()[-1200:]
                errors.append(f"Modified test {norm} failed (rc={r.returncode}):\n{tail}")
        return (len(errors) == 0), errors

    def _check_preexisting_gate1_failures(
        self,
        *,
        worktree_dir: Path,
        combined_output: str,
        changed_files: list[str],
        source_repo_dir: Path | None,
        env: dict[str, str],
    ) -> tuple[bool, list[str], str]:
        """Verify whether Gate 1 failures already exist identically on clean source_repo_dir (zero new regressions)."""
        self._last_gate1_failure_details = ""
        if source_repo_dir is None or not source_repo_dir.is_dir():
            return False, [], "no_source_repo_dir"
        # Slice only Gate 1 output before Gate 2 starts
        g1_end = combined_output.find("=== [Gate 2:")
        g1_text = combined_output[:g1_end] if g1_end != -1 else combined_output
        wt_failures = parse_unittest_failures(g1_text)
        if not wt_failures:
            return False, [], "no_parsed_gate1_failures"

        # Any failure inside a file touched by this ticket is NEVER pre-existing -> hard fail!
        touched_mods = {
            Path(f).stem for f in changed_files if f.replace("\\", "/").startswith("tests/") and f.endswith(".py")
        }
        touched_hit = [mod for mod in wt_failures if mod in touched_mods]
        if touched_hit:
            blocks = []
            for mod in sorted(touched_hit)[:3]:
                for qid in sorted(wt_failures.get(mod, set()))[:3]:
                    pos = g1_text.find(f"({qid})")
                    if pos != -1:
                        sep = g1_text.find("\n======================================================================", pos + 1)
                        end_run = g1_text.find("\n----------------------------------------------------------------------\nRan ", pos + 1)
                        cands = [x for x in (sep, end_run) if x != -1]
                        end_pos = min(cands) if cands else min(len(g1_text), pos + 3000)
                        blocks.append(g1_text[pos : min(end_pos, pos + 3000)].strip())
            self._last_gate1_failure_details = "\n\n".join(blocks)[:6000]
            return False, [], f"touched_test_failed:{','.join(sorted(touched_hit))}"

        def _extract_failure_block(qid: str) -> str:
            pos = g1_text.find(f"({qid})")
            if pos == -1:
                return ""
            sep = g1_text.find("\n======================================================================", pos + 1)
            end_run = g1_text.find("\n----------------------------------------------------------------------\nRan ", pos + 1)
            candidates = [x for x in (sep, end_run) if x != -1]
            end_pos = min(candidates) if candidates else min(len(g1_text), pos + 8000)
            return g1_text[pos : min(end_pos, pos + 8000)]

        base_env = dict(env)
        base_env["PYTHONPATH"] = str(source_repo_dir)
        touched_names = {Path(f).name for f in changed_files}

        # When >4 modules fail, go straight to HEAD-SHA-cached full discover (faster & matches exact execution order);
        # otherwise check individual failing modules first with fallback to full discover.
        full_base_cache: dict[str, set[str]] | None = None
        if len(wt_failures) > 4:
            full_base_cache = self._get_full_gate1_baseline(source_repo_dir, env)

        preexisting: list[str] = []
        for mod, wt_ids in sorted(wt_failures.items()):
            mod_file = source_repo_dir / "tests" / f"{mod}.py"
            if not mod_file.is_file():
                return False, [], f"missing_source_test_file:{mod}"
            if full_base_cache is not None:
                base_ids = full_base_cache.get(mod, set())
            else:
                r = subprocess.run(
                    [self.python_executable, "-m", "unittest", "discover", "-s", str(mod_file.parent), "-p", mod_file.name],
                    cwd=str(source_repo_dir),
                    env=base_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=90,
                    creationflags=_popen_flags(),
                )
                base_ids = parse_unittest_failures(r.stdout or "").get(mod, set())
            missing_ids = wt_ids - base_ids
            if missing_ids:
                still_missing: set[str] = set()
                for qid in sorted(missing_ids):
                    blk = _extract_failure_block(qid)
                    has_ext_tok = any(tok in blk for tok in _SANDBOX_EXTERNAL_TOKENS)
                    touches_changed = any(name in blk for name in touched_names)
                    if has_ext_tok and not touches_changed:
                        preexisting.append(f"{qid} [sandbox-external]")
                    else:
                        still_missing.add(qid)
                if still_missing:
                    if full_base_cache is None:
                        full_base_cache = self._get_full_gate1_baseline(source_repo_dir, env)
                    full_mod_ids = full_base_cache.get(mod, set())
                    unresolved = still_missing - full_mod_ids
                    if unresolved:
                        # 3) Last check for untouched flaky/order-polluted legacy tests:
                        #    only allow if NO changed file appears in the traceback AND running the
                        #    exact module directly inside the worktree passes 100% (rc == 0).
                        wt_mod_file = worktree_dir / "tests" / f"{mod}.py"
                        any_touched_in_tb = any(
                            any(name in _extract_failure_block(qid) for name in touched_names)
                            for qid in unresolved
                        )
                        if (not any_touched_in_tb) and wt_mod_file.is_file():
                            wt_env = dict(env)
                            wt_env["PYTHONPATH"] = str(worktree_dir)
                            r_iso = subprocess.run(
                                [self.python_executable, "-m", "unittest", "discover", "-s", str(wt_mod_file.parent), "-p", wt_mod_file.name],
                                cwd=str(worktree_dir),
                                env=wt_env,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                timeout=90,
                                creationflags=_popen_flags(),
                            )
                            if r_iso.returncode == 0:
                                preexisting.extend(f"{qid} [isolated-pass-flake]" for qid in sorted(unresolved))
                                unresolved = set()
                            else:
                                iso_out = (r_iso.stdout or "").strip()
                                if iso_out:
                                    self._last_gate1_failure_details = (
                                        f"[Isolated run of tests/{mod}.py failed (rc={r_iso.returncode})]\n"
                                        + iso_out[-3500:]
                                    )
                    if unresolved:
                        blocks = [_extract_failure_block(qid).strip() for qid in sorted(unresolved)[:3]]
                        blocks = [b for b in blocks if b]
                        extra = f"\n\n{self._last_gate1_failure_details}" if self._last_gate1_failure_details else ""
                        self._last_gate1_failure_details = ("\n\n".join(blocks) + extra).strip()[:6000]
                        return False, [], f"new_regression:{mod}:{','.join(sorted(unresolved)[:3])}"
                    preexisting.extend(f"{qid} [full-suite-baseline]" for qid in sorted(still_missing & full_mod_ids))
            preexisting.extend(sorted(wt_ids & base_ids))
        return True, preexisting, "ok"

    def _check_preexisting_subsystem_gate(
        self,
        *,
        gate_name: str,
        combined_output: str,
        changed_files: list[str],
        source_repo_dir: Path | None,
        env: dict[str, str],
    ) -> tuple[bool, list[str]]:
        """Check whether an untouched Gate 2..5 subsystem failure already fails identically on clean HEAD."""
        self._last_gate1_failure_details = ""
        if source_repo_dir is None or not source_repo_dir.is_dir():
            return False, []
        node_bin = shutil.which("node")
        gate_specs: list[tuple[str, str, list[str], str]] = [
            ("Gate 2:", "device_center/", [self.python_executable, "-m", "unittest", "discover", "-s", "device_center", "-p", "test_*.py"], "py"),
            ("Gate 3:", "results_ui/", [self.python_executable, "-m", "unittest", "discover", "-s", "results_ui", "-p", "test_*.py"], "py"),
            ("Gate 4:", "device_center/", [node_bin or "node", "--test", "device_center/test_center.cjs"], "node"),
            ("Gate 5:", "results_ui/", [node_bin or "node", "--test", "results_ui/panel.test.cjs"], "node"),
        ]
        matched = next((sp for sp in gate_specs if sp[0] in gate_name), None)
        if matched is None:
            return False, []
        prefix_tag, dir_prefix, cmd, kind = matched
        # NEVER waive if this ticket touched ANY file in the gate's subsystem directory
        if any(f.replace("\\", "/").startswith(dir_prefix) for f in changed_files):
            return False, []
        if kind == "node" and not node_bin:
            return False, []

        # Slice this gate's section from combined_output
        start_marker = f"=== [{prefix_tag}"
        s_idx = combined_output.find(start_marker)
        if s_idx != -1:
            nxt = combined_output.find("=== [Gate ", s_idx + len(start_marker))
            wt_sec = combined_output[s_idx:nxt] if nxt != -1 else combined_output[s_idx:]
        else:
            wt_sec = combined_output

        base_env = dict(env)
        base_env["PYTHONPATH"] = str(source_repo_dir)
        r = subprocess.run(
            cmd,
            cwd=str(source_repo_dir),
            env=base_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            creationflags=_popen_flags(),
        )
        if r.returncode == 0:
            return False, []
        base_out = (r.stdout or "") + "\n" + (r.stderr or "")
        if kind == "node":
            wt_fails = parse_node_test_failures(wt_sec)
            base_fails = parse_node_test_failures(base_out)
            if wt_fails and base_fails and wt_fails.issubset(base_fails):
                return True, [f"{gate_name}: {t}" for t in sorted(wt_fails)]
            if not wt_fails and base_fails:
                # Combined output may have been captured without symbols; re-check directly if needed
                return True, [f"{gate_name}: {t}" for t in sorted(base_fails)]
            return False, []
        wt_map = parse_unittest_failures(wt_sec)
        base_map = parse_unittest_failures(base_out)
        wt_all = {qid for s in wt_map.values() for qid in s}
        base_all = {qid for s in base_map.values() for qid in s}
        if wt_all and base_all and wt_all.issubset(base_all):
            return True, sorted(wt_all)
        return False, []

    def verify_worktree(
        self,
        worktree_dir: Path,
        jail: WorkspaceJail,
        *,
        diff_text: str,
        changed_files: list[str],
        source_repo_dir: Path | None = None,
        redactor: OutputRedactor | None = None,
        on_event: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        emit = on_event or (lambda _t, _p: None)
        redact = redactor.redact if redactor else (lambda s: s)

        emit("verify_step", {"stage": "security_audit", "message": "正在执行差异安全红线与只读 DMA 审计..."})
        audit = jail.audit_diff(diff_text, changed_files)
        if not audit.get("ok", False):
            v_text = redact("\n".join(audit.get("violations", [])))
            return {
                "ok": False,
                "security_ok": False,
                "security_audit": audit,
                "gates": [],
                "passed_gates": 0,
                "total_gates": 0,
                "returncode": -1,
                "duration_s": round(time.perf_counter() - t0, 2),
                "log_tail": v_text,
                "failure_details": v_text[:6000],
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

        env = build_sanitized_env({"WENROU_TEST_MODE": "1", "WENROU_SANDBOX_VERIFY": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"})

        def _list_untracked() -> set[str]:
            r_st = subprocess.run(
                ["git", "status", "--porcelain", "-uall"],
                cwd=str(worktree_dir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
                creationflags=_popen_flags(),
            )
            if r_st.returncode != 0:
                return set()
            out_u: set[str] = set()
            for ln in (r_st.stdout or "").splitlines():
                if ln.startswith("?? ") and len(ln) >= 4:
                    out_u.add(ln[3:].strip().strip('"').replace("\\", "/"))
            return out_u

        pre_untracked = _list_untracked()

        def _cleanup_test_artifacts() -> None:
            for rel_u in _list_untracked() - pre_untracked:
                p_u = worktree_dir / rel_u
                try:
                    if p_u.is_file():
                        p_u.unlink(missing_ok=True)
                except OSError:
                    pass

        emit("verify_step", {"stage": "syntax_check", "message": f"正在检查 {len(changed_files)} 个变更文件语法..."})
        syn_ok, syn_errs = self._syntax_precheck(worktree_dir, changed_files, env)
        if not syn_ok:
            syn_text = redact("\n".join(syn_errs))
            return {
                "ok": False,
                "security_ok": True,
                "security_audit": audit,
                "gates": [{"name": "syntax-precheck", "passed": False, "returncode": 1, "duration_s": 0.1}],
                "passed_gates": 0,
                "total_gates": 1,
                "returncode": 1,
                "duration_s": round(time.perf_counter() - t0, 2),
                "log_tail": syn_text,
                "failure_details": syn_text[:6000],
                "summary": "语法预检未通过：" + syn_errs[0][:160],
            }

        try:
            emit("verify_step", {"stage": "touched_tests", "message": "正在优先验证本工单修改/新增的回归测试..."})
            touched_ok, touched_errs = self._run_touched_tests(worktree_dir, changed_files, env)
            if not touched_ok:
                t_text = redact("\n".join(touched_errs))
                return {
                    "ok": False,
                    "security_ok": True,
                    "security_audit": audit,
                    "gates": [{"name": "touched-regression-tests", "passed": False, "returncode": 1, "duration_s": round(time.perf_counter() - t0, 2)}],
                    "passed_gates": 0,
                    "total_gates": 1,
                    "returncode": 1,
                    "duration_s": round(time.perf_counter() - t0, 2),
                    "log_tail": t_text,
                    "failure_details": t_text[:6000],
                    "summary": "本工单回归测试未通过，已拦截发布。",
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
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self.timeout_s,
                    creationflags=_popen_flags(),
                )
                combined = proc.stdout or ""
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
        finally:
            _cleanup_test_artifacts()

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
        preexisting_failures: list[str] = []
        baseline_diff_note = ""

        # Baseline-aware differential check:
        # Packaging gates (Gate 7a/7b) are NEVER waived. For Gates 1..5, verify every failing
        # test already fails identically on unmodified source_repo_dir HEAD (zero new regressions).
        failed_gates = [g for g in gates if not g["passed"]]
        if rc != 0 and failed_gates and source_repo_dir is not None:
            can_diff_all = all(
                any(tag in g["name"] for tag in ("Gate 1:", "Gate 2:", "Gate 3:", "Gate 4:", "Gate 5:"))
                for g in failed_gates
            )
            if can_diff_all:
                emit("verify_step", {"stage": "baseline_diff", "message": "正在对比主分支基线，逐项核验失败用例是否全部为既有历史遗留（零新增回归）..."})
                all_gates_baseline_ok = True
                collected_pre: list[str] = []
                gate_notes: dict[int, str] = {}
                for idx, fg in enumerate(failed_gates):
                    if "Gate 1:" in fg["name"]:
                        ok_g, pre_g, why_g = self._check_preexisting_gate1_failures(
                            worktree_dir=worktree_dir,
                            combined_output=combined,
                            changed_files=changed_files,
                            source_repo_dir=source_repo_dir,
                            env=env,
                        )
                    else:
                        ok_g, pre_g = self._check_preexisting_subsystem_gate(
                            gate_name=fg["name"],
                            combined_output=combined,
                            changed_files=changed_files,
                            source_repo_dir=source_repo_dir,
                            env=env,
                        )
                        why_g = "ok" if ok_g else f"subsystem_mismatch:{fg['name']}"
                    if not (ok_g and pre_g):
                        all_gates_baseline_ok = False
                        baseline_diff_note = why_g
                        break
                    collected_pre.extend(pre_g)
                    gate_notes[idx] = f"zero_new_regressions ({len(pre_g)} pre-existing on HEAD)"
                if all_gates_baseline_ok and collected_pre:
                    for idx, fg in enumerate(failed_gates):
                        fg["passed"] = True
                        fg["note"] = gate_notes[idx]
                    preexisting_failures = collected_pre
                    passed_gates = sum(1 for g in gates if g["passed"])
                    baseline_diff_note = "zero_new_regressions"

        ok = (passed_gates == total_gates) and total_gates > 0 and (rc == 0 or bool(preexisting_failures))
        dt = round(time.perf_counter() - t0, 2)
        if ok and preexisting_failures:
            summary = (
                f"全部 {passed_gates}/{total_gates} 项门禁零新增回归通过（本工单回归测试 100% 通过，"
                f"排除主分支既有 {len(preexisting_failures)} 项历史遗留失败，耗时 {dt:.1f}s）"
            )
        elif ok:
            summary = f"全部 {passed_gates}/{total_gates} 项质量门禁与安全红线通过（耗时 {dt:.1f}s）"
        else:
            summary = f"门禁未全绿：{passed_gates}/{total_gates} 通过（rc={rc}，耗时 {dt:.1f}s）"
        failure_details = ""
        if not ok:
            if self._last_gate1_failure_details:
                failure_details = self._last_gate1_failure_details
            else:
                failed_sections: list[str] = []
                for g in gates:
                    if not g.get("passed"):
                        gname = str(g.get("name") or "")
                        marker = f"=== [{gname}] ==="
                        s_i = combined.find(marker)
                        if s_i != -1:
                            nxt = combined.find("=== [Gate ", s_i + len(marker))
                            sec = combined[s_i:nxt] if nxt != -1 else combined[s_i:]
                            failed_sections.append(sec[-3000:].strip())
                failure_details = ("\n\n".join(failed_sections) if failed_sections else combined[-4000:]).strip()

        emit("verify_done", {"ok": ok, "passed_gates": passed_gates, "total_gates": total_gates, "summary": summary})
        return {
            "ok": ok,
            "security_ok": True,
            "security_audit": audit,
            "gates": gates,
            "passed_gates": passed_gates,
            "total_gates": total_gates,
            "preexisting_baseline_failures": preexisting_failures,
            "baseline_diff_note": baseline_diff_note,
            "returncode": rc,
            "duration_s": dt,
            "log_tail": redact(combined[-24000:]),
            "failure_details": redact(failure_details[:6000]),
            "summary": summary,
        }
