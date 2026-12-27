"""Workspace-jailed tools, isolated Git worktree manager, and Pre-RAG context builder."""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any

from .security import OutputRedactor, SecurityViolation, WorkspaceJail, build_sanitized_env

_MAX_READ_LINES = 800
_MAX_READ_BYTES = 46080
_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_SEARCH_HITS = 120
_SAFE_TEST_RE = re.compile(
    r"^(?:tests/test_[A-Za-z0-9_]+\.py|device_center/test_[A-Za-z0-9_]+\.(?:py|cjs)|results_ui/(?:test_[A-Za-z0-9_]+\.py|panel\.test\.cjs))$"
)
_IGNORED_UNTRACKED_NAMES = frozenset({
    "auto_ap_sp_config.json",
    "auto_ap_sp_config.tmp",
    ".coverage",
    "coverage.xml",
})
_IGNORED_UNTRACKED_SUFFIXES = (".pyc", ".pyo", ".tmp", ".log")
_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_./-]{2,}|[\u4e00-\u9fff]{2,}")
_STOPWORDS = frozenset({
    "温柔冒险", "请问", "怎么", "为什么", "如何", "问题", "帮我", "一下", "可以", "这个", "那个",
    "修复", "帮忙", "看看", "出现", "报错", "失败", "无法", "不能", "没有", "需要", "什么",
})


def _popen_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0


def _run_git(args: list[str], cwd: Path, timeout_s: int = 45) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=build_sanitized_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        creationflags=_popen_flags(),
    )


class WorktreeManager:
    """Creates and cleans up isolated Git worktrees for bug-fix tickets."""

    def __init__(self, source_repo_dir: Path | str, worktrees_root: Path | str) -> None:
        self.source_repo_dir = Path(source_repo_dir).resolve()
        self.worktrees_root = Path(worktrees_root).resolve()
        self.worktrees_root.mkdir(parents=True, exist_ok=True)

    def create_worktree(self, ticket_id: str) -> tuple[Path, str, str]:
        safe_id = re.sub(r"[^A-Za-z0-9_-]", "", ticket_id)[:24] or "ticket"
        wt_dir = (self.worktrees_root / f"wt_{safe_id}").resolve()
        branch = f"wra/fix-{safe_id}"
        if wt_dir.exists():
            self.remove_worktree(wt_dir, branch)

        head_r = _run_git(["rev-parse", "HEAD"], self.source_repo_dir)
        if head_r.returncode != 0:
            raise RuntimeError(f"git rev-parse HEAD failed: {(head_r.stderr or head_r.stdout).strip()}")
        base_commit = (head_r.stdout or "").strip()

        _run_git(["branch", "-D", branch], self.source_repo_dir)
        add_r = _run_git(
            ["-c", "core.autocrlf=false", "worktree", "add", "-b", branch, str(wt_dir), base_commit],
            self.source_repo_dir,
            timeout_s=90,
        )
        if add_r.returncode != 0:
            raise RuntimeError(f"git worktree add failed: {(add_r.stderr or add_r.stdout).strip()[:400]}")
        self.sync_worktree_runtime_assets(wt_dir, self.source_repo_dir)
        return wt_dir, branch, base_commit

    @staticmethod
    def sync_worktree_runtime_assets(worktree_dir: Path | str, source_repo_dir: Path | str) -> None:
        """Mirror required gitignored test assets (e.g. ml_trajectory/checkpoints) and fix CRLF-pinned dirs."""
        wt = Path(worktree_dir).resolve()
        src = Path(source_repo_dir).resolve()
        if wt == src:
            return
        # Copy small gitignored model/test assets needed by full release gate tests
        for rel_asset_dir in ("ml_trajectory/checkpoints",):
            src_sub = src / rel_asset_dir
            wt_sub = wt / rel_asset_dir
            if src_sub.is_dir() and not wt_sub.exists():
                try:
                    shutil.copytree(src_sub, wt_sub)
                except OSError:
                    pass
        # Ensure LF-pinned UI directories (results_ui, device_center) match exact git blob hashes
        # IMPORTANT: pass -c core.autocrlf=false per-command (never mutate shared .git/config!)
        st = _run_git(["-c", "core.autocrlf=false", "status", "--porcelain"], wt)
        dirty_set = {
            ln[3:].strip().strip('"').replace("\\", "/")
            for ln in (st.stdout or "").splitlines()
            if len(ln) >= 4
        }
        for pinned_dir in ("results_ui", "device_center"):
            if not (wt / pinned_dir).is_dir():
                continue
            if any(p.startswith(pinned_dir + "/") for p in dirty_set):
                continue
            # Re-checkout pinned dir with core.autocrlf=false so SHA-256 hashes match exact LF blobs
            for f in (wt / pinned_dir).rglob("*"):
                if f.is_file() and f.suffix.lower() in (".html", ".js", ".cjs", ".css", ".json", ".md"):
                    try:
                        f.unlink()
                    except OSError:
                        pass
            _run_git(["-c", "core.autocrlf=false", "checkout", "HEAD", "--", pinned_dir], wt)

    def remove_worktree(self, worktree_dir: Path | str, branch_name: str = "") -> None:
        wt = Path(worktree_dir).resolve()
        try:
            _run_git(["worktree", "remove", "--force", str(wt)], self.source_repo_dir)
        except Exception:
            pass
        if wt.exists():
            shutil.rmtree(wt, ignore_errors=True)
        try:
            _run_git(["worktree", "prune"], self.source_repo_dir)
        except Exception:
            pass
        if branch_name:
            try:
                _run_git(["branch", "-D", branch_name], self.source_repo_dir)
            except Exception:
                pass

    @staticmethod
    def get_diff_and_files(worktree_dir: Path | str) -> tuple[str, list[str]]:
        wt = Path(worktree_dir).resolve()
        st = _run_git(["status", "--porcelain", "-uall"], wt)
        changed: list[str] = []
        untracked: list[str] = []
        for raw_line in (st.stdout or "").splitlines():
            if len(raw_line) < 4:
                continue
            code = raw_line[:2]
            rel = raw_line[3:].strip().strip('"').replace("\\", "/")
            if not rel or "__pycache__" in rel or ".pytest_cache" in rel:
                continue
            if " -> " in rel:
                rel = rel.split(" -> ", 1)[1].strip()
            if code == "??":
                base_name = Path(rel).name
                if base_name in _IGNORED_UNTRACKED_NAMES or base_name.lower().endswith(_IGNORED_UNTRACKED_SUFFIXES):
                    continue
                untracked.append(rel)
            changed.append(rel)

        changed = sorted(set(changed))
        diff_parts: list[str] = []
        tracked_diff = _run_git(["diff", "HEAD"], wt)
        if tracked_diff.stdout:
            diff_parts.append(tracked_diff.stdout)
        for rel in untracked:
            fpath = wt / rel
            if not fpath.is_file() or fpath.stat().st_size > _MAX_FILE_BYTES:
                continue
            try:
                lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            hdr = [
                f"diff --git a/{rel} b/{rel}",
                "new file mode 100644",
                "--- /dev/null",
                f"+++ b/{rel}",
                f"@@ -0,0 +1,{len(lines)} @@",
            ]
            hdr.extend(f"+{ln}" for ln in lines)
            diff_parts.append("\n".join(hdr) + "\n")
        return "\n".join(diff_parts).strip(), changed


class SandboxedToolkit:
    """Deterministic tool executor bound strictly inside WorkspaceJail."""

    def __init__(
        self,
        jail: WorkspaceJail,
        *,
        python_executable: str = "python",
        allow_write: bool = False,
        redactor: OutputRedactor | None = None,
    ) -> None:
        self.jail = jail
        self.python_executable = python_executable
        self.allow_write = allow_write
        self.redactor = redactor or OutputRedactor([], enabled=True)

    def _r(self, text: str) -> str:
        return self.redactor.redact(text)

    def tool_schemas_prompt(self) -> str:
        base = [
            '- list_files(scope="source"|"docs", subdir="", pattern="*", max_files=300): 列出温柔冒险工作区内受许可的相对文件路径。',
            '- search_code(scope="source"|"docs", query="关键词", subdir="", max_hits=60): 在温柔冒险源码或公开手册中安全检索关键词/正则。',
            '- read_file(scope="source"|"docs", rel_path="相对路径", start_line=1, end_line=400): 按行号读取受许可的文本文件（单次最多 800 行 / 46 KB，与本地对齐）。',
            '- git_log(limit=15): 查看温柔冒险最近 commit 摘要。',
        ]
        if self.allow_write:
            base.extend(
                [
                    '- edit_file(rel_path="相对路径", old_text="原精确片段", new_text="替换后片段", replace_all=false): 在隔离 Git Worktree 中精确修改源码/测试文件。',
                    '- create_file(rel_path="相对路径", content="完整文件内容", overwrite=false): 在隔离 Git Worktree 中新建测试或模块文件。',
                    '- git_diff(): 查看当前隔离工作区的已修改文件清单与 unified diff。',
                    '- run_targeted_test(test_file="tests/test_xxx.py"): 在隔离工作区运行单个单元测试文件（Python unittest 或 Node --test）。',
                ]
            )
        return "\n".join(base)

    def build_initial_context(self, user_prompt: str, *, mode: str = "qa") -> str:
        """Fast deterministic Pre-RAG over WenRou manuals & codebase before Turn 1."""
        keywords = []
        for tok in _TOKEN_RE.findall(user_prompt or ""):
            t = tok.strip()
            if len(t) >= 2 and t not in _STOPWORDS and t.lower() not in _STOPWORDS:
                if t not in keywords:
                    keywords.append(t)
        keywords = keywords[:10]

        sections: list[str] = []
        # 1. Docs manual snippets
        if "docs" in getattr(self.jail, "_roots", {}):
            doc_files = self.jail.iter_safe_files("docs", max_files=20)
            if doc_files:
                sections.append("[公开文档清单 docs]: " + ", ".join(doc_files))
            doc_hits: list[str] = []
            for fname in ("使用手册.md", "README.md", "CHANGELOG.md"):
                if fname not in doc_files:
                    continue
                try:
                    p = self.jail.resolve_path("docs", fname, for_write=False)
                    txt = p.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    continue
                blocks = re.split(r"\n(?=#{1,3}\s+)", txt)
                scored: list[tuple[int, str]] = []
                for blk in blocks:
                    score = sum(2 if kw.lower() in blk.lower() else 0 for kw in keywords)
                    if score > 0:
                        scored.append((score, blk.strip()[:1200]))
                scored.sort(key=lambda x: x[0], reverse=True)
                for _, blk in scored[:3]:
                    doc_hits.append(f"--- docs/{fname} ---\n{blk}")
            if doc_hits:
                sections.append("[手册高相关摘录]\n" + "\n\n".join(doc_hits)[:20000])

        # 2. Source repository overview & keyword hits
        src_files = self.jail.iter_safe_files("source", max_files=800)
        ver_str = ""
        try:
            vp = self.jail.resolve_path("source", "VERSION.txt", for_write=False)
            if vp.is_file():
                ver_str = vp.read_text(encoding="utf-8", errors="replace").strip()
        except Exception:
            pass
        top_dirs = sorted({f.split("/", 1)[0] for f in src_files if "/" in f})
        dev_py_files = [f[len("dev_modules/") :] for f in src_files if f.startswith("dev_modules/") and f.endswith(".py")]
        cp_files = [f[len("control_panel/") :] for f in src_files if f.startswith("control_panel/")]
        sections.append(
            f"[温柔冒险源码概览 source] 当前版本={ver_str or 'unknown'} | 顶级目录={', '.join(top_dirs[:20])} | 可见文本文件数={len(src_files)}\n"
            "架构提示：modules/*.pyc 为预编译字节码不可读，所有可排查与可修改的业务钩子与核心源码主要位于 dev_modules/、control_panel/、memsight_core/、ai_hub/、tests/，无需重复 list_files。\n"
            + (f"dev_modules/*.py ({len(dev_py_files)}): {', '.join(dev_py_files[:90])}\n" if dev_py_files else "")
            + (f"control_panel/* ({len(cp_files)}): {', '.join(cp_files[:40])}" if cp_files else "")
        )
        glog = self._git_log(limit=15)
        if glog.get("ok") and glog.get("commits"):
            sections.append("[最近 15 条源码提交]\n" + "\n".join(glog["commits"]))

        # Match filenames first
        matched_names = [f for f in src_files if any(kw.lower() in f.lower() for kw in keywords)][:40]
        if matched_names:
            sections.append("[文件名命中]: " + ", ".join(matched_names))

        # Quick code grep for top 6 keywords
        code_hits: list[str] = []
        for kw in keywords[:6]:
            res = self._search_code("source", kw, "", 12)
            for h in res.get("hits", []):
                code_hits.append(f"{h['file']}:{h['line']}: {h['text']}")
        if code_hits:
            sections.append("[源码快速预检命中]\n" + "\n".join(code_hits[:60])[:16000])

        return self._r("\n\n".join(sections))

    def dispatch(self, tool_name: str, args: dict[str, Any] | None) -> dict[str, Any]:
        params = args if isinstance(args, dict) else {}
        name = str(tool_name or "").strip()
        try:
            if name == "list_files":
                return self._list_files(
                    scope=str(params.get("scope") or "source"),
                    subdir=str(params.get("subdir") or ""),
                    pattern=str(params.get("pattern") or "*"),
                    max_files=int(params.get("max_files") or 120),
                )
            if name == "search_code":
                return self._search_code(
                    scope=str(params.get("scope") or "source"),
                    query=str(params.get("query") or ""),
                    subdir=str(params.get("subdir") or ""),
                    max_hits=int(params.get("max_hits") or 25),
                )
            if name == "read_file":
                return self._read_file(
                    scope=str(params.get("scope") or "source"),
                    rel_path=str(params.get("rel_path") or ""),
                    start_line=int(params.get("start_line") or 1),
                    end_line=int(params.get("end_line") or 160),
                )
            if name == "git_log":
                return self._git_log(limit=int(params.get("limit") or 10))
            if name in ("edit_file", "create_file", "git_diff", "run_targeted_test"):
                if not self.allow_write:
                    raise SecurityViolation("WRITE_DISABLED", "当前为只读问答模式，禁止修改文件或运行测试工具。")
                if name == "edit_file":
                    return self._edit_file(
                        rel_path=str(params.get("rel_path") or ""),
                        old_text=str(params.get("old_text") or ""),
                        new_text=str(params.get("new_text") or ""),
                        replace_all=bool(params.get("replace_all", False)),
                    )
                if name == "create_file":
                    return self._create_file(
                        rel_path=str(params.get("rel_path") or ""),
                        content=str(params.get("content") or ""),
                        overwrite=bool(params.get("overwrite", False)),
                    )
                if name == "git_diff":
                    return self._git_diff()
                if name == "run_targeted_test":
                    return self._run_targeted_test(test_file=str(params.get("test_file") or ""))
            return {"ok": False, "error": f"UNKNOWN_TOOL: {name}"}
        except SecurityViolation as exc:
            return {"ok": False, "error": f"SECURITY_DENIED ({exc.code}): {self._r(exc.detail)}"}
        except Exception as exc:
            return {"ok": False, "error": self._r(str(exc))}

    def _list_files(self, scope: str, subdir: str, pattern: str, max_files: int) -> dict[str, Any]:
        cap = max(1, min(1000, max_files))
        files = self.jail.iter_safe_files(scope, subdir=subdir, pattern=pattern, max_files=cap)
        return {"ok": True, "scope": scope, "count": len(files), "files": files}

    def _search_code(self, scope: str, query: str, subdir: str, max_hits: int) -> dict[str, Any]:
        q = (query or "").strip()
        if not q or len(q) > 200:
            return {"ok": False, "error": "query 必须为 1-200 字符非空字符串"}
        cap = max(1, min(_MAX_SEARCH_HITS, max_hits))
        q_low = q.lower()
        regex_obj: re.Pattern[str] | None = None
        if any(ch in q for ch in ("|", ".*", "\\.", "^", "$", "[", "(")):
            try:
                regex_obj = re.compile(q, re.IGNORECASE)
            except re.error:
                regex_obj = None
        hits: list[dict[str, Any]] = []
        candidate_files: list[str]
        if subdir:
            try:
                maybe_file = self.jail.resolve_path(scope, subdir, for_write=False)
                if maybe_file.is_file():
                    candidate_files = [self.jail.normalize_rel_path(subdir)]
                else:
                    candidate_files = self.jail.iter_safe_files(scope, subdir=subdir, max_files=1000)
            except SecurityViolation:
                candidate_files = self.jail.iter_safe_files(scope, subdir=subdir, max_files=1000)
        else:
            candidate_files = self.jail.iter_safe_files(scope, subdir="", max_files=1000)

        for rel in candidate_files:
            try:
                p = self.jail.resolve_path(scope, rel, for_write=False)
                if not p.is_file() or p.stat().st_size > _MAX_FILE_BYTES:
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            for idx, line in enumerate(text.splitlines(), 1):
                matched = bool(regex_obj.search(line)) if regex_obj is not None else (q_low in line.lower())
                if matched:
                    hits.append({"file": rel, "line": idx, "text": self._r(line.strip()[:320])})
                    if len(hits) >= cap:
                        return {"ok": True, "scope": scope, "query": q, "truncated": True, "hits": hits}
        return {"ok": True, "scope": scope, "query": q, "truncated": False, "hits": hits}

    def _read_file(self, scope: str, rel_path: str, start_line: int, end_line: int) -> dict[str, Any]:
        p = self.jail.resolve_path(scope, rel_path, for_write=False)
        if not p.is_file():
            return {"ok": False, "error": f"文件不存在: {rel_path}"}
        if p.stat().st_size > _MAX_FILE_BYTES * 2:
            return {"ok": False, "error": "文件体积过大，拒绝整文件读取"}
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        total = len(lines)
        s = max(1, int(start_line))
        e = min(total, max(s, int(end_line)), s + _MAX_READ_LINES - 1)
        numbered: list[str] = []
        used_bytes = 0
        actual_end = s - 1
        truncated_by_bytes = False
        for i in range(s, e + 1):
            row = f"{i}: {lines[i - 1]}"
            row_bytes = len(row.encode("utf-8")) + 1
            if numbered and used_bytes + row_bytes > _MAX_READ_BYTES:
                truncated_by_bytes = True
                break
            numbered.append(row)
            used_bytes += row_bytes
            actual_end = i
        return {
            "ok": True,
            "scope": scope,
            "rel_path": rel_path.replace("\\", "/"),
            "start_line": s,
            "end_line": max(s, actual_end),
            "total_lines": total,
            "truncated_by_bytes": truncated_by_bytes,
            "content": self._r("\n".join(numbered)),
        }

    def _git_log(self, limit: int) -> dict[str, Any]:
        root = self.jail.resolve_dir("source", "")
        n = max(1, min(30, limit))
        r = _run_git(["log", f"-n{n}", "--date=short", "--pretty=format:%h %ad %s"], root)
        if r.returncode != 0:
            return {"ok": False, "error": self._r((r.stderr or r.stdout)[:300])}
        return {"ok": True, "commits": self._r(r.stdout or "").splitlines()}

    def _edit_file(self, rel_path: str, old_text: str, new_text: str, replace_all: bool) -> dict[str, Any]:
        p = self.jail.resolve_path("source", rel_path, for_write=True)
        if not p.is_file():
            return {"ok": False, "error": f"目标文件不存在: {rel_path}"}
        if not old_text:
            return {"ok": False, "error": "old_text 不能为空"}
        raw_bytes = p.read_bytes()
        orig_nl = "\r\n" if b"\r\n" in raw_bytes else "\n"
        raw = raw_bytes.decode("utf-8").replace("\r\n", "\n")
        norm_old = old_text.replace("\r\n", "\n")
        norm_new = new_text.replace("\r\n", "\n")
        count = raw.count(norm_old)
        if count == 0:
            return {"ok": False, "error": "未在文件中找到完全匹配的 old_text，请先 read_file 核对精确文本。"}
        if count > 1 and not replace_all:
            return {"ok": False, "error": f"old_text 出现 {count} 次，请补充上下文使其唯一或传 replace_all=true。"}
        updated = raw.replace(norm_old, norm_new) if replace_all else raw.replace(norm_old, norm_new, 1)
        p.write_text(updated, encoding="utf-8", newline=orig_nl)
        return {"ok": True, "rel_path": rel_path.replace("\\", "/"), "replacements": count if replace_all else 1}

    def _create_file(self, rel_path: str, content: str, overwrite: bool) -> dict[str, Any]:
        p = self.jail.resolve_path("source", rel_path, for_write=True)
        if p.exists() and not overwrite:
            return {"ok": False, "error": f"文件已存在（如需覆盖请传 overwrite=true 或改用 edit_file）: {rel_path}"}
        if len(content.encode("utf-8")) > _MAX_FILE_BYTES:
            return {"ok": False, "error": "写入内容超过大小限制"}
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
        return {"ok": True, "rel_path": rel_path.replace("\\", "/"), "bytes": len(content.encode("utf-8"))}

    def _git_diff(self) -> dict[str, Any]:
        root = self.jail.resolve_dir("source", "")
        diff_text, changed = WorktreeManager.get_diff_and_files(root)
        return {
            "ok": True,
            "changed_files": changed,
            "diff": self._r(diff_text[:80000]),
            "truncated": len(diff_text) > 80000,
        }

    def _run_targeted_test(self, test_file: str) -> dict[str, Any]:
        norm = self.jail.normalize_rel_path(test_file)
        if not _SAFE_TEST_RE.match(norm):
            raise SecurityViolation("FORBIDDEN_TEST_TARGET", f"仅允许运行白名单测试文件，拒绝: {norm}")
        p = self.jail.resolve_path("source", norm, for_write=False)
        if not p.is_file():
            return {"ok": False, "error": f"测试文件不存在: {norm}"}
        root = self.jail.resolve_dir("source", "")
        env = build_sanitized_env(
            {
                "WENROU_TEST_MODE": "1",
                "WENROU_SANDBOX_VERIFY": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONPATH": str(root),
            }
        )
        if norm.endswith(".cjs"):
            node_bin = shutil.which("node")
            if not node_bin:
                return {"ok": False, "error": "本机未找到 node 可执行文件"}
            cmd = [node_bin, "--test", str(p)]
        else:
            start_dir = str(p.parent)
            cmd = [self.python_executable, "-m", "unittest", "discover", "-s", start_dir, "-p", p.name, "-v"]
        r = subprocess.run(
            cmd,
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
            creationflags=_popen_flags(),
        )
        out = ((r.stdout or "") + "\n" + (r.stderr or "")).strip()
        return {
            "ok": r.returncode == 0,
            "returncode": int(r.returncode),
            "test_file": norm,
            "output": self._r(out[-24000:]),
        }
