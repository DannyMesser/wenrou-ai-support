"""Security primitives, workspace jail, diff auditor, redactor, and env sanitizer."""

from __future__ import annotations

import fnmatch
import os
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any

_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

_WIN_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


class SecurityViolation(PermissionError):
    """Raised when an operation violates workspace jail or security policy."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


AGY_DENY_ALL_TOOLS: tuple[str, ...] = (
    "read_file(*)",
    "write_file(*)",
    "edit_file(*)",
    "command(*)",
    "mcp(*)",
    "web(*)",
    "view_file(*)",
    "write_to_file(*)",
    "replace_file_content(*)",
    "multi_replace_file_content(*)",
    "sed_file(*)",
    "list_dir(*)",
    "find_by_name(*)",
    "grep_search(*)",
    "run_command(*)",
    "command_status(*)",
    "send_command_input(*)",
    "call_mcp_tool(*)",
    "read_resource(*)",
    "list_resources(*)",
    "search_web(*)",
    "read_url_content(*)",
    "open_browser_url(*)",
    "browser_subagent(*)",
    "browser_click_element(*)",
    "browser_drag_pixel_to_pixel(*)",
    "browser_get_dom(*)",
    "browser_get_network_request(*)",
    "browser_input(*)",
    "browser_list_network_requests(*)",
    "browser_mouse_down(*)",
    "browser_mouse_up(*)",
    "browser_move_mouse(*)",
    "browser_press_key(*)",
    "browser_refresh_page(*)",
    "browser_resize_window(*)",
    "browser_scroll(*)",
    "browser_scroll_dom(*)",
    "browser_select_option(*)",
    "capture_browser_console_logs(*)",
    "capture_browser_screenshot(*)",
    "click_browser_pixel(*)",
    "execute_browser_javascript(*)",
    "list_browser_pages(*)",
    "read_browser_page(*)",
    "invoke_subagent(*)",
    "define_subagent(*)",
    "manage_subagents(*)",
    "run_workflow(*)",
    "schedule(*)",
    "send_message(*)",
    "manage_inbox(*)",
    "manage_task(*)",
    "generate_image(*)",
    "notebook_edit(*)",
    "notebook_execution(*)",
    "delete_knowledge(*)",
    "search_marketplace(*)",
)


def build_agy_lockdown_settings() -> dict[str, Any]:
    """Return Antigravity CLI --settings payload that denies all native tools."""
    return {
        "enableTerminalSandbox": True,
        "toolPermission": "strict",
        "permissions": {
            "allow": [],
            "ask": [],
            "deny": list(AGY_DENY_ALL_TOOLS),
        },
    }


EDIT_ALLOWED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".cjs",
        ".mjs",
        ".html",
        ".htm",
        ".css",
        ".md",
        ".txt",
        ".json",
        ".bat",
        ".vbs",
        ".yaml",
        ".yml",
        ".ini",
        ".cfg",
    }
)

# Note: modules/window_controls.js remains editable; compiled modules/*.pyc
# files are blocked by SENSITIVE_FILE_PATTERNS and EDIT_ALLOWED_EXTENSIONS.
EDIT_FORBIDDEN_REL_PREFIXES: tuple[str, ...] = (
    ".git/",
    "authorization/",
    "dev_modules/license_guard.py",
    "hot_update.py",
    "installer/WenRouMaoXian.iss",
    "REPO_SYNC.md",
    "native/",
)

SENSITIVE_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".pytest_cache",
        "__pycache__",
        "authorization",
        "node_modules",
        ".venv",
        "venv",
        "_backups",
    }
)

SENSITIVE_FILE_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.key",
    "*.pem",
    "*.p12",
    "*.pfx",
    "*.lic",
    "*.pyc",
    "*.pyo",
    "*.pyd",
    "*.exe",
    "*.dll",
    "*.so",
    "*.bin",
    "*.pt",
    "*.gguf",
    "*.zip",
    "*.7z",
    "*.rar",
    "*.db",
    "*.sqlite*",
    "*secret*",
    "*token*",
    "*credential*",
    "*issuer*",
    "*passwd*",
    "auto_ap_sp_config.json",
    "anti-macro-forensics.jsonl",
    "CONTEXT_HANDOFF.md",
    "REPO_SYNC.md",
)

_SENSITIVE_FILE_PATTERNS_LOWER: tuple[str, ...] = tuple(
    p.lower() for p in SENSITIVE_FILE_PATTERNS
)

_DIFF_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GitHub classic PAT", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("GitHub fine-grained PAT", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("API secret key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    (
        "Private key block",
        re.compile(r"BEGIN\s+(?:RSA|EC|OPENSSH|PRIVATE)(?:\s+PRIVATE)?\s+KEY"),
    ),
    ("License token", re.compile(r"WMLIC-[A-Za-z0-9_-]{8,}")),
    (
        "License serial",
        re.compile(r"WM-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}"),
    ),
)

_DMA_WRITE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("WriteProcessMemory", re.compile(r"\bWriteProcessMemory\b")),
    ("NtWriteVirtualMemory", re.compile(r"\bNtWriteVirtualMemory\b")),
    ("ZwWriteVirtualMemory", re.compile(r"\bZwWriteVirtualMemory\b")),
    ("VMMDLL_MemWrite", re.compile(r"\bVMMDLL_MemWrite\b")),
    ("mem_write(", re.compile(r"\bmem_write\s*\(")),
)

_HARDCODED_WIN_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:[Cc]:(?:\\{1,2}|/)[Uu]sers(?:\\{1,2}|/)|[D-Gd-g]:\\{1,2})"
)


def _matches_forbidden_edit_prefix(rel_posix: str) -> str | None:
    rel_lower = rel_posix.lower()
    for prefix in EDIT_FORBIDDEN_REL_PREFIXES:
        p_low = prefix.lower()
        if p_low.endswith("/"):
            if rel_lower.startswith(p_low) or rel_lower == p_low.rstrip("/"):
                return prefix
        elif rel_lower == p_low or rel_lower.startswith(p_low + "/"):
            return prefix
    return None


def _is_sensitive_dir_name(name: str) -> bool:
    low = name.lower()
    return low in SENSITIVE_DIR_NAMES or low.startswith("_backup")


class WorkspaceJail:
    """Thread-safe path containment, symlink guard, and diff policy auditor."""

    def __init__(
        self,
        source_root: Path | str,
        docs_root: Path | str | None = None,
    ) -> None:
        if not str(source_root).strip():
            raise ValueError("source_root must be a non-empty path")
        self._roots: dict[str, Path] = {
            "source": Path(source_root).resolve(strict=False),
        }
        if docs_root is not None and str(docs_root).strip():
            self._roots["docs"] = Path(docs_root).resolve(strict=False)
        self._readonly_scopes: frozenset[str] = frozenset({"docs"})

    @property
    def source_root(self) -> Path:
        return self._roots["source"]

    @property
    def docs_root(self) -> Path | None:
        return self._roots.get("docs")

    @staticmethod
    def _is_reparse_or_symlink(path: Path) -> bool:
        try:
            if path.is_symlink():
                return True
            st = os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError:
            return True
        if stat.S_ISLNK(st.st_mode):
            return True
        if os.name == "nt":
            attrs = getattr(st, "st_file_attributes", 0)
            if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                return True
        return False

    @staticmethod
    def normalize_rel_path(rel_path: str) -> str:
        if not isinstance(rel_path, str):
            raise SecurityViolation("INVALID_PATH", "Path must be a string")
        if "\x00" in rel_path or "\n" in rel_path or "\r" in rel_path:
            raise SecurityViolation(
                "INVALID_PATH",
                "Path contains forbidden NUL or newline characters",
            )
        raw = rel_path.strip()
        if not raw:
            raise SecurityViolation("INVALID_PATH", "Path must not be empty")
        if raw.startswith("\\\\"):
            raise SecurityViolation("UNC_PATH", f"UNC paths are forbidden: {rel_path!r}")
        if raw.startswith(("/", "\\")):
            raise SecurityViolation(
                "ABSOLUTE_PATH",
                f"Leading slash/backslash is forbidden: {rel_path!r}",
            )
        if ":" in raw:
            raise SecurityViolation(
                "DRIVE_PATH",
                f"Drive letters and colons are forbidden: {rel_path!r}",
            )
        normalized = raw.replace("\\", "/")
        parts: list[str] = []
        for segment in normalized.split("/"):
            if segment == "..":
                raise SecurityViolation(
                    "PATH_TRAVERSAL",
                    f"Parent traversal '..' is forbidden: {rel_path!r}",
                )
            if segment in ("", "."):
                continue
            if any(ord(ch) < 32 for ch in segment):
                raise SecurityViolation(
                    "INVALID_PATH",
                    f"Control characters are forbidden in path: {rel_path!r}",
                )
            if segment.endswith((" ", ".")):
                raise SecurityViolation(
                    "INVALID_PATH",
                    f"Trailing dot or space is forbidden in path segment: {segment!r}",
                )
            stem = segment.split(".", 1)[0].upper()
            if stem in _WIN_RESERVED_NAMES:
                raise SecurityViolation(
                    "INVALID_PATH",
                    f"Reserved Windows device name is forbidden: {segment!r}",
                )
            parts.append(segment)
        if not parts:
            raise SecurityViolation(
                "INVALID_PATH",
                f"Path resolves to an empty relative path: {rel_path!r}",
            )
        return "/".join(parts)

    @staticmethod
    def is_sensitive_relpath(rel_posix: str, *, for_write: bool = False) -> str | None:
        if not isinstance(rel_posix, str) or not rel_posix.strip():
            return "empty path"
        cleaned = rel_posix.replace("\\", "/").strip("/")
        raw_parts = cleaned.split("/")
        parts: list[str] = []
        for seg in raw_parts:
            if seg == "..":
                return "parent traversal segment '..'"
            if seg in ("", "."):
                continue
            parts.append(seg)
        if not parts:
            return "empty relative path"

        for part in parts:
            if _is_sensitive_dir_name(part):
                return f"sensitive directory segment: {part}"

        filename_lower = parts[-1].lower()
        for pat_orig, pat_low in zip(
            SENSITIVE_FILE_PATTERNS, _SENSITIVE_FILE_PATTERNS_LOWER, strict=True
        ):
            if fnmatch.fnmatchcase(filename_lower, pat_low):
                return f"matches sensitive file pattern: {pat_orig}"

        if for_write:
            norm_posix = "/".join(parts)
            forbidden_prefix = _matches_forbidden_edit_prefix(norm_posix)
            if forbidden_prefix is not None:
                return f"write forbidden for path/prefix: {forbidden_prefix}"
            suffix = PurePosixPath(parts[-1]).suffix.lower()
            if suffix not in EDIT_ALLOWED_EXTENSIONS:
                return f"file extension not allowed for write: {suffix or '<none>'}"

        return None

    def _get_root(self, scope: str, *, for_write: bool = False) -> Path:
        if scope not in self._roots:
            raise SecurityViolation("UNKNOWN_SCOPE", f"Unknown scope: {scope!r}")
        if for_write and scope in self._readonly_scopes:
            raise SecurityViolation(
                "READONLY_SCOPE",
                f"Scope {scope!r} is strictly read-only",
            )
        return self._roots[scope]

    def resolve_path(
        self,
        scope: str,
        rel_path: str,
        *,
        for_write: bool = False,
    ) -> Path:
        root = self._get_root(scope, for_write=for_write)
        rel_posix = self.normalize_rel_path(rel_path)

        read_reason = self.is_sensitive_relpath(rel_posix, for_write=False)
        if read_reason is not None:
            raise SecurityViolation("SENSITIVE_PATH", f"{rel_posix}: {read_reason}")

        if for_write:
            forbidden_prefix = _matches_forbidden_edit_prefix(rel_posix)
            if forbidden_prefix is not None:
                raise SecurityViolation(
                    "FORBIDDEN_WRITE_PATH",
                    f"{rel_posix}: write forbidden under {forbidden_prefix!r}",
                )
            suffix = PurePosixPath(rel_posix).suffix.lower()
            if suffix not in EDIT_ALLOWED_EXTENSIONS:
                raise SecurityViolation(
                    "DISALLOWED_EXTENSION",
                    f"{rel_posix}: extension {suffix or '<none>'!r} is not editable",
                )

        cur = root
        for part in rel_posix.split("/"):
            cur = cur / part
            if self._is_reparse_or_symlink(cur):
                raise SecurityViolation(
                    "SYMLINK_BLOCKED",
                    f"Symlink or reparse point blocked while traversing {rel_posix!r}",
                )

        resolved = cur.resolve(strict=False)
        if not resolved.is_relative_to(root):
            raise SecurityViolation(
                "JAIL_ESCAPE",
                f"Resolved path escapes {scope!r} jail: {rel_posix!r}",
            )
        return resolved

    def resolve_dir(self, scope: str, subdir: str = "") -> Path:
        root = self._get_root(scope, for_write=False)
        if subdir is None:
            return root
        if not isinstance(subdir, str):
            raise SecurityViolation("INVALID_PATH", "subdir must be a string")
        if "\x00" in subdir or "\n" in subdir or "\r" in subdir:
            raise SecurityViolation(
                "INVALID_PATH",
                "subdir contains forbidden NUL or newline characters",
            )
        stripped = subdir.strip()
        if stripped in ("", "."):
            return root

        rel_posix = self.normalize_rel_path(stripped)
        for part in rel_posix.split("/"):
            if _is_sensitive_dir_name(part):
                raise SecurityViolation(
                    "SENSITIVE_PATH",
                    f"Sensitive directory blocked: {rel_posix!r}",
                )

        cur = root
        for part in rel_posix.split("/"):
            cur = cur / part
            if self._is_reparse_or_symlink(cur):
                raise SecurityViolation(
                    "SYMLINK_BLOCKED",
                    f"Symlink or reparse point blocked in directory {rel_posix!r}",
                )

        resolved = cur.resolve(strict=False)
        if not resolved.is_relative_to(root):
            raise SecurityViolation(
                "JAIL_ESCAPE",
                f"Resolved directory escapes {scope!r} jail: {rel_posix!r}",
            )
        return resolved

    def iter_safe_files(
        self,
        scope: str,
        subdir: str = "",
        pattern: str = "*",
        max_files: int = 400,
    ) -> list[str]:
        start_dir = self.resolve_dir(scope, subdir)
        root = self._roots[scope]
        if max_files <= 0 or not start_dir.is_dir():
            return []

        pat_norm = (pattern or "*").replace("\\", "/").lower()
        results: list[str] = []

        for dirpath, dirnames, filenames in os.walk(
            start_dir, topdown=True, followlinks=False
        ):
            base = Path(dirpath)
            safe_dirs: list[str] = []
            for dname in sorted(dirnames):
                if _is_sensitive_dir_name(dname):
                    continue
                if self._is_reparse_or_symlink(base / dname):
                    continue
                safe_dirs.append(dname)
            dirnames[:] = safe_dirs

            for fname in sorted(filenames):
                fpath = base / fname
                if self._is_reparse_or_symlink(fpath):
                    continue
                try:
                    rel_posix = fpath.relative_to(root).as_posix()
                except ValueError:
                    continue
                if self.is_sensitive_relpath(rel_posix, for_write=False) is not None:
                    continue
                if pat_norm != "*":
                    if not (
                        fnmatch.fnmatchcase(fname.lower(), pat_norm)
                        or fnmatch.fnmatchcase(rel_posix.lower(), pat_norm)
                    ):
                        continue
                results.append(rel_posix)
                if len(results) >= max_files:
                    results.sort()
                    return results

        results.sort()
        return results

    def audit_diff(self, diff_text: str, changed_files: list[str]) -> dict[str, Any]:
        violations: list[str] = []
        warnings: list[str] = []
        checked_files: set[str] = set()

        def _audit_target_file(file_path: str) -> None:
            key = file_path.replace("\\", "/").strip()
            if not key or key in checked_files:
                return
            checked_files.add(key)
            try:
                self.resolve_path("source", file_path, for_write=True)
            except SecurityViolation as exc:
                violations.append(f"Blocked file '{file_path}': {exc}")

        for fpath in changed_files:
            _audit_target_file(fpath)

        current_file = (
            changed_files[0].replace("\\", "/").lstrip("./")
            if len(changed_files) == 1
            else ""
        )
        added_line_count = 0

        for line_no, raw_line in enumerate(diff_text.splitlines(), start=1):
            if raw_line.startswith("+++ "):
                header = raw_line[4:].split("\t", 1)[0].strip()
                if header == "/dev/null":
                    current_file = ""
                    continue
                if header.startswith("b/"):
                    header = header[2:]
                current_file = header.replace("\\", "/").lstrip("./")
                _audit_target_file(current_file)
                continue

            if not raw_line.startswith("+") or raw_line.startswith("+++"):
                continue

            added_line_count += 1
            added = raw_line[1:]
            stripped = added.lstrip()
            is_comment = stripped.startswith("#") or stripped.startswith("//")
            loc = f"{current_file or '<diff>'}:{line_no}"

            for label, secret_re in _DIFF_SECRET_PATTERNS:
                if secret_re.search(added):
                    violations.append(f"Secret pattern ({label}) detected at {loc}")

            is_test_file = current_file.lower().startswith("tests/")
            if not is_comment:
                for sym_name, dma_re in _DMA_WRITE_PATTERNS:
                    if dma_re.search(added):
                        if is_test_file:
                            warnings.append(
                                f"DMA write symbol '{sym_name}' referenced in test file at {loc}"
                            )
                        else:
                            violations.append(
                                f"Read-only DMA redline violation ({sym_name}) at {loc}"
                            )

                if _HARDCODED_WIN_PATH_RE.search(added):
                    violations.append(
                        f"Hardcoded Windows absolute path detected at {loc}"
                    )

        if added_line_count > 500:
            warnings.append(f"Large diff detected ({added_line_count} added lines)")

        return {
            "ok": len(violations) == 0,
            "violations": violations,
            "warnings": warnings,
        }


_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PEM_HEADER_RE = re.compile(
    r"-----BEGIN (?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PRIVATE)[A-Z0-9 ]*KEY-----"
)
_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (_PEM_BLOCK_RE, "[REDACTED_PRIVATE_KEY]"),
    (_PEM_HEADER_RE, "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"\bWMLIC-[A-Za-z0-9_-]{8,}\b"), "[REDACTED_LICENSE]"),
    (
        re.compile(r"\bWM-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}\b"),
        "[REDACTED_LICENSE]",
    ),
    (re.compile(r"\bwra_[A-Za-z0-9_-]{8,}\b"), "[REDACTED_TOKEN]"),
)

_GENERIC_WIN_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?<![A-Za-z0-9_])[A-Za-z]:\\{1,2}Users\\{1,2}[^\s\"'`<>]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?<![A-Za-z0-9_])[A-Za-z]:/Users/[^\s\"'`<>]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?<![A-Za-z0-9_])[D-Z]:\\{1,2}[^\s\"'`<>]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?<![A-Za-z0-9_])[D-Z]:/[^\s\"'`<>]+",
        re.IGNORECASE,
    ),
)

_ENV_FORBIDDEN_SUBSTRINGS: tuple[str, ...] = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "API_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH",
)

_ENV_FORBIDDEN_PREFIXES: tuple[str, ...] = (
    "AWS_",
    "AZURE_",
    "GCP_",
    "GOOGLE_CLOUD_",
    "HF_",
    "OPENAI_",
    "ANTHROPIC_",
    "DEEPSEEK_",
    "GEMINI_",
    "GH_",
    "GITHUB_",
)


class OutputRedactor:
    """Thread-safe redactor for secrets, tokens, license keys, and host paths."""

    def __init__(
        self,
        known_roots: list[Path | str] | None = None,
        *,
        enabled: bool = True,
    ) -> None:
        self.enabled = bool(enabled)
        variants: set[str] = set()
        for raw_root in known_roots or []:
            text_root = str(raw_root).strip()
            if not text_root:
                continue
            resolved = Path(text_root).resolve(strict=False)
            candidates = (
                text_root.rstrip("/\\"),
                str(resolved).rstrip("/\\"),
                resolved.as_posix().rstrip("/"),
                str(resolved).rstrip("/\\").replace("\\", "\\\\"),
            )
            for cand in candidates:
                if len(cand) >= 4:
                    variants.add(cand)

        ordered = sorted(variants, key=len, reverse=True)
        self._root_patterns: tuple[re.Pattern[str], ...] = tuple(
            re.compile(
                re.escape(v) + r"(?=$|[/\\\s\"'`<>:,;)\]}])",
                re.IGNORECASE,
            )
            for v in ordered
        )

    def redact(self, text: str) -> str:
        if not self.enabled or not text:
            return text

        out = text
        for pattern, replacement in _REDACT_PATTERNS:
            out = pattern.sub(replacement, out)

        for root_re in self._root_patterns:
            out = root_re.sub("[REDACTED_PATH]", out)

        for path_re in _GENERIC_WIN_PATH_PATTERNS:
            out = path_re.sub("[REDACTED_PATH]", out)

        return out


def build_sanitized_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Return a sanitized copy of os.environ stripped of secret/cloud/LLM variables."""
    sanitized: dict[str, str] = {}
    for key, value in os.environ.items():
        upper = key.upper()
        if any(sub in upper for sub in _ENV_FORBIDDEN_SUBSTRINGS):
            continue
        if any(upper.startswith(pref) for pref in _ENV_FORBIDDEN_PREFIXES):
            continue
        sanitized[key] = value

    sanitized["PYTHONUTF8"] = "1"
    sanitized["PYTHONIOENCODING"] = "utf-8"
    sanitized["GIT_TERMINAL_PROMPT"] = "0"
    sanitized["GIT_ASKPASS"] = "echo"

    if extra:
        for k, v in extra.items():
            sanitized[str(k)] = str(v)

    return sanitized


__all__ = [
    "AGY_DENY_ALL_TOOLS",
    "EDIT_ALLOWED_EXTENSIONS",
    "EDIT_FORBIDDEN_REL_PREFIXES",
    "OutputRedactor",
    "SENSITIVE_DIR_NAMES",
    "SENSITIVE_FILE_PATTERNS",
    "SecurityViolation",
    "WorkspaceJail",
    "build_agy_lockdown_settings",
    "build_sanitized_env",
]
