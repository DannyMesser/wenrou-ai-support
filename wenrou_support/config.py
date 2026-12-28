"""Thread-safe configuration loader/saver for WenRou AI Support Studio."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import threading
import time
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.tmp")
    blob = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(blob)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def mask_secret(val: str) -> str:
    s = str(val or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}...{s[-4:]}"


def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(str(a or "").encode("utf-8"), str(b or "").encode("utf-8"))


@dataclass
class WorkspacesConfig:
    source_repo_dir: str = ""
    release_repo_dir: str = ""
    installer_output_dir: str = ""
    python_executable: str = ""

    def resolved_python(self) -> str:
        raw = (self.python_executable or "").strip()
        if raw and Path(raw).is_file():
            return raw
        if raw:
            found = shutil.which(raw)
            if found:
                return found
        return sys.executable

    def resolved_installer_output_dir(self) -> Path:
        raw = (self.installer_output_dir or "").strip()
        if raw:
            return Path(raw).resolve()
        if self.source_repo_dir:
            return Path(self.source_repo_dir).resolve().parent
        return (PROJECT_ROOT / "data" / "artifacts").resolve()


@dataclass
class AIConfig:
    backend: str = "agy_cli"  # "agy_cli" | "openai_compat"
    model: str = "gemini-4-neon-medium"
    effort: str = "medium"
    timeout_s: int = 300
    max_steps_qa: int = 24
    max_steps_fix: int = 50
    openai_base_url: str = "http://127.0.0.1:8080/v1"
    openai_model: str = "qwen4-35b-a3b-ud-q4_k_xl"
    openai_api_key: str = ""


@dataclass
class SecurityConfig:
    user_access_code: str = ""
    admin_token: str = ""
    rate_limit_per_min: int = 20
    max_concurrent_jobs: int = 2
    allow_user_bugfix: bool = True
    redact_paths: bool = True


@dataclass
class PublishingConfig:
    auto_publish_after_verify: bool = False
    ai_review_before_auto_publish: bool = True
    emergency_stop: bool = False
    source_remote: str = "origin"
    source_branch: str = "main"
    source_repo_slug: str = ""
    release_remote: str = "origin"
    release_branch: str = "main"
    release_repo_slug: str = ""
    release_asset_prefix: str = "WenRouMaoXian"
    build_installer: bool = True
    upload_github_release: bool = True
    verify_timeout_s: int = 600
    notify_dsh_sessions_on_publish: bool = False
    dsh_sync_auto_detect: bool = True
    dsh_sync_session_ids: list[str] = field(default_factory=list)
    dsh_sync_cwd_keywords: list[str] = field(default_factory=lambda: ["温柔冒险2.0", "温柔冒险监视助手"])


@dataclass
class AppConfig:
    app_name: str = "温柔冒险 AI 助手与自动修 Bug 工作台"
    host: str = "0.0.0.0"
    port: int = 18960
    workspaces: WorkspacesConfig = field(default_factory=WorkspacesConfig)
    ai: AIConfig = field(default_factory=AIConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    publishing: PublishingConfig = field(default_factory=PublishingConfig)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AppConfig":
        src = data if isinstance(data, dict) else {}
        ws_raw = src.get("workspaces") if isinstance(src.get("workspaces"), dict) else {}
        ai_raw = src.get("ai") if isinstance(src.get("ai"), dict) else {}
        sec_raw = src.get("security") if isinstance(src.get("security"), dict) else {}
        pub_raw = src.get("publishing") if isinstance(src.get("publishing"), dict) else {}

        ws = WorkspacesConfig(
            source_repo_dir=str(ws_raw.get("source_repo_dir") or "").strip(),
            release_repo_dir=str(ws_raw.get("release_repo_dir") or "").strip(),
            installer_output_dir=str(ws_raw.get("installer_output_dir") or "").strip(),
            python_executable=str(ws_raw.get("python_executable") or "").strip(),
        )
        backend = str(ai_raw.get("backend") or "agy_cli").strip().lower()
        if backend not in ("agy_cli", "openai_compat"):
            backend = "agy_cli"
        ai = AIConfig(
            backend=backend,
            model=str(ai_raw.get("model") or "gemini-4-neon-medium").strip(),
            effort=str(ai_raw.get("effort") or "medium").strip().lower(),
            timeout_s=max(15, min(900, int(ai_raw.get("timeout_s", 300) or 300))),
            max_steps_qa=max(1, min(60, int(ai_raw.get("max_steps_qa", 24) or 24))),
            max_steps_fix=max(2, min(100, int(ai_raw.get("max_steps_fix", 50) or 50))),
            openai_base_url=str(ai_raw.get("openai_base_url") or "http://127.0.0.1:8080/v1").strip(),
            openai_model=str(ai_raw.get("openai_model") or "qwen4-35b-a3b-ud-q4_k_xl").strip(),
            openai_api_key=str(ai_raw.get("openai_api_key") or "").strip(),
        )
        sec = SecurityConfig(
            user_access_code=str(sec_raw.get("user_access_code") or "").strip(),
            admin_token=str(sec_raw.get("admin_token") or "").strip(),
            rate_limit_per_min=max(1, min(600, int(sec_raw.get("rate_limit_per_min", 20) or 20))),
            max_concurrent_jobs=max(1, min(8, int(sec_raw.get("max_concurrent_jobs", 2) or 2))),
            allow_user_bugfix=bool(sec_raw.get("allow_user_bugfix", True)),
            redact_paths=bool(sec_raw.get("redact_paths", True)),
        )
        def _parse_str_list(raw_val: Any, default_val: list[str]) -> list[str]:
            if raw_val is None:
                return list(default_val)
            if isinstance(raw_val, str):
                parts = [p.strip() for p in raw_val.replace("\n", ",").split(",")]
                return [p for p in parts if p]
            if isinstance(raw_val, list):
                return [str(p).strip() for p in raw_val if str(p).strip()]
            return list(default_val)

        pub = PublishingConfig(
            auto_publish_after_verify=bool(pub_raw.get("auto_publish_after_verify", False)),
            ai_review_before_auto_publish=bool(pub_raw.get("ai_review_before_auto_publish", True)),
            emergency_stop=bool(pub_raw.get("emergency_stop", False)),
            source_remote=str(pub_raw.get("source_remote") or "origin").strip(),
            source_branch=str(pub_raw.get("source_branch") or "main").strip(),
            source_repo_slug=str(pub_raw.get("source_repo_slug") or "").strip(),
            release_remote=str(pub_raw.get("release_remote") or "origin").strip(),
            release_branch=str(pub_raw.get("release_branch") or "main").strip(),
            release_repo_slug=str(pub_raw.get("release_repo_slug") or "").strip(),
            release_asset_prefix=str(pub_raw.get("release_asset_prefix") or "WenRouMaoXian").strip(),
            build_installer=bool(pub_raw.get("build_installer", True)),
            upload_github_release=bool(pub_raw.get("upload_github_release", True)),
            verify_timeout_s=max(60, min(1800, int(pub_raw.get("verify_timeout_s", 600) or 600))),
            notify_dsh_sessions_on_publish=bool(pub_raw.get("notify_dsh_sessions_on_publish", False)),
            dsh_sync_auto_detect=bool(pub_raw.get("dsh_sync_auto_detect", True)),
            dsh_sync_session_ids=_parse_str_list(pub_raw.get("dsh_sync_session_ids"), []),
            dsh_sync_cwd_keywords=_parse_str_list(
                pub_raw.get("dsh_sync_cwd_keywords"),
                ["温柔冒险2.0", "温柔冒险监视助手"],
            ),
        )
        return cls(
            app_name=str(src.get("app_name") or "温柔冒险 AI 助手与自动修 Bug 工作台").strip(),
            host=str(src.get("host") or "0.0.0.0").strip(),
            port=max(1024, min(65535, int(src.get("port", 18960) or 18960))),
            workspaces=ws,
            ai=ai,
            security=sec,
            publishing=pub,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ConfigManager:
    """Loads, validates, and atomically persists runtime configuration."""

    def __init__(self, config_path: Path | str, *, data_root: Path | str | None = None) -> None:
        self.config_path = Path(config_path).resolve()
        self.data_root = Path(data_root).resolve() if data_root else (PROJECT_ROOT / "data").resolve()
        self.worktrees_dir = (self.data_root.parent / "worktrees").resolve()
        self.db_path = (self.data_root / "support_studio.db").resolve()
        self.data_root.mkdir(parents=True, exist_ok=True)
        self.worktrees_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._config = self._load_or_init()

    def _load_or_init(self) -> AppConfig:
        raw: dict[str, Any] = {}
        if self.config_path.is_file():
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        cfg = AppConfig.from_dict(raw)
        mutated = False
        if not cfg.security.admin_token or cfg.security.admin_token == "CHANGE_ME_ADMIN_SECRET":
            cfg.security.admin_token = "wra_" + secrets.token_urlsafe(24)
            mutated = True
        if mutated or not self.config_path.is_file():
            _atomic_write_json(self.config_path, cfg.to_dict())
        return cfg

    def get(self) -> AppConfig:
        with self._lock:
            return AppConfig.from_dict(self._config.to_dict())

    def check_admin(self, token: str) -> bool:
        with self._lock:
            expected = self._config.security.admin_token
        return bool(expected) and constant_time_eq(token, expected)

    def check_user_access(self, code: str) -> bool:
        with self._lock:
            expected = self._config.security.user_access_code
        if not expected:
            return True
        return constant_time_eq(code, expected) or self.check_admin(code)

    def admin_token_fingerprint(self) -> str:
        with self._lock:
            tok = self._config.security.admin_token
        return hashlib.sha256(tok.encode("utf-8")).hexdigest()[:12]

    def update(self, patch: dict[str, Any]) -> AppConfig:
        if not isinstance(patch, dict):
            raise ValueError("patch must be a JSON object")
        with self._lock:
            merged = self._config.to_dict()
            for top_key in ("app_name",):
                if top_key in patch and isinstance(patch[top_key], str):
                    merged[top_key] = patch[top_key].strip() or merged[top_key]
            for section in ("ai", "security", "publishing"):
                if isinstance(patch.get(section), dict):
                    sec_patch = dict(patch[section])
                    # Preserve secrets if empty or masked
                    if section == "ai" and "openai_api_key" in sec_patch:
                        val = str(sec_patch["openai_api_key"] or "").strip()
                        if not val or val == mask_secret(merged["ai"].get("openai_api_key", "")):
                            sec_patch.pop("openai_api_key", None)
                    if section == "security" and "admin_token" in sec_patch:
                        val = str(sec_patch["admin_token"] or "").strip()
                        if not val or val == mask_secret(merged["security"].get("admin_token", "")):
                            sec_patch.pop("admin_token", None)
                    merged[section].update(sec_patch)
            cfg = AppConfig.from_dict(merged)
            self._config = cfg
            _atomic_write_json(self.config_path, cfg.to_dict())
            return AppConfig.from_dict(cfg.to_dict())

    def public_summary(self) -> dict[str, Any]:
        cfg = self.get()
        return {
            "app_name": cfg.app_name,
            "requires_access_code": bool(cfg.security.user_access_code),
            "allow_user_bugfix": cfg.security.allow_user_bugfix,
            "ai_backend": cfg.ai.backend,
            "ai_model": cfg.ai.model if cfg.ai.backend == "agy_cli" else cfg.ai.openai_model,
            "ai_effort": cfg.ai.effort,
            "auto_publish_after_verify": cfg.publishing.auto_publish_after_verify,
            "emergency_stop": cfg.publishing.emergency_stop,
            "sandbox_mode": "strict-wenrou-only-jail",
            "release_repo_slug": cfg.publishing.release_repo_slug,
        }

    def admin_view(self) -> dict[str, Any]:
        cfg = self.get()
        return {
            "app_name": cfg.app_name,
            "host": cfg.host,
            "port": cfg.port,
            "workspaces": {
                "source_configured": bool(cfg.workspaces.source_repo_dir and Path(cfg.workspaces.source_repo_dir).is_dir()),
                "release_configured": bool(cfg.workspaces.release_repo_dir and Path(cfg.workspaces.release_repo_dir).is_dir()),
                "source_name": Path(cfg.workspaces.source_repo_dir).name if cfg.workspaces.source_repo_dir else "",
                "release_name": Path(cfg.workspaces.release_repo_dir).name if cfg.workspaces.release_repo_dir else "",
            },
            "ai": {
                "backend": cfg.ai.backend,
                "model": cfg.ai.model,
                "effort": cfg.ai.effort,
                "timeout_s": cfg.ai.timeout_s,
                "max_steps_qa": cfg.ai.max_steps_qa,
                "max_steps_fix": cfg.ai.max_steps_fix,
                "openai_base_url": cfg.ai.openai_base_url,
                "openai_model": cfg.ai.openai_model,
                "openai_api_key_set": bool(cfg.ai.openai_api_key),
                "openai_api_key_masked": mask_secret(cfg.ai.openai_api_key),
            },
            "security": {
                "user_access_code_set": bool(cfg.security.user_access_code),
                "user_access_code": cfg.security.user_access_code,
                "admin_token_masked": mask_secret(cfg.security.admin_token),
                "rate_limit_per_min": cfg.security.rate_limit_per_min,
                "max_concurrent_jobs": cfg.security.max_concurrent_jobs,
                "allow_user_bugfix": cfg.security.allow_user_bugfix,
                "redact_paths": cfg.security.redact_paths,
            },
            "publishing": asdict(cfg.publishing),
        }
