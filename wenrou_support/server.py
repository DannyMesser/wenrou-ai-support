"""Pure-stdlib threaded HTTP + SSE server for WenRou AI Support Studio."""
from __future__ import annotations

from collections import defaultdict, deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import queue
import sys
import threading
import time
from typing import Any
import urllib.parse

from .agent import SupportAgentService
from .config import ConfigManager, PROJECT_ROOT
from .llm_backend import HardenedLLMClient, resolve_agy_executable
from .session_sync import DSHSessionSyncBridge, get_tunnel_status
from .store import SupportStore
import subprocess

_TERMINAL_TICKET_STATUSES = frozenset(
    {"answered", "verify_failed", "verified_pending_approval", "published", "rejected", "rolled_back", "failed"}
)
_STATIC_MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
}


class SlidingWindowRateLimiter:
    """Per-IP sliding 60-second request limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, limit_per_min: int) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= max(1, limit_per_min):
                return False
            dq.append(now)
            return True


def _sanitize_ticket_for_role(ticket: dict[str, Any], *, is_admin: bool) -> dict[str, Any]:
    out = dict(ticket)
    if not is_admin:
        # Never expose local host worktree filesystem paths to normal users
        out["worktree_path"] = "(isolated-sandbox)" if out.get("worktree_path") else ""
    return out


class SupportHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        cfg_mgr: ConfigManager,
        store: SupportStore,
        agent: SupportAgentService,
        web_dir: Path | None = None,
    ) -> None:
        self.cfg_mgr = cfg_mgr
        self.store = store
        self.agent = agent
        self.web_dir = (web_dir or (PROJECT_ROOT / "web")).resolve()
        self.rate_limiter = SlidingWindowRateLimiter()
        super().__init__(server_address, SupportRequestHandler)

    def handle_error(self, request: Any, client_address: Any) -> None:
        _, exc_val, _ = sys.exc_info()
        if isinstance(exc_val, (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)


class SupportRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: SupportHTTPServer

    def log_message(self, fmt: str, *args: Any) -> None:
        # Quiet default stderr spam; errors still surface via explicit handlers
        pass

    def _client_ip(self) -> str:
        fwd = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        return fwd or (self.client_address[0] if self.client_address else "127.0.0.1")

    def _access_code(self, qs: dict[str, list[str]] | None = None) -> str:
        hdr = (self.headers.get("X-Access-Code") or "").strip()
        if hdr:
            return hdr
        if qs and qs.get("access_code"):
            return str(qs["access_code"][0]).strip()
        return ""

    def _admin_token(self, qs: dict[str, list[str]] | None = None) -> str:
        hdr = (self.headers.get("X-Admin-Token") or "").strip()
        if hdr:
            return hdr
        auth = (self.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        if qs and qs.get("admin_token"):
            return str(qs["admin_token"][0]).strip()
        return ""

    def _is_admin(self, qs: dict[str, list[str]] | None = None) -> bool:
        return self.server.cfg_mgr.check_admin(self._admin_token(qs))

    def _require_user(self, qs: dict[str, list[str]] | None = None) -> bool:
        if self._is_admin(qs):
            return True
        if self.server.cfg_mgr.check_user_access(self._access_code(qs)):
            return True
        self._send_json({"ok": False, "error": "需要有效的访问码才能使用本服务", "code": "ACCESS_CODE_REQUIRED"}, 401)
        return False

    def _require_admin(self, qs: dict[str, list[str]] | None = None) -> bool:
        if self._is_admin(qs):
            return True
        self._send_json({"ok": False, "error": "仅管理员可执行此操作，请提供有效 Admin Token", "code": "ADMIN_REQUIRED"}, 403)
        return False

    def _read_json_body(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        if length <= 0:
            return {}
        if length > 8 * 1024 * 1024:
            raise ValueError("请求体过大")
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            raise ValueError("JSON 请求体必须为对象")
        return obj

    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        blob = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(blob)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(blob)

    def _serve_file(self, fpath: Path) -> None:
        resolved = fpath.resolve()
        if not resolved.is_relative_to(self.server.web_dir) or not resolved.is_file():
            self._send_json({"ok": False, "error": "Not Found"}, 404)
            return
        data = resolved.read_bytes()
        ctype = _STATIC_MIME.get(resolved.suffix.lower()) or mimetypes.guess_type(str(resolved))[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _handle_sse_ticket(self, ticket_id: str, qs: dict[str, list[str]]) -> None:
        if not self._require_user(qs):
            return
        ticket = self.server.store.get_ticket(ticket_id)
        if not ticket:
            self._send_json({"ok": False, "error": "工单不存在"}, 404)
            return

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        def _write_sse(ev_name: str, data: dict[str, Any]) -> bool:
            try:
                chunk = f"event: {ev_name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n".encode("utf-8")
                self.wfile.write(chunk)
                self.wfile.flush()
                return True
            except OSError:
                return False

        q = self.server.agent.broker.subscribe(ticket_id)
        try:
            last_id = 0
            for ev in self.server.store.get_events(ticket_id, after_id=0, limit=200):
                last_id = max(last_id, int(ev["id"]))
                if not _write_sse("step", ev):
                    return
            cur = self.server.store.get_ticket(ticket_id) or ticket
            if cur["status"] in _TERMINAL_TICKET_STATUSES:
                _write_sse("done", {"ticket": _sanitize_ticket_for_role(cur, is_admin=self._is_admin(qs))})
                return

            deadline = time.monotonic() + 3600.0
            while time.monotonic() < deadline:
                try:
                    ev = q.get(timeout=15.0)
                    if int(ev.get("id", 0)) > last_id:
                        last_id = int(ev["id"])
                        if not _write_sse("step", ev):
                            return
                    if ev.get("event_type") in ("done", "failed", "rejected", "rolled_back"):
                        latest = self.server.store.get_ticket(ticket_id) or cur
                        _write_sse("done", {"ticket": _sanitize_ticket_for_role(latest, is_admin=self._is_admin(qs))})
                        return
                except queue.Empty:
                    latest = self.server.store.get_ticket(ticket_id)
                    if latest and latest["status"] in _TERMINAL_TICKET_STATUSES:
                        _write_sse("done", {"ticket": _sanitize_ticket_for_role(latest, is_admin=self._is_admin(qs))})
                        return
                    try:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                    except OSError:
                        return
        finally:
            self.server.agent.broker.unsubscribe(ticket_id, q)

    @staticmethod
    def _read_repo_versions(cfg: Any) -> tuple[str, str, str]:
        src_ver = ""
        src_head = ""
        rel_ver = ""
        src_raw = (cfg.workspaces.source_repo_dir or "").strip()
        if src_raw and Path(src_raw).is_dir():
            sdir = Path(src_raw)
            vf = sdir / "VERSION.txt"
            if vf.is_file():
                try:
                    src_ver = vf.read_text(encoding="utf-8", errors="replace").strip()
                except OSError:
                    pass
            try:
                r = subprocess.run(
                    ["git", "log", "-n1", "--pretty=format:%h %s"],
                    cwd=str(sdir),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if sys.platform == "win32" else 0,
                )
                if r.returncode == 0:
                    src_head = (r.stdout or "").strip()[:140]
            except Exception:
                pass
        rel_raw = (cfg.workspaces.release_repo_dir or "").strip()
        if rel_raw and Path(rel_raw).is_dir():
            lf = Path(rel_raw) / "latest.json"
            if lf.is_file():
                try:
                    lj = json.loads(lf.read_text(encoding="utf-8"))
                    rel_ver = str(lj.get("version") or "").strip()
                except Exception:
                    pass
        return src_ver, src_head, rel_ver

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self._serve_file(self.server.web_dir / "index.html")
            return
        if path.startswith("/assets/"):
            rel = path[len("/assets/") :].strip("/")
            if ".." in rel or "/" in rel or "\\" in rel:
                self._send_json({"ok": False, "error": "Forbidden"}, 403)
                return
            self._serve_file(self.server.web_dir / rel)
            return

        if path == "/api/health":
            self._send_json({"ok": True, "status": "ok"})
            return

        if path == "/api/public/info":
            summary = self.server.cfg_mgr.public_summary()
            summary["stats"] = self.server.store.stats()
            summary["lockdown"] = HardenedLLMClient.verify_lockdown_payload()
            summary["agy_cli_ready"] = bool(resolve_agy_executable())
            self._send_json({"ok": True, **summary})
            return

        if path == "/api/sessions":
            if not self._require_user(qs):
                return
            self._send_json({"ok": True, "sessions": self.server.store.list_sessions(limit=60)})
            return

        if path.startswith("/api/sessions/") and path.endswith("/messages"):
            if not self._require_user(qs):
                return
            sid = path[len("/api/sessions/") : -len("/messages")].strip("/")
            sess = self.server.store.get_session(sid)
            if not sess:
                self._send_json({"ok": False, "error": "会话不存在"}, 404)
                return
            is_adm = self._is_admin(qs)
            tickets = [_sanitize_ticket_for_role(t, is_admin=is_adm) for t in self.server.store.list_tickets(session_id=sid, limit=30)]
            self._send_json({"ok": True, "session": sess, "messages": self.server.store.get_messages(sid, limit=120), "tickets": tickets})
            return

        if path == "/api/tickets":
            if not self._require_user(qs):
                return
            status = (qs.get("status") or [""])[0].strip() or None
            is_adm = self._is_admin(qs)
            tickets = [_sanitize_ticket_for_role(t, is_admin=is_adm) for t in self.server.store.list_tickets(status=status, limit=80)]
            self._send_json({"ok": True, "tickets": tickets})
            return

        if path.startswith("/api/tickets/") and path.endswith("/stream"):
            tid = path[len("/api/tickets/") : -len("/stream")].strip("/")
            self._handle_sse_ticket(tid, qs)
            return

        if path.startswith("/api/tickets/"):
            if not self._require_user(qs):
                return
            tid = path[len("/api/tickets/") :].strip("/")
            ticket = self.server.store.get_ticket(tid)
            if not ticket:
                self._send_json({"ok": False, "error": "工单不存在"}, 404)
                return
            events = self.server.store.get_events(tid, limit=300)
            self._send_json({"ok": True, "ticket": _sanitize_ticket_for_role(ticket, is_admin=self._is_admin(qs)), "events": events})
            return

        if path == "/api/admin/config":
            if not self._require_admin(qs):
                return
            cfg = self.server.cfg_mgr.get()
            self._send_json(
                {
                    "ok": True,
                    "config": self.server.cfg_mgr.admin_view(),
                    "stats": self.server.store.stats(),
                    "active_jobs": self.server.agent.active_job_ids(),
                    "agy_cli_ready": bool(resolve_agy_executable()),
                    "lockdown": HardenedLLMClient.verify_lockdown_payload(),
                    "tunnel": get_tunnel_status(
                        self.server.cfg_mgr.data_root,
                        port=cfg.port,
                        access_code=cfg.security.user_access_code,
                    ),
                }
            )
            return

        if path == "/api/admin/tunnel":
            if not self._require_admin(qs):
                return
            cfg = self.server.cfg_mgr.get()
            self._send_json(
                {
                    "ok": True,
                    **get_tunnel_status(
                        self.server.cfg_mgr.data_root,
                        port=cfg.port,
                        access_code=cfg.security.user_access_code,
                    ),
                }
            )
            return

        if path == "/api/admin/dsh-sessions":
            if not self._require_admin(qs):
                return
            cfg = self.server.cfg_mgr.get()
            bridge = DSHSessionSyncBridge(self.server.cfg_mgr.data_root)
            listed = bridge.list_active_sessions(
                cwd_keywords=list(cfg.publishing.dsh_sync_cwd_keywords or []),
                only_matched=False,
                limit=30,
            )
            src_ver, src_head, rel_ver = self._read_repo_versions(cfg)
            self._send_json(
                {
                    "ok": True,
                    "bridge_health": listed.get("health") or bridge.bridge_health(),
                    "sessions": listed.get("sessions") or [],
                    "matched_count": int(listed.get("matched_count") or 0),
                    "history": bridge.get_sync_history(limit=15),
                    "repo_state": {"source_version": src_ver, "source_head": src_head, "release_version": rel_ver},
                }
            )
            return

        self._send_json({"ok": False, "error": "Not Found"}, 404)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json({"ok": False, "error": f"无效的 JSON 请求体: {exc}"}, 400)
            return

        if path == "/api/auth/check":
            adm_tok = str(body.get("admin_token") or self._admin_token(qs)).strip()
            acc_code = str(body.get("access_code") or self._access_code(qs)).strip()
            if adm_tok and self.server.cfg_mgr.check_admin(adm_tok):
                self._send_json({"ok": True, "role": "admin"})
                return
            if self.server.cfg_mgr.check_user_access(acc_code):
                self._send_json({"ok": True, "role": "user"})
                return
            self._send_json({"ok": False, "error": "访问码或管理员口令无效"}, 401)
            return

        if path == "/api/sessions":
            if not self._require_user(qs):
                return
            title = str(body.get("title") or "新对话").strip()[:48] or "新对话"
            sess = self.server.store.create_session(title=title, client_tag=self._client_ip())
            self._send_json({"ok": True, "session": sess}, 201)
            return

        if path == "/api/chat":
            if not self._require_user(qs):
                return
            cfg = self.server.cfg_mgr.get()
            if not self._is_admin(qs):
                if not self.server.rate_limiter.allow(self._client_ip(), cfg.security.rate_limit_per_min):
                    self._send_json({"ok": False, "error": "请求过于频繁，请稍后再试"}, 429)
                    return
            try:
                res = self.server.agent.submit_chat(
                    session_id=str(body.get("session_id") or "").strip() or None,
                    message=str(body.get("message") or ""),
                    mode=str(body.get("mode") or "qa"),
                )
                res["ticket"] = _sanitize_ticket_for_role(res["ticket"], is_admin=self._is_admin(qs))
                self._send_json({"ok": True, **res}, 202)
            except PermissionError as exc:
                self._send_json({"ok": False, "error": str(exc)}, 403)
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
            return

        if path.startswith("/api/tickets/"):
            if not self._require_user(qs):
                return
            rest = path[len("/api/tickets/") :].strip("/")
            parts = rest.split("/")
            if len(parts) == 2 and parts[1] in ("cancel", "retry"):
                tid, action = parts[0], parts[1]
                try:
                    if action == "cancel":
                        tk = self.server.agent.cancel_ticket(tid)
                    else:
                        tk = self.server.agent.retry_ticket(tid)
                    self._send_json({"ok": True, "ticket": _sanitize_ticket_for_role(tk, is_admin=self._is_admin(qs))})
                except KeyError as exc:
                    self._send_json({"ok": False, "error": str(exc)}, 404)
                except Exception as exc:
                    self._send_json({"ok": False, "error": str(exc)}, 400)
                return

        # Admin-only mutating endpoints
        if path == "/api/admin/config":
            if not self._require_admin(qs):
                return
            try:
                self.server.cfg_mgr.update(body)
                self._send_json({"ok": True, "config": self.server.cfg_mgr.admin_view()})
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
            return

        if path == "/api/admin/test-llm":
            if not self._require_admin(qs):
                return
            cfg = self.server.cfg_mgr.get()
            res = self.server.agent.llm.ping(cfg.ai, timeout_s=min(60, cfg.ai.timeout_s))
            self._send_json({"ok": bool(res.get("ok")), **res}, 200 if res.get("ok") else 502)
            return

        if path == "/api/admin/dsh-sync/notify":
            if not self._require_admin(qs):
                return
            cfg = self.server.cfg_mgr.get()
            bridge = DSHSessionSyncBridge(self.server.cfg_mgr.data_root)
            req_sids = body.get("session_ids") if isinstance(body.get("session_ids"), list) else []
            targets, resolve_mode = bridge.resolve_target_session_ids(
                explicit_ids=[str(s).strip() for s in req_sids if str(s).strip()] or list(cfg.publishing.dsh_sync_session_ids or []),
                auto_detect=bool(body.get("auto_detect", cfg.publishing.dsh_sync_auto_detect)),
                cwd_keywords=list(cfg.publishing.dsh_sync_cwd_keywords or []),
                max_auto=int(body.get("max_auto") or 1),
            )
            if not targets:
                self._send_json({"ok": False, "error": f"未找到可投递的本地 DSH 会话（{resolve_mode}）"}, 404)
                return
            src_ver, src_head, rel_ver = self._read_repo_versions(cfg)
            custom_note = str(body.get("message") or "").strip()
            lines = [
                f"【wenrou-ai-support 网页端手动状态同步 · 当前源码 v{src_ver or '?'} / 公开版 v{rel_ver or '?'}】",
                f"- **私有源码仓最新提交**：`{src_head or '-'}`",
                "- **说明**：为避免本地开发会话与网页 AI 助手重复修复或版本号冲突，请后续修改/发版前先核对 `git log` 与 `VERSION.txt`。",
            ]
            if custom_note:
                lines.append(f"- **管理员附注**：{custom_note[:600]}")
            res = bridge.send_sync_notice(
                targets,
                "\n".join(lines),
                mode="queue",
                reason="manual_web_sync",
                meta={"source_version": src_ver, "release_version": rel_ver, "resolve_mode": resolve_mode},
            )
            self._send_json({"ok": bool(res.get("ok")), "sync_result": res}, 200 if res.get("ok") else 502)
            return

        if path.startswith("/api/admin/tickets/"):
            if not self._require_admin(qs):
                return
            rest = path[len("/api/admin/tickets/") :].strip("/")
            parts = rest.split("/")
            if len(parts) != 2:
                self._send_json({"ok": False, "error": "无效的工单操作路径"}, 404)
                return
            tid, action = parts[0], parts[1]
            try:
                if action == "verify":
                    res = self.server.agent.reverify_ticket(
                        tid,
                        auto_publish_if_enabled=bool(body.get("auto_publish", True)),
                    )
                    self._send_json({"ok": True, "verify_result": res})
                    return
                if action == "publish":
                    res = self.server.agent.publish_ticket(
                        tid,
                        bump_version=bool(body.get("bump_version", True)),
                        custom_version=str(body.get("custom_version") or ""),
                        publish_release=bool(body.get("publish_release", True)),
                        dry_run=bool(body.get("dry_run", False)),
                    )
                    self._send_json({"ok": True, "publish_result": res})
                    return
                if action == "reject":
                    res = self.server.agent.reject_ticket(tid, reason=str(body.get("reason") or ""))
                    self._send_json({"ok": True, "ticket": res})
                    return
                if action == "rollback":
                    res = self.server.agent.rollback_ticket(tid)
                    self._send_json({"ok": True, "rollback": res})
                    return
                self._send_json({"ok": False, "error": f"不支持的操作: {action}"}, 404)
            except KeyError as exc:
                self._send_json({"ok": False, "error": str(exc)}, 404)
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
            return

        self._send_json({"ok": False, "error": "Not Found"}, 404)


def create_server(
    cfg_mgr: ConfigManager,
    *,
    host: str | None = None,
    port: int | None = None,
    llm_client: HardenedLLMClient | None = None,
    web_dir: Path | None = None,
) -> SupportHTTPServer:
    cfg = cfg_mgr.get()
    store = SupportStore(cfg_mgr.db_path)
    agent = SupportAgentService(cfg_mgr, store, llm_client=llm_client)
    bind_host = host if host is not None else cfg.host
    bind_port = port if port is not None else cfg.port
    return SupportHTTPServer((bind_host, bind_port), cfg_mgr, store, agent, web_dir=web_dir)
