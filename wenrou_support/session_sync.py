"""Native DeepSeek Harness (DSH) cross-session sync & detached tunnel status helper.

Strictly admin/publisher-side only (never exposed to sandboxed AI agents or normal users).
Communicates with local loopback DSH session bridge (127.0.0.1:18789) using stdlib urllib.
"""
from __future__ import annotations

from datetime import datetime
import json
import os
from pathlib import Path
import subprocess
import time
from typing import Any
import urllib.error
import urllib.request
import uuid

from .config import AppConfig, _atomic_write_json

_DEFAULT_CWD_KEYWORDS = ("温柔冒险2.0", "温柔冒险监视助手")


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        r = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
        )
        return str(pid) in (r.stdout or "")
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _short_cwd(cwd: str) -> str:
    raw = str(cwd or "").strip()
    if not raw:
        return ""
    parts = [p for p in raw.replace("\\", "/").split("/") if p]
    return "/".join(parts[-2:]) if len(parts) >= 2 else raw


class DSHSessionSyncBridge:
    """Best-effort native broadcaster to active local DeepSeek Harness sessions."""

    def __init__(self, data_dir: Path | str, *, dsh_home: Path | str | None = None) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.history_path = self.data_dir / "sync_history.json"
        if dsh_home:
            self.dsh_home = Path(dsh_home).resolve()
        else:
            env_home = (os.environ.get("DSH_HOME") or "").strip()
            self.dsh_home = Path(env_home).resolve() if env_home else (Path.home() / ".dsh")
        self.state_path = self.dsh_home / "session-bridge.json"
        self.agy_sessions_path = self.dsh_home / "agy-link" / "sessions.json"

    def _load_state(self) -> dict[str, Any]:
        if not self.state_path.is_file():
            raise FileNotFoundError("DSH session-bridge.json 未找到（DeepSeek Harness 未运行或未启用桥接插件）")
        st = json.loads(self.state_path.read_text(encoding="utf-8"))
        if not st.get("host") or not st.get("port") or not st.get("token"):
            raise ValueError("DSH session-bridge.json 缺少 host/port/token 字段")
        return st

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None, timeout_s: int = 12) -> tuple[int, dict[str, Any]]:
        st = self._load_state()
        url = f"http://{st['host']}:{st['port']}{path}"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {st['token']}")
        if data is not None:
            req.add_header("Content-Type", "application/json; charset=utf-8")
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return int(resp.status), (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read(4096).decode("utf-8", errors="replace")
            try:
                return int(exc.code), json.loads(raw)
            except Exception:
                return int(exc.code), {"ok": False, "error": raw[:300]}

    def _load_agy_map(self) -> dict[str, dict[str, Any]]:
        mapping: dict[str, dict[str, Any]] = {}
        if not self.agy_sessions_path.is_file():
            return mapping
        try:
            raw = json.loads(self.agy_sessions_path.read_text(encoding="utf-8"))
        except Exception:
            return mapping
        for key, val in (raw.items() if isinstance(raw, dict) else []):
            if not isinstance(val, dict):
                continue
            sid = str(key).split(":", 1)[0]
            upd = int(val.get("updatedAt") or 0)
            prev = mapping.get(sid)
            if prev is None or upd >= int(prev.get("updatedAt") or 0):
                mapping[sid] = {
                    "conversationId": str(val.get("conversationId") or ""),
                    "model": str(val.get("model") or ""),
                    "lastMessageCount": int(val.get("lastMessageCount") or 0),
                    "updatedAt": upd,
                }
        return mapping

    def bridge_health(self) -> dict[str, Any]:
        try:
            st = self._load_state()
            code, body = self._request("GET", "/health", timeout_s=5)
            return {
                "available": bool(code == 200 and body.get("ok")),
                "host": str(st.get("host") or ""),
                "port": int(st.get("port") or 0),
                "active_session_count": int(body.get("activeSessionCount") or 0),
                "error": "" if (code == 200 and body.get("ok")) else str(body.get("error") or f"HTTP {code}"),
            }
        except Exception as exc:
            return {"available": False, "host": "", "port": 0, "active_session_count": 0, "error": str(exc)[:240]}

    def list_active_sessions(
        self,
        *,
        cwd_keywords: list[str] | None = None,
        only_matched: bool = False,
        limit: int = 25,
    ) -> dict[str, Any]:
        health = self.bridge_health()
        if not health["available"]:
            return {"ok": False, "health": health, "sessions": [], "matched_count": 0}
        try:
            code, body = self._request("GET", "/sessions", timeout_s=8)
            if code != 200 or not body.get("ok"):
                return {"ok": False, "health": health, "sessions": [], "matched_count": 0, "error": str(body.get("error") or f"HTTP {code}")}
        except Exception as exc:
            return {"ok": False, "health": health, "sessions": [], "matched_count": 0, "error": str(exc)[:240]}

        kws = [k.strip().lower() for k in (cwd_keywords or list(_DEFAULT_CWD_KEYWORDS)) if k and k.strip()]
        agy_map = self._load_agy_map()
        items: list[dict[str, Any]] = []
        for s in body.get("sessions") or []:
            if not isinstance(s, dict):
                continue
            sid = str(s.get("id") or "").strip()
            if not sid:
                continue
            cwd = str(s.get("cwd") or "")
            cwd_low = cwd.lower()
            matched = any(k in cwd_low for k in kws) if kws else True
            if only_matched and not matched:
                continue
            meta = agy_map.get(sid) or {}
            upd_ms = int(meta.get("updatedAt") or 0)
            items.append(
                {
                    "id": sid,
                    "has_live_agent": bool(s.get("hasLiveAgent")),
                    "seq": int(s.get("seq") or 0),
                    "cwd_short": _short_cwd(cwd),
                    "matched_wenrou": matched,
                    "model": str(meta.get("model") or ""),
                    "last_message_count": int(meta.get("lastMessageCount") or 0),
                    "updated_at_ms": upd_ms,
                }
            )

        items.sort(key=lambda x: (1 if x["matched_wenrou"] else 0, x["updated_at_ms"], x["seq"]), reverse=True)
        matched_cnt = sum(1 for x in items if x["matched_wenrou"])
        return {"ok": True, "health": health, "sessions": items[: max(1, min(100, limit))], "matched_count": matched_cnt}

    def resolve_target_session_ids(
        self,
        *,
        explicit_ids: list[str] | None = None,
        auto_detect: bool = True,
        cwd_keywords: list[str] | None = None,
        max_auto: int = 1,
    ) -> tuple[list[str], str]:
        cleaned = [s.strip() for s in (explicit_ids or []) if s and s.strip()]
        if cleaned:
            return list(dict.fromkeys(cleaned)), "explicit"
        if not auto_detect:
            return [], "disabled"
        listed = self.list_active_sessions(cwd_keywords=cwd_keywords, only_matched=True, limit=30)
        if not listed.get("ok"):
            return [], str(listed.get("error") or listed.get("health", {}).get("error") or "bridge_unavailable")
        live = [s for s in listed.get("sessions", []) if s.get("has_live_agent") and s.get("updated_at_ms", 0) > 0]
        if not live:
            live = [s for s in listed.get("sessions", []) if s.get("has_live_agent")]
        chosen = [s["id"] for s in live[: max(1, min(5, max_auto))]]
        return chosen, ("auto_detected" if chosen else "no_matching_active_session")

    def get_sync_history(self, limit: int = 20) -> list[dict[str, Any]]:
        if not self.history_path.is_file():
            return []
        try:
            data = json.loads(self.history_path.read_text(encoding="utf-8"))
            rows = data.get("events") if isinstance(data, dict) else []
            return list(rows[: max(1, min(50, limit))]) if isinstance(rows, list) else []
        except Exception:
            return []

    def _record_history(self, entry: dict[str, Any]) -> None:
        prev = self.get_sync_history(limit=49)
        _atomic_write_json(self.history_path, {"events": [entry, *prev[:49]]})

    def send_sync_notice(
        self,
        session_ids: list[str],
        text: str,
        *,
        mode: str = "queue",
        reason: str = "publish",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body_text = str(text or "").strip()
        targets = [s.strip() for s in session_ids if s and s.strip()]
        now_iso = datetime.now().astimezone().isoformat(timespec="seconds")
        if not targets:
            res = {"ok": False, "sent": [], "failed": [], "skipped_reason": "无目标本地会话", "timestamp": now_iso}
            return res
        if not body_text:
            return {"ok": False, "sent": [], "failed": [], "skipped_reason": "通知文本为空", "timestamp": now_iso}

        sent: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        for sid in targets:
            req_id = f"wra-sync-{uuid.uuid4().hex[:10]}"
            payload = {"sessionId": sid, "mode": "steer" if mode == "steer" else "queue", "text": body_text, "requestId": req_id}
            try:
                code, resp = self._request("POST", "/prompt", payload, timeout_s=12)
                if code == 200 and resp.get("ok"):
                    sent.append({"session_id": sid, "request_id": str(resp.get("requestId") or req_id)})
                else:
                    failed.append({"session_id": sid, "error": str(resp.get("error") or f"HTTP {code}")[:200]})
            except Exception as exc:
                failed.append({"session_id": sid, "error": str(exc)[:200]})

        record = {
            "timestamp": now_iso,
            "reason": reason,
            "ok": bool(sent) and not failed,
            "sent": sent,
            "failed": failed,
            "meta": dict(meta or {}),
            "preview": body_text[:220],
        }
        try:
            self._record_history(record)
        except Exception:
            pass
        return record

    def broadcast_publish_result(
        self,
        cfg: AppConfig,
        pub_result: dict[str, Any],
        *,
        title: str = "",
        root_cause: str = "",
        fix_summary: str = "",
        changed_files: list[str] | None = None,
        reason: str = "auto_publish",
    ) -> dict[str, Any]:
        pub = cfg.publishing
        targets, mode_tag = self.resolve_target_session_ids(
            explicit_ids=list(pub.dsh_sync_session_ids or []),
            auto_detect=bool(pub.dsh_sync_auto_detect),
            cwd_keywords=list(pub.dsh_sync_cwd_keywords or list(_DEFAULT_CWD_KEYWORDS)),
            max_auto=1,
        )
        if not targets:
            return {"ok": False, "skipped_reason": mode_tag, "sent": [], "failed": []}

        ver = str(pub_result.get("new_version") or pub_result.get("old_version") or "")
        sha = str(pub_result.get("source_commit") or "")[:10]
        rel_url = str(pub_result.get("release_url") or "")
        files_str = ", ".join(f"`{f}`" for f in (changed_files or [])[:10]) or "见 git log"
        lines = [
            f"【wenrou-ai-support 网页 AI 原生发版同步通知 · v{ver}】",
            f"- **工单 / 标题**：`{pub_result.get('ticket_id', '-')}` · {title or '自动修复发版'}",
            f"- **私有源码仓提交**：`{sha}`（`{pub_result.get('old_version', '')}` → `{ver}`，Tag `{pub_result.get('tag', '')}`）",
            f"- **变更文件**：{files_str}",
        ]
        if root_cause:
            lines.append(f"- **根因**：{root_cause[:240]}")
        if fix_summary:
            lines.append(f"- **修复**：{fix_summary[:240]}")
        if rel_url:
            lines.append(f"- **公开 Release 与 latest.json 已同步**：{rel_url}")
        lines.append("- **防撞提示**：主仓与远程已推进至上述提交，请后续改代码或发版前先核对 `git log` 与 `VERSION.txt`（本消息为只读同步，无需打断当前工作）。")
        return self.send_sync_notice(
            targets,
            "\n".join(lines),
            mode="queue",
            reason=reason,
            meta={"version": ver, "commit": sha, "ticket_id": str(pub_result.get("ticket_id") or ""), "resolve_mode": mode_tag},
        )


def get_tunnel_status(data_dir: Path | str, *, port: int = 18960, access_code: str = "") -> dict[str, Any]:
    """Read detached supervisor & Cloudflare quick tunnel status safely (never leaks admin token)."""
    dd = Path(data_dir).resolve()
    sup_pid = 0
    sup_alive = False
    pid_file = dd / "supervisor.pid"
    if pid_file.is_file():
        try:
            sup_pid = int(pid_file.read_text(encoding="utf-8").strip())
            sup_alive = _pid_alive(sup_pid)
        except Exception:
            sup_pid = 0
    url_file = dd / "tunnel_url.txt"
    pub_url = ""
    if url_file.is_file():
        try:
            pub_url = url_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            pub_url = ""
    code_qs = f"/?code={access_code}" if access_code else "/"
    local_url = f"http://127.0.0.1:{int(port)}"
    return {
        "supervisor_pid": sup_pid,
        "supervisor_alive": sup_alive,
        "public_url": pub_url,
        "magic_link": f"{pub_url}{code_qs}" if pub_url else "",
        "local_url": local_url,
        "local_magic_link": f"{local_url}{code_qs}",
    }
