"""HTTP API, authentication, admin isolation, SSE streaming, and rate-limiter tests."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from wenrou_support.config import ConfigManager
from wenrou_support.llm_backend import HardenedLLMClient
from wenrou_support.security import build_sanitized_env
from wenrou_support.server import SlidingWindowRateLimiter, SupportHTTPServer, create_server
from wenrou_support.tools import WorktreeManager

_ADMIN_TOKEN = "wra_test_admin_secret_9876543210"
_USER_ACCESS_CODE = "wenrou-access-2026"
_TERMINAL_STATUSES = frozenset(
    {
        "answered",
        "verify_failed",
        "verified_pending_approval",
        "published",
        "rejected",
        "rolled_back",
        "failed",
    }
)


def _popen_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0


def _rmtree_force(path: Path) -> None:
    def _on_exc(func: Any, target: str, _exc: Any) -> None:
        try:
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            func(target)
        except OSError:
            pass

    if path.exists():
        shutil.rmtree(path, onexc=_on_exc)


def _run_git(args: list[str], cwd: Path) -> None:
    res = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=build_sanitized_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        creationflags=_popen_flags(),
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr or res.stdout}")


def _init_temp_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "dev_modules").mkdir(parents=True, exist_ok=True)
    (repo_dir / "tests").mkdir(parents=True, exist_ok=True)
    (repo_dir / "docs").mkdir(parents=True, exist_ok=True)

    (repo_dir / "VERSION.txt").write_text("2.4.1\n", encoding="utf-8")
    (repo_dir / "dev_modules" / "__init__.py").write_text("", encoding="utf-8")
    (repo_dir / "dev_modules" / "calc.py").write_text(
        "def add_damage(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (repo_dir / "tests" / "__init__.py").write_text("", encoding="utf-8")
    (repo_dir / "tests" / "test_calc.py").write_text(
        "import unittest\n"
        "from dev_modules.calc import add_damage\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_ok(self) -> None:\n"
        "        self.assertEqual(add_damage(2, 3), 5)\n",
        encoding="utf-8",
    )
    (repo_dir / "docs" / "使用手册.md").write_text(
        "# 温柔冒险使用手册\n\n"
        "## 75T DMA 配置\n"
        "温柔冒险采用 100% 严格只读 DMA 方案，在界面开启只读采样即可。\n",
        encoding="utf-8",
    )

    _run_git(["init"], repo_dir)
    _run_git(["config", "user.name", "WenRou Server Test"], repo_dir)
    _run_git(["config", "user.email", "server-test@example.com"], repo_dir)
    _run_git(["config", "commit.gpgsign", "false"], repo_dir)
    _run_git(["add", "-A"], repo_dir)
    _run_git(["commit", "-m", "Initial server test repo"], repo_dir)


def _stateless_mock_cli_runner(
    cmd: list[str],
    cwd: str,
    env: dict[str, str],
    timeout_s: int,
) -> tuple[int, str, str]:
    prompt = cmd[cmd.index("-p") + 1] if "-p" in cmd else ""
    if '"pong"' in prompt:
        payload: dict[str, Any] = {"ok": True, "echo": "pong"}
    elif "[第 1 步工具结果" not in prompt:
        time.sleep(0.03)
        payload = {
            "action": "tool_call",
            "thought": "读取使用手册核实 75T DMA 配置说明",
            "tool": "read_file",
            "args": {
                "scope": "docs",
                "rel_path": "使用手册.md",
                "start_line": 1,
                "end_line": 20,
            },
        }
    else:
        payload = {
            "action": "final",
            "answer_markdown": "根据使用手册，温柔冒险采用 100% 严格只读 DMA 方案，请在界面开启只读采样。",
            "suggest_bugfix": False,
            "bugfix_summary": "",
        }
    envelope = {
        "status": "COMPLETED",
        "conversation_id": "conv-http-test",
        "response": json.dumps(payload, ensure_ascii=False),
        "usage": {"total_tokens": 64},
    }
    return 0, json.dumps(envelope, ensure_ascii=False), ""


class TestSlidingWindowRateLimiter(unittest.TestCase):
    """Direct unit tests for SlidingWindowRateLimiter window semantics."""

    def test_sliding_window_enforces_limit_and_recovers(self) -> None:
        limiter = SlidingWindowRateLimiter()
        now = 1000.0
        with mock.patch(
            "wenrou_support.server.time.monotonic", side_effect=lambda: now
        ):
            self.assertTrue(limiter.allow("10.0.0.1", 2))
            self.assertTrue(limiter.allow("10.0.0.1", 2))
            self.assertFalse(limiter.allow("10.0.0.1", 2))
            # Independent IP is unaffected.
            self.assertTrue(limiter.allow("10.0.0.2", 2))
            # Advance past 60s window; original IP is allowed again.
            now += 61.0
            self.assertTrue(limiter.allow("10.0.0.1", 2))


class TestSupportServerAPI(unittest.TestCase):
    """Live HTTP + SSE integration tests against a real SupportHTTPServer instance."""

    def setUp(self) -> None:
        self.tmp_root = Path(tempfile.mkdtemp(prefix="wra_test_server_"))
        self.repo_dir = self.tmp_root / "wenrou_repo"
        _init_temp_git_repo(self.repo_dir)

        data_root = self.tmp_root / "runtime" / "data"
        cfg_path = self.tmp_root / "config.json"
        cfg_path.write_text(
            json.dumps(
                {
                    "workspaces": {
                        "source_repo_dir": str(self.repo_dir),
                        "release_repo_dir": str(self.repo_dir / "docs"),
                        "python_executable": sys.executable,
                    },
                    "ai": {
                        "backend": "agy_cli",
                        "model": "gemini-4-neon-medium",
                        "effort": "medium",
                        "timeout_s": 30,
                        "max_steps_qa": 6,
                        "max_steps_fix": 8,
                    },
                    "security": {
                        "user_access_code": _USER_ACCESS_CODE,
                        "admin_token": _ADMIN_TOKEN,
                        "rate_limit_per_min": 20,
                        "max_concurrent_jobs": 2,
                        "allow_user_bugfix": True,
                        "redact_paths": True,
                    },
                    "publishing": {
                        "auto_publish_after_verify": False,
                        "emergency_stop": False,
                        "verify_timeout_s": 120,
                    },
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        self.cfg_mgr = ConfigManager(cfg_path, data_root=data_root)
        llm = HardenedLLMClient(cli_runner=_stateless_mock_cli_runner)
        self.server = create_server(
            self.cfg_mgr,
            host="127.0.0.1",
            port=0,
            llm_client=llm,
        )
        self.assertIsInstance(self.server, SupportHTTPServer)
        self.port = int(self.server.server_address[1])
        self._thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5.0)
        self.server.agent._pool.shutdown(wait=True)
        wt_mgr = WorktreeManager(self.repo_dir, self.cfg_mgr.worktrees_dir)
        for ticket in self.server.store.list_tickets(limit=50):
            if ticket.get("worktree_path"):
                wt_mgr.remove_worktree(
                    ticket["worktree_path"], ticket.get("branch_name") or ""
                )
        self.server.store.close()
        _rmtree_force(self.tmp_root)

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        hdrs = {"Connection": "close"}
        raw_body: bytes | None = None
        if body is not None:
            raw_body = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
            hdrs["Content-Length"] = str(len(raw_body))
        if headers:
            hdrs.update(headers)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request(method, path, body=raw_body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, data
        finally:
            conn.close()

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        status, _, data = self._request(method, path, body=body, headers=headers)
        parsed = json.loads(data.decode("utf-8"))
        return status, parsed

    def _read_sse_events(
        self,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        timeout_s: float = 15.0,
    ) -> list[tuple[str, dict[str, Any]]]:
        hdrs = {"Connection": "close", "Accept": "text/event-stream"}
        if headers:
            hdrs.update(headers)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout_s)
        events: list[tuple[str, dict[str, Any]]] = []
        try:
            conn.request("GET", path, headers=hdrs)
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            ctype = resp.getheader("Content-Type") or ""
            self.assertIn("text/event-stream", ctype)

            ev_name = ""
            data_lines: list[str] = []
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                raw_line = resp.fp.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if line == "":
                    if ev_name or data_lines:
                        raw_data = "\n".join(data_lines)
                        parsed_data = json.loads(raw_data) if raw_data else {}
                        events.append((ev_name or "message", parsed_data))
                        if ev_name == "done":
                            break
                        ev_name = ""
                        data_lines = []
                    continue
                if line.startswith(":"):
                    continue
                if line.startswith("event:"):
                    ev_name = line[len("event:") :].strip()
                elif line.startswith("data:"):
                    data_lines.append(line[len("data:") :].strip())
            return events
        finally:
            conn.close()

    def _wait_ticket_done(self, ticket_id: str, timeout_s: float = 15.0) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            t = self.server.store.get_ticket(ticket_id)
            if t and t["status"] in _TERMINAL_STATUSES:
                return
            time.sleep(0.05)

    def test_static_assets_and_path_traversal_protection(self) -> None:
        st_idx, hdr_idx, body_idx = self._request("GET", "/")
        self.assertEqual(st_idx, 200)
        self.assertIn("text/html", hdr_idx.get("content-type", ""))
        self.assertIn("温柔冒险", body_idx.decode("utf-8", errors="replace"))

        st_css, hdr_css, body_css = self._request("GET", "/assets/styles.css")
        self.assertEqual(st_css, 200)
        self.assertIn("text/css", hdr_css.get("content-type", ""))
        self.assertGreater(len(body_css), 50)

        st_js, hdr_js, body_js = self._request("GET", "/assets/app.js")
        if (PROJECT_ROOT / "web" / "app.js").is_file():
            self.assertEqual(st_js, 200)
            self.assertIn("javascript", hdr_js.get("content-type", ""))
            self.assertGreater(len(body_js), 20)
        else:
            self.assertEqual(st_js, 404)

        # Static asset traversal must be rejected.
        st_trav, _ = self._request_json("GET", "/assets/../config.example.json")
        self.assertEqual(st_trav, 403)

    def test_public_info_lockdown_and_no_secret_or_path_leak(self) -> None:
        status, payload = self._request_json("GET", "/api/public/info")
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["requires_access_code"])
        self.assertEqual(payload["sandbox_mode"], "strict-wenrou-only-jail")

        lockdown = payload.get("lockdown") or {}
        self.assertTrue(lockdown.get("ok"))
        self.assertEqual(lockdown.get("toolPermission"), "strict")
        self.assertIs(lockdown.get("sandbox"), True)
        self.assertGreaterEqual(lockdown.get("denied_tool_count", 0), 50)

        serialized = json.dumps(payload, ensure_ascii=False)
        self.assertNotIn(_ADMIN_TOKEN, serialized)
        self.assertNotIn(_USER_ACCESS_CODE, serialized)
        self.assertNotIn(str(self.repo_dir), serialized)
        self.assertNotIn(self.repo_dir.as_posix(), serialized)
        self.assertNotIn(str(self.tmp_root), serialized)
        self.assertNotIn(self.tmp_root.as_posix(), serialized)

    def test_user_access_code_enforcement(self) -> None:
        st_unauth, body_unauth = self._request_json("GET", "/api/sessions")
        self.assertEqual(st_unauth, 401)
        self.assertEqual(body_unauth.get("code"), "ACCESS_CODE_REQUIRED")

        st_bad, _ = self._request_json(
            "GET", "/api/sessions", headers={"X-Access-Code": "wrong-code"}
        )
        self.assertEqual(st_bad, 401)

        st_chat_unauth, _ = self._request_json(
            "POST", "/api/chat", body={"message": "hello", "mode": "qa"}
        )
        self.assertEqual(st_chat_unauth, 401)

        st_ok, body_ok = self._request_json(
            "GET",
            "/api/sessions",
            headers={"X-Access-Code": _USER_ACCESS_CODE},
        )
        self.assertEqual(st_ok, 200)
        self.assertTrue(body_ok["ok"])
        self.assertIsInstance(body_ok["sessions"], list)

        st_chk_u, body_chk_u = self._request_json(
            "POST", "/api/auth/check", body={"access_code": _USER_ACCESS_CODE}
        )
        self.assertEqual(st_chk_u, 200)
        self.assertEqual(body_chk_u.get("role"), "user")

        st_chk_a, body_chk_a = self._request_json(
            "POST", "/api/auth/check", body={"admin_token": _ADMIN_TOKEN}
        )
        self.assertEqual(st_chk_a, 200)
        self.assertEqual(body_chk_a.get("role"), "admin")

    def test_admin_isolation_blocks_normal_users(self) -> None:
        user_headers = {"X-Access-Code": _USER_ACCESS_CODE}

        st_get, b_get = self._request_json(
            "GET", "/api/admin/config", headers=user_headers
        )
        self.assertEqual(st_get, 403)
        self.assertEqual(b_get.get("code"), "ADMIN_REQUIRED")

        st_post, b_post = self._request_json(
            "POST",
            "/api/admin/config",
            body={"publishing": {"auto_publish_after_verify": True}},
            headers=user_headers,
        )
        self.assertEqual(st_post, 403)
        self.assertEqual(b_post.get("code"), "ADMIN_REQUIRED")

        st_pub, b_pub = self._request_json(
            "POST",
            "/api/admin/tickets/T-1/publish",
            body={"bump_version": True},
            headers=user_headers,
        )
        self.assertEqual(st_pub, 403)
        self.assertEqual(b_pub.get("code"), "ADMIN_REQUIRED")

        st_wrong_tok, _ = self._request_json(
            "GET",
            "/api/admin/config",
            headers={"X-Admin-Token": "wrong-admin-token"},
        )
        self.assertEqual(st_wrong_tok, 403)

    def test_admin_config_get_and_post_toggles(self) -> None:
        admin_headers = {"X-Admin-Token": _ADMIN_TOKEN}

        st_get, payload = self._request_json(
            "GET", "/api/admin/config", headers=admin_headers
        )
        self.assertEqual(st_get, 200)
        self.assertTrue(payload["ok"])
        pub_cfg = payload["config"]["publishing"]
        self.assertFalse(pub_cfg["auto_publish_after_verify"])
        self.assertFalse(pub_cfg["emergency_stop"])
        # Raw admin token must never be returned unmasked.
        self.assertNotIn(_ADMIN_TOKEN, json.dumps(payload, ensure_ascii=False))

        st_upd, upd = self._request_json(
            "POST",
            "/api/admin/config",
            body={
                "publishing": {
                    "auto_publish_after_verify": True,
                    "emergency_stop": True,
                }
            },
            headers=admin_headers,
        )
        self.assertEqual(st_upd, 200)
        self.assertTrue(upd["ok"])
        self.assertTrue(upd["config"]["publishing"]["auto_publish_after_verify"])
        self.assertTrue(upd["config"]["publishing"]["emergency_stop"])

        _, pub_info = self._request_json("GET", "/api/public/info")
        self.assertTrue(pub_info["auto_publish_after_verify"])
        self.assertTrue(pub_info["emergency_stop"])

        # Toggle back to False and confirm persistence.
        st_rev, rev = self._request_json(
            "POST",
            "/api/admin/config",
            body={
                "publishing": {
                    "auto_publish_after_verify": False,
                    "emergency_stop": False,
                }
            },
            headers=admin_headers,
        )
        self.assertEqual(st_rev, 200)
        self.assertFalse(rev["config"]["publishing"]["auto_publish_after_verify"])
        self.assertFalse(rev["config"]["publishing"]["emergency_stop"])
        self.assertFalse(self.cfg_mgr.get().publishing.auto_publish_after_verify)
        self.assertFalse(self.cfg_mgr.get().publishing.emergency_stop)

    def test_chat_sse_stream_and_session_messages(self) -> None:
        user_headers = {
            "X-Access-Code": _USER_ACCESS_CODE,
            "X-Forwarded-For": "198.51.100.10",
        }
        st_chat, chat_res = self._request_json(
            "POST",
            "/api/chat",
            body={"message": "请问 75T DMA 如何开启只读模式？", "mode": "qa"},
            headers=user_headers,
        )
        self.assertEqual(st_chat, 202, chat_res)
        self.assertTrue(chat_res["ok"])
        session_id = chat_res["session"]["id"]
        ticket_id = chat_res["ticket"]["id"]

        events = self._read_sse_events(
            f"/api/tickets/{ticket_id}/stream",
            headers={"X-Access-Code": _USER_ACCESS_CODE},
        )
        event_names = [name for name, _ in events]
        self.assertIn("step", event_names)
        self.assertIn("done", event_names)

        step_types = {
            data.get("event_type") for name, data in events if name == "step"
        }
        self.assertTrue(
            {"queued", "tool_call", "tool_result", "done"}.intersection(step_types)
        )
        done_payloads = [data for name, data in events if name == "done"]
        self.assertEqual(done_payloads[-1]["ticket"]["status"], "answered")

        st_msgs, msgs_res = self._request_json(
            "GET",
            f"/api/sessions/{session_id}/messages",
            headers={"X-Access-Code": _USER_ACCESS_CODE},
        )
        self.assertEqual(st_msgs, 200)
        self.assertTrue(msgs_res["ok"])
        roles = [m["role"] for m in msgs_res["messages"]]
        self.assertEqual(roles, ["user", "assistant"])
        self.assertIn("严格只读 DMA", msgs_res["messages"][1]["content"])

    def test_rate_limit_429_enforcement_on_chat(self) -> None:
        admin_headers = {"X-Admin-Token": _ADMIN_TOKEN}
        st_cfg, _ = self._request_json(
            "POST",
            "/api/admin/config",
            body={"security": {"rate_limit_per_min": 2}},
            headers=admin_headers,
        )
        self.assertEqual(st_cfg, 200)

        user_headers = {
            "X-Access-Code": _USER_ACCESS_CODE,
            "X-Forwarded-For": "198.51.100.88",
        }
        accepted_tickets: list[str] = []
        for idx in range(2):
            st, res = self._request_json(
                "POST",
                "/api/chat",
                body={"message": f"测试限流第 {idx + 1} 条消息", "mode": "qa"},
                headers=user_headers,
            )
            self.assertEqual(st, 202, res)
            accepted_tickets.append(res["ticket"]["id"])

        st_limited, limited_body = self._request_json(
            "POST",
            "/api/chat",
            body={"message": "测试限流第 3 条应返回 429", "mode": "qa"},
            headers=user_headers,
        )
        self.assertEqual(st_limited, 429)
        self.assertFalse(limited_body["ok"])

        for tid in accepted_tickets:
            self._wait_ticket_done(tid)


if __name__ == "__main__":
    unittest.main()
