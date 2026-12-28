"""Hermetic unit tests for native DSHSessionSyncBridge and tunnel status helpers."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import unittest
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from wenrou_support.config import AppConfig, PublishingConfig
from wenrou_support.session_sync import DSHSessionSyncBridge, get_tunnel_status


class _MockDSHBridge:
    """In-memory mock of the local 127.0.0.1 DSH session-bridge HTTP server."""

    def __init__(self, token: str, sessions: list[dict[str, Any]]) -> None:
        self.token = token
        self.sessions = sessions
        self.received_prompts: list[dict[str, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def _auth_ok(self) -> bool:
                return self.headers.get("Authorization") == f"Bearer {outer.token}"

            def _send(self, code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if not self._auth_ok():
                    self._send(401, {"ok": False, "error": "unauthorized"})
                    return
                if self.path == "/health":
                    self._send(200, {"ok": True, "plugin": "dsh-session-bridge", "activeSessionCount": len(outer.sessions)})
                    return
                if self.path == "/sessions":
                    self._send(200, {"ok": True, "count": len(outer.sessions), "sessions": outer.sessions})
                    return
                self._send(404, {"ok": False, "error": "not found"})

            def do_POST(self) -> None:
                if not self._auth_ok():
                    self._send(401, {"ok": False, "error": "unauthorized"})
                    return
                n = int(self.headers.get("Content-Length") or "0")
                body = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
                if self.path == "/prompt":
                    outer.received_prompts.append(body)
                    self._send(200, {"ok": True, "sessionId": body.get("sessionId"), "requestId": body.get("requestId"), "result": {"accepted": True}})
                    return
                self._send(404, {"ok": False, "error": "not found"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.httpd.server_address[1])
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class TestDSHSessionSyncBridge(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="wra_sync_test_")).resolve()
        self.addCleanup(shutil.rmtree, self._tmp, ignore_errors=True)
        self.data_dir = self._tmp / "data"
        self.dsh_home = self._tmp / ".dsh"
        (self.dsh_home / "agy-link").mkdir(parents=True)

        self.token = "secret_bridge_token_never_leak"
        sessions = [
            {"id": "session-cfd-1", "hasLiveAgent": True, "seq": 900, "cwd": r"G:\CFD_Project"},
            {"id": "session-wr-old", "hasLiveAgent": True, "seq": 1000, "cwd": r"C:\Users\Demo\Downloads\温柔冒险监视助手"},
            {"id": "session-wr-fresh", "hasLiveAgent": True, "seq": 500, "cwd": r"C:\Users\Demo\Downloads\温柔冒险监视助手"},
        ]
        self.mock_srv = _MockDSHBridge(self.token, sessions)
        self.mock_srv.start()
        self.addCleanup(self.mock_srv.stop)

        (self.dsh_home / "session-bridge.json").write_text(
            json.dumps({"host": "127.0.0.1", "port": self.mock_srv.port, "token": self.token}),
            encoding="utf-8",
        )
        (self.dsh_home / "agy-link" / "sessions.json").write_text(
            json.dumps(
                {
                    "session-cfd-1:acct": {"conversationId": "c1", "model": "gemini-4-neon", "updatedAt": 9999999},
                    "session-wr-old:acct": {"conversationId": "c2", "model": "gemini-4-neon", "updatedAt": 1000},
                    "session-wr-fresh:acct": {"conversationId": "c3", "model": "gemini-4-neon", "updatedAt": 5000},
                }
            ),
            encoding="utf-8",
        )
        self.bridge = DSHSessionSyncBridge(self.data_dir, dsh_home=self.dsh_home)

    def test_auto_detects_freshest_wenrou_session_and_broadcasts_publish(self) -> None:
        health = self.bridge.bridge_health()
        self.assertTrue(health["available"])
        self.assertEqual(health["active_session_count"], 3)
        self.assertNotIn(self.token, json.dumps(health))

        listed = self.bridge.list_active_sessions()
        self.assertTrue(listed["ok"])
        self.assertEqual(listed["matched_count"], 2)
        # Freshest matched WenRou session must sort FIRST
        self.assertEqual(listed["sessions"][0]["id"], "session-wr-fresh")

        cfg = AppConfig(
            publishing=PublishingConfig(
                notify_dsh_sessions_on_publish=True,
                dsh_sync_auto_detect=True,
                dsh_sync_session_ids=[],
            )
        )
        pub_res = {
            "ticket_id": "T-test123",
            "source_commit": "abcdef1234567890",
            "old_version": "3.0.10",
            "new_version": "3.0.11",
            "tag": "v3.0.11",
            "release_url": "https://github.com/example/release/releases/tag/v3.0.11",
        }
        sync_res = self.bridge.broadcast_publish_result(
            cfg,
            pub_res,
            title="修复自动补药边界",
            root_cause="低金币误判断",
            fix_summary="修正阈值校验",
            changed_files=["dev_modules/demo.py"],
        )
        self.assertTrue(sync_res["ok"])
        self.assertEqual(len(sync_res["sent"]), 1)
        self.assertEqual(sync_res["sent"][0]["session_id"], "session-wr-fresh")
        self.assertEqual(len(self.mock_srv.received_prompts), 1)
        sent_payload = self.mock_srv.received_prompts[0]
        self.assertEqual(sent_payload["sessionId"], "session-wr-fresh")
        self.assertEqual(sent_payload["mode"], "queue")
        self.assertIn("v3.0.11", sent_payload["text"])
        self.assertIn("abcdef1234", sent_payload["text"])

        hist = self.bridge.get_sync_history(limit=10)
        self.assertEqual(len(hist), 1)
        self.assertEqual(hist[0]["meta"]["version"], "3.0.11")
        self.assertNotIn(self.token, json.dumps(hist))

    def test_tunnel_status_formats_magic_links_cleanly(self) -> None:
        (self.data_dir / "supervisor.pid").write_text(str(os.getpid()), encoding="utf-8")
        (self.data_dir / "tunnel_url.txt").write_text("https://demo-tunnel.trycloudflare.com\n", encoding="utf-8")
        st = get_tunnel_status(self.data_dir, port=18960, access_code="WR-DEMO")
        self.assertTrue(st["supervisor_alive"])
        self.assertEqual(st["public_url"], "https://demo-tunnel.trycloudflare.com")
        self.assertEqual(st["magic_link"], "https://demo-tunnel.trycloudflare.com/?code=WR-DEMO")
        self.assertEqual(st["local_magic_link"], "http://127.0.0.1:18960/?code=WR-DEMO")


if __name__ == "__main__":
    unittest.main()
