"""Comprehensive unit and integration tests for LLM client, sandboxed tools, worktrees, and agent service."""
from __future__ import annotations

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

from wenrou_support.agent import SupportAgentService
from wenrou_support.config import AIConfig, ConfigManager
from wenrou_support.llm_backend import HardenedLLMClient, extract_json_object
from wenrou_support.security import WorkspaceJail, build_sanitized_env
from wenrou_support.store import SupportStore
from wenrou_support.tools import SandboxedToolkit, WorktreeManager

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
    """Create a realistic miniature WenRou Git repo with a deliberate bug and unit test."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "dev_modules").mkdir(parents=True, exist_ok=True)
    (repo_dir / "tests").mkdir(parents=True, exist_ok=True)
    (repo_dir / "docs").mkdir(parents=True, exist_ok=True)

    (repo_dir / "VERSION.txt").write_text("2.4.0\n", encoding="utf-8")
    (repo_dir / "dev_modules" / "__init__.py").write_text("", encoding="utf-8")
    (repo_dir / "dev_modules" / "calc.py").write_text(
        '"""Damage calculator helper."""\n'
        "\n"
        "\n"
        "def add_damage(a: int, b: int) -> int:\n"
        "    # Intentional bug: subtracts instead of adding.\n"
        "    return a - b\n",
        encoding="utf-8",
    )
    (repo_dir / "tests" / "__init__.py").write_text("", encoding="utf-8")
    (repo_dir / "tests" / "test_calc.py").write_text(
        "import unittest\n"
        "from dev_modules.calc import add_damage\n"
        "\n"
        "\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_add_damage(self) -> None:\n"
        "        self.assertEqual(add_damage(2, 3), 5)\n"
        "        self.assertEqual(add_damage(10, 7), 17)\n"
        "\n"
        "\n"
        'if __name__ == "__main__":\n'
        "    unittest.main()\n",
        encoding="utf-8",
    )
    (repo_dir / "docs" / "使用手册.md").write_text(
        "# 温柔冒险使用手册\n"
        "\n"
        "## 75T DMA 只读配置\n"
        "请在设置面板中启用 75T 只读 DMA 模式，仅执行只读内存采样，严禁写入游戏内存。\n"
        "\n"
        "## 伤害计算模块\n"
        "dev_modules/calc.py 中的 add_damage 负责基础伤害叠加计算。\n",
        encoding="utf-8",
    )

    _run_git(["init"], repo_dir)
    _run_git(["config", "user.name", "WenRou Test Bot"], repo_dir)
    _run_git(["config", "user.email", "wenrou-test@example.com"], repo_dir)
    _run_git(["config", "commit.gpgsign", "false"], repo_dir)
    _run_git(["add", "-A"], repo_dir)
    _run_git(["commit", "-m", "Initial miniature WenRou test repo"], repo_dir)


def _wait_ticket_terminal(
    store: SupportStore,
    ticket_id: str,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        ticket = store.get_ticket(ticket_id)
        if ticket and ticket["status"] in _TERMINAL_STATUSES:
            return ticket
        time.sleep(0.05)
    latest = store.get_ticket(ticket_id)
    raise AssertionError(
        f"Ticket {ticket_id} did not finish within {timeout_s}s; last={latest}"
    )


def _make_scripted_agy_runner(
    turn_payloads: list[dict[str, Any]],
    recorded_prompts: list[str] | None = None,
) -> Any:
    lock = threading.Lock()
    idx = 0

    def _runner(
        cmd: list[str],
        cwd: str,
        env: dict[str, str],
        timeout_s: int,
    ) -> tuple[int, str, str]:
        nonlocal idx
        if recorded_prompts is not None and "-p" in cmd:
            recorded_prompts.append(cmd[cmd.index("-p") + 1])
        with lock:
            cur = idx
            idx = min(idx + 1, len(turn_payloads) - 1)
        payload = turn_payloads[cur]
        envelope = {
            "status": "COMPLETED",
            "conversation_id": "conv-scripted-01",
            "response": json.dumps(payload, ensure_ascii=False),
            "usage": {"total_tokens": 100 + cur},
        }
        return 0, json.dumps(envelope, ensure_ascii=False), ""

    return _runner


class TestHardenedLLMClient(unittest.TestCase):
    """Tests for HardenedLLMClient lockdown, OpenAI-compat parsing, and JSON extraction."""

    def test_extract_json_object_raw_fenced_think_and_agy_envelope(self) -> None:
        raw_obj = extract_json_object('{"action": "final", "ok": true}')
        self.assertEqual(raw_obj, {"action": "final", "ok": True})

        fenced = (
            "Here is the structured output:\n"
            "```json\n"
            '{"action": "tool_call", "tool": "read_file", "args": {"rel_path": "dev_modules/calc.py"}}\n'
            "```\n"
            "Done."
        )
        self.assertEqual(
            extract_json_object(fenced),
            {
                "action": "tool_call",
                "tool": "read_file",
                "args": {"rel_path": "dev_modules/calc.py"},
            },
        )

        with_think = (
            '<think>Ignore decoy {"action": "wrong"} inside thinking tags</think>\n'
            '{"action": "final", "answer_markdown": "cleaned"}'
        )
        self.assertEqual(
            extract_json_object(with_think),
            {"action": "final", "answer_markdown": "cleaned"},
        )

        agy_str_envelope = json.dumps(
            {
                "status": "COMPLETED",
                "conversation_id": "conv-99",
                "response": '```json\n{"action": "final", "answer_markdown": "from envelope"}\n```',
            },
            ensure_ascii=False,
        )
        self.assertEqual(
            extract_json_object(agy_str_envelope),
            {"action": "final", "answer_markdown": "from envelope"},
        )

        agy_dict_envelope = json.dumps(
            {
                "status": "COMPLETED",
                "response": {"action": "final", "answer_markdown": "dict response"},
            }
        )
        self.assertEqual(
            extract_json_object(agy_dict_envelope),
            {"action": "final", "answer_markdown": "dict response"},
        )

        agy_error_envelope = json.dumps(
            {"status": "ERROR", "response": "", "error": "rate limited"}
        )
        with self.assertRaises(ValueError):
            extract_json_object(agy_error_envelope)

    def test_agy_cli_lockdown_command_cwd_settings_and_env(self) -> None:
        captured: dict[str, Any] = {}

        def fake_cli_runner(
            cmd: list[str],
            cwd: str,
            env: dict[str, str],
            timeout_s: int,
        ) -> tuple[int, str, str]:
            captured["cmd"] = list(cmd)
            captured["cwd"] = cwd
            captured["env"] = dict(env)
            captured["timeout_s"] = timeout_s
            cwd_path = Path(cwd)
            captured["cwd_exists_during_run"] = cwd_path.is_dir()
            captured["cwd_entries_during_run"] = list(cwd_path.iterdir())

            settings_idx = cmd.index("--settings") + 1
            settings_file = Path(cmd[settings_idx])
            captured["settings_path"] = settings_file
            captured["settings_json"] = json.loads(
                settings_file.read_text(encoding="utf-8")
            )

            envelope = {
                "status": "COMPLETED",
                "conversation_id": "conv-lockdown-1",
                "response": '{"action": "final", "answer_markdown": "lockdown ok"}',
                "usage": {"total_tokens": 55},
            }
            return 0, json.dumps(envelope), ""

        ai_cfg = AIConfig(
            backend="agy_cli",
            model="gemini-4-neon-medium",
            effort="medium",
            timeout_s=60,
        )
        client = HardenedLLMClient(cli_runner=fake_cli_runner)
        fake_env = {
            "GITHUB_TOKEN": "ghp_" + "secret_must_be_stripped_1234567890",
            "OPENAI_API_KEY": "sk-secret_must_be_stripped_1234567890",
        }
        with mock.patch.dict(os.environ, fake_env, clear=False):
            resp = client.chat_json(
                ai_cfg,
                system_prompt="Return strict JSON.",
                user_prompt="Health check.",
            )

        self.assertTrue(resp.ok, resp.error)
        self.assertEqual(
            resp.parsed, {"action": "final", "answer_markdown": "lockdown ok"}
        )
        self.assertEqual(resp.conversation_id, "conv-lockdown-1")
        self.assertEqual(resp.usage, {"total_tokens": 55})

        cmd: list[str] = captured["cmd"]
        model_idx = cmd.index("--model")
        self.assertEqual(cmd[model_idx + 1], "gemini-4-neon-medium")
        self.assertIn("--disable-slash-commands", cmd)
        self.assertIn("--sandbox", cmd)
        self.assertIn("--settings", cmd)

        settings = captured["settings_json"]
        self.assertIs(settings.get("enableTerminalSandbox"), True)
        self.assertEqual(settings.get("toolPermission"), "strict")
        perms = settings.get("permissions", {})
        self.assertEqual(perms.get("allow"), [])
        self.assertEqual(perms.get("ask"), [])
        deny_set = set(perms.get("deny", []))
        for required_deny in (
            "read_file(*)",
            "run_command(*)",
            "list_dir(*)",
            "write_file(*)",
            "edit_file(*)",
            "command(*)",
            "web(*)",
        ):
            self.assertIn(required_deny, deny_set)

        self.assertTrue(captured["cwd_exists_during_run"])
        self.assertEqual(captured["cwd_entries_during_run"], [])
        self.assertNotEqual(Path(captured["cwd"]).resolve(), PROJECT_ROOT.resolve())
        self.assertNotEqual(Path(captured["cwd"]).resolve(), Path.cwd().resolve())

        env = captured["env"]
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("OPENAI_API_KEY", env)
        self.assertEqual(env.get("PYTHONUTF8"), "1")
        self.assertEqual(env.get("GIT_TERMINAL_PROMPT"), "0")

        # Temporary lockdown artifacts must be cleaned up after the call returns.
        self.assertFalse(captured["settings_path"].exists())
        self.assertFalse(Path(captured["cwd"]).exists())

        lockdown_meta = HardenedLLMClient.verify_lockdown_payload()
        self.assertTrue(lockdown_meta["ok"])
        self.assertEqual(lockdown_meta["toolPermission"], "strict")
        self.assertGreaterEqual(lockdown_meta["denied_tool_count"], 50)

    def test_openai_compat_strips_think_blocks_and_parses_json(self) -> None:
        captured: dict[str, Any] = {}

        def fake_http_transport(
            url: str,
            headers: dict[str, str],
            payload: dict[str, Any],
            timeout_s: int,
        ) -> tuple[int, str]:
            captured["url"] = url
            captured["headers"] = dict(headers)
            captured["payload"] = dict(payload)
            captured["timeout_s"] = timeout_s
            body = {
                "id": "chatcmpl-test-1",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": (
                                '<think>Step 1: analyze {"decoy": 1}</think>\n'
                                "```json\n"
                                '{"action": "final", "answer_markdown": "本地模型解答成功"}\n'
                                "```"
                            ),
                        },
                    }
                ],
                "usage": {"prompt_tokens": 20, "completion_tokens": 15},
            }
            return 200, json.dumps(body, ensure_ascii=False)

        ai_cfg = AIConfig(
            backend="openai_compat",
            openai_base_url="http://127.0.0.1:8080/v1",
            openai_model="qwen4-35b-a3b-ud-q4_k_xl",
            openai_api_key="local-test-key",
            effort="medium",
            timeout_s=45,
        )
        client = HardenedLLMClient(http_transport=fake_http_transport)
        resp = client.chat_json(
            ai_cfg,
            system_prompt="Reply JSON only.",
            user_prompt="Say hello.",
        )

        self.assertTrue(resp.ok, resp.error)
        self.assertEqual(resp.backend, "openai_compat")
        self.assertEqual(
            resp.parsed,
            {"action": "final", "answer_markdown": "本地模型解答成功"},
        )
        self.assertEqual(
            captured["url"], "http://127.0.0.1:8080/v1/chat/completions"
        )
        self.assertEqual(
            captured["headers"].get("Authorization"), "Bearer local-test-key"
        )
        self.assertEqual(
            captured["payload"].get("chat_template_kwargs"),
            {"enable_thinking": False},
        )


class TestSandboxedToolkitAndWorktree(unittest.TestCase):
    """Tests for SandboxedToolkit read/write isolation, Pre-RAG, and WorktreeManager."""

    def setUp(self) -> None:
        self.tmp_root = Path(tempfile.mkdtemp(prefix="wra_test_tools_"))
        self.repo_dir = self.tmp_root / "wenrou_repo"
        self.worktrees_root = self.tmp_root / "worktrees"
        _init_temp_git_repo(self.repo_dir)
        self.wt_mgr = WorktreeManager(self.repo_dir, self.worktrees_root)
        self._worktrees_to_clean: list[tuple[Path, str]] = []

    def tearDown(self) -> None:
        for wt_dir, branch in self._worktrees_to_clean:
            self.wt_mgr.remove_worktree(wt_dir, branch)
        _rmtree_force(self.tmp_root)

    def test_readonly_tools_and_pre_rag_and_write_blocks(self) -> None:
        jail = WorkspaceJail(self.repo_dir, self.repo_dir / "docs")
        toolkit = SandboxedToolkit(
            jail,
            python_executable=sys.executable,
            allow_write=False,
        )

        src_list = toolkit.dispatch("list_files", {"scope": "source"})
        self.assertTrue(src_list["ok"])
        self.assertIn("dev_modules/calc.py", src_list["files"])
        self.assertIn("tests/test_calc.py", src_list["files"])
        self.assertIn("docs/使用手册.md", src_list["files"])

        docs_list = toolkit.dispatch("list_files", {"scope": "docs"})
        self.assertTrue(docs_list["ok"])
        self.assertEqual(docs_list["files"], ["使用手册.md"])

        code_hits = toolkit.dispatch(
            "search_code", {"scope": "source", "query": "add_damage"}
        )
        self.assertTrue(code_hits["ok"])
        hit_files = {h["file"] for h in code_hits["hits"]}
        self.assertIn("dev_modules/calc.py", hit_files)
        self.assertIn("tests/test_calc.py", hit_files)

        doc_hits = toolkit.dispatch("search_code", {"scope": "docs", "query": "75T"})
        self.assertTrue(doc_hits["ok"])
        self.assertTrue(any(h["file"] == "使用手册.md" for h in doc_hits["hits"]))

        read_src = toolkit.dispatch(
            "read_file",
            {
                "scope": "source",
                "rel_path": "dev_modules/calc.py",
                "start_line": 1,
                "end_line": 20,
            },
        )
        self.assertTrue(read_src["ok"])
        self.assertIn("return a - b", read_src["content"])

        read_doc = toolkit.dispatch(
            "read_file",
            {
                "scope": "docs",
                "rel_path": "使用手册.md",
                "start_line": 1,
                "end_line": 20,
            },
        )
        self.assertTrue(read_doc["ok"])
        self.assertIn("75T 只读 DMA", read_doc["content"])

        glog = toolkit.dispatch("git_log", {"limit": 5})
        self.assertTrue(glog["ok"])
        self.assertTrue(
            any("Initial miniature WenRou test repo" in c for c in glog["commits"])
        )

        pre_rag = toolkit.build_initial_context(
            "请问 75T DMA 和 add_damage calc 模块如何工作？", mode="qa"
        )
        self.assertIn("使用手册.md", pre_rag)
        self.assertIn("75T 只读 DMA", pre_rag)
        self.assertIn("2.4.0", pre_rag)
        self.assertIn("dev_modules/calc.py", pre_rag)

        # Read-only mode must block all write and test execution tools.
        edit_res = toolkit.dispatch(
            "edit_file",
            {
                "rel_path": "dev_modules/calc.py",
                "old_text": "return a - b",
                "new_text": "return a + b",
            },
        )
        self.assertFalse(edit_res["ok"])
        self.assertIn("WRITE_DISABLED", edit_res["error"])

        create_res = toolkit.dispatch(
            "create_file",
            {"rel_path": "tests/test_new.py", "content": "# blocked\n"},
        )
        self.assertFalse(create_res["ok"])
        self.assertIn("WRITE_DISABLED", create_res["error"])

        test_res = toolkit.dispatch(
            "run_targeted_test", {"test_file": "tests/test_calc.py"}
        )
        self.assertFalse(test_res["ok"])
        self.assertIn("WRITE_DISABLED", test_res["error"])

    def test_worktree_write_mode_fix_targeted_test_and_target_validation(self) -> None:
        wt_dir, branch, base_commit = self.wt_mgr.create_worktree("T-wt01")
        self._worktrees_to_clean.append((wt_dir, branch))

        self.assertTrue(wt_dir.is_dir())
        self.assertNotEqual(wt_dir.resolve(), self.repo_dir.resolve())
        self.assertEqual(branch, "wra/fix-T-wt01")
        self.assertGreaterEqual(len(base_commit), 7)

        jail = WorkspaceJail(wt_dir, self.repo_dir / "docs")
        toolkit = SandboxedToolkit(
            jail,
            python_executable=sys.executable,
            allow_write=True,
        )

        # Before fix, targeted test should fail due to intentional bug.
        before_test = toolkit.dispatch(
            "run_targeted_test", {"test_file": "tests/test_calc.py"}
        )
        self.assertFalse(before_test["ok"])
        self.assertNotEqual(before_test["returncode"], 0)

        # Fix the bug inside the isolated worktree.
        edit_res = toolkit.dispatch(
            "edit_file",
            {
                "rel_path": "dev_modules/calc.py",
                "old_text": "    # Intentional bug: subtracts instead of adding.\n    return a - b",
                "new_text": "    return a + b",
            },
        )
        self.assertTrue(edit_res["ok"], edit_res)

        # Original source repository must remain completely untouched.
        orig_text = (self.repo_dir / "dev_modules" / "calc.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("return a - b", orig_text)
        self.assertNotIn("return a + b", orig_text)

        # Worktree diff reflects only the intended edit.
        diff_res = toolkit.dispatch("git_diff", {})
        self.assertTrue(diff_res["ok"])
        self.assertEqual(diff_res["changed_files"], ["dev_modules/calc.py"])
        self.assertIn("+    return a + b", diff_res["diff"])

        # After fix, targeted test passes inside the worktree.
        after_test = toolkit.dispatch(
            "run_targeted_test", {"test_file": "tests/test_calc.py"}
        )
        self.assertTrue(after_test["ok"], after_test)
        self.assertEqual(after_test["returncode"], 0)

        # Path traversal and arbitrary filenames must be blocked.
        for bad_target in (
            "../outside.py",
            "dev_modules/calc.py",
            "tests/not_matching_prefix.py",
            "random_script.py",
        ):
            blocked = toolkit.dispatch("run_targeted_test", {"test_file": bad_target})
            self.assertFalse(blocked["ok"], f"Expected block for {bad_target}")
            self.assertIn("SECURITY_DENIED", blocked["error"])

        # Writing to forbidden license guard path must be denied even in write mode.
        blocked_write = toolkit.dispatch(
            "create_file",
            {
                "rel_path": "dev_modules/license_guard.py",
                "content": "# forbidden\n",
                "overwrite": True,
            },
        )
        self.assertFalse(blocked_write["ok"])
        self.assertIn("SECURITY_DENIED", blocked_write["error"])

        # Clean up worktree and confirm removal.
        self.wt_mgr.remove_worktree(wt_dir, branch)
        self._worktrees_to_clean.clear()
        self.assertFalse(wt_dir.exists())


class TestSupportAgentService(unittest.TestCase):
    """End-to-end tests for SupportAgentService Q&A and isolated bug-fix workflows."""

    def setUp(self) -> None:
        self.tmp_root = Path(tempfile.mkdtemp(prefix="wra_test_agent_"))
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
                        "admin_token": "wra_agent_test_admin_token_001",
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
        self.store = SupportStore(self.cfg_mgr.db_path)
        self.agents: list[SupportAgentService] = []

    def tearDown(self) -> None:
        for agent in self.agents:
            agent._pool.shutdown(wait=True)
        # Remove any worktrees created during tests before deleting temp root.
        wt_mgr = WorktreeManager(self.repo_dir, self.cfg_mgr.worktrees_dir)
        for ticket in self.store.list_tickets(limit=50):
            if ticket.get("worktree_path"):
                wt_mgr.remove_worktree(
                    ticket["worktree_path"], ticket.get("branch_name") or ""
                )
        self.store.close()
        _rmtree_force(self.tmp_root)

    def test_qa_ticket_end_to_end(self) -> None:
        scripted_turns = [
            {
                "action": "tool_call",
                "thought": "查阅使用手册确认 75T DMA 配置说明",
                "tool": "read_file",
                "args": {
                    "scope": "docs",
                    "rel_path": "使用手册.md",
                    "start_line": 1,
                    "end_line": 30,
                },
            },
            {
                "action": "final",
                "answer_markdown": "根据使用手册，请在设置面板启用 75T 只读 DMA 模式，仅做只读内存采样。",
                "suggest_bugfix": False,
                "bugfix_summary": "",
            },
        ]
        llm = HardenedLLMClient(cli_runner=_make_scripted_agy_runner(scripted_turns))
        agent = SupportAgentService(self.cfg_mgr, self.store, llm_client=llm)
        self.agents.append(agent)

        submitted = agent.submit_chat(
            session_id=None,
            message="请问 75T DMA 模式应该怎么配置？",
            mode="qa",
        )
        session_id = submitted["session"]["id"]
        ticket_id = submitted["ticket"]["id"]

        final_ticket = _wait_ticket_terminal(self.store, ticket_id)
        self.assertEqual(final_ticket["status"], "answered")
        self.assertIn("75T 只读 DMA", final_ticket["answer_markdown"])

        msgs = self.store.get_messages(session_id)
        self.assertEqual(len(msgs), 2)
        self.assertEqual(msgs[0]["role"], "user")
        self.assertEqual(msgs[1]["role"], "assistant")
        self.assertIn("75T 只读 DMA", msgs[1]["content"])

        event_types = [ev["event_type"] for ev in self.store.get_events(ticket_id)]
        for expected in (
            "queued",
            "status",
            "rag",
            "llm_thinking",
            "tool_call",
            "tool_result",
            "done",
        ):
            self.assertIn(expected, event_types)

    def test_bugfix_ticket_end_to_end_isolated_and_pending_approval(self) -> None:
        recorded_prompts: list[str] = []
        scripted_turns = [
            {
                "action": "tool_call",
                "thought": "读取 dev_modules/calc.py 定位减号缺陷",
                "tool": "read_file",
                "args": {
                    "scope": "source",
                    "rel_path": "dev_modules/calc.py",
                    "start_line": 1,
                    "end_line": 30,
                },
            },
            {
                "action": "tool_call",
                "thought": "将减法修复为加法",
                "tool": "edit_file",
                "args": {
                    "rel_path": "dev_modules/calc.py",
                    "old_text": "return a - b",
                    "new_text": "return a + b",
                },
            },
            {
                "action": "tool_call",
                "thought": "在隔离工作树运行定向单测验证修复",
                "tool": "run_targeted_test",
                "args": {"test_file": "tests/test_calc.py"},
            },
            {
                "action": "final",
                "answer_markdown": "已修复 dev_modules/calc.py 中 add_damage 将加法误写为减法的 Bug。",
                "root_cause": "dev_modules/calc.py 中 add_damage 错误使用 return a - b",
                "fix_summary": "将 return a - b 修改为 return a + b 并通过单测验证",
            },
        ]
        llm = HardenedLLMClient(
            cli_runner=_make_scripted_agy_runner(scripted_turns, recorded_prompts)
        )
        agent = SupportAgentService(self.cfg_mgr, self.store, llm_client=llm)
        self.agents.append(agent)

        submitted = agent.submit_chat(
            session_id=None,
            message="dev_modules/calc.py 里的 add_damage 计算结果不对，请帮我自动修复",
            mode="bugfix",
        )
        session_id = submitted["session"]["id"]
        ticket_id = submitted["ticket"]["id"]

        final_ticket = _wait_ticket_terminal(self.store, ticket_id, timeout_s=45.0)
        self.assertEqual(
            final_ticket["status"],
            "verified_pending_approval",
            f"Unexpected ticket state: {final_ticket}",
        )
        self.assertTrue(final_ticket["security_audit"].get("ok"))
        self.assertTrue(final_ticket["verify_result"].get("ok"))
        self.assertEqual(final_ticket["changed_files"], ["dev_modules/calc.py"])

        # Turn 4 must have seen the passing run_targeted_test output.
        self.assertGreaterEqual(len(recorded_prompts), 4)
        self.assertIn('"ok": true', recorded_prompts[3])

        # Isolated worktree holds the fix, while original source repo is untouched.
        wt_path = Path(final_ticket["worktree_path"])
        self.assertTrue(wt_path.is_dir())
        self.assertIn(
            "return a + b",
            (wt_path / "dev_modules" / "calc.py").read_text(encoding="utf-8"),
        )
        orig_calc = (self.repo_dir / "dev_modules" / "calc.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("return a - b", orig_calc)
        self.assertNotIn("return a + b", orig_calc)

        # Assistant reply stored and audit trail recorded.
        msgs = self.store.get_messages(session_id)
        self.assertEqual(len(msgs), 2)
        self.assertIn("待发布队列", msgs[1]["content"])

        event_types = [ev["event_type"] for ev in self.store.get_events(ticket_id)]
        for expected in (
            "queued",
            "worktree_ready",
            "tool_call",
            "tool_result",
            "verifying",
            "verify_step",
            "verify_done",
            "done",
        ):
            self.assertIn(expected, event_types)

    def test_auto_publish_after_ai_review_approve_and_reject_guard(self) -> None:
        # Attach a local bare remote so real git push works in test
        bare_remote = self.repo_dir.parent / "origin_source.git"
        subprocess.run(
            ["git", "init", "--bare", str(bare_remote)],
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "remote", "add", "origin", str(bare_remote)],
            cwd=str(self.repo_dir),
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "push", "-u", "origin", "HEAD:main"],
            cwd=str(self.repo_dir),
            check=True,
            capture_output=True,
            text=True,
        )
        # Ensure VERSION.txt uses 3-part semver for auto-bump
        (self.repo_dir / "VERSION.txt").write_text("3.0.5\n", encoding="utf-8")
        subprocess.run(["git", "add", "VERSION.txt"], cwd=str(self.repo_dir), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "chore: set semver 3.0.5"], cwd=str(self.repo_dir), check=True, capture_output=True)
        subprocess.run(["git", "push", "origin", "HEAD:main"], cwd=str(self.repo_dir), check=True, capture_output=True)

        self.cfg_mgr.update(
            {
                "publishing": {
                    "auto_publish_after_verify": True,
                    "ai_review_before_auto_publish": True,
                    "build_installer": False,
                    "upload_github_release": False,
                }
            }
        )

        # Case 1: Independent AI Reviewer REJECTS -> auto-publish must be blocked!
        reject_turns = [
            {
                "action": "tool_call",
                "thought": "修复 add_damage",
                "tool": "edit_file",
                "args": {
                    "rel_path": "dev_modules/calc.py",
                    "old_text": "return a - b",
                    "new_text": "return a + b",
                },
            },
            {
                "action": "final",
                "answer_markdown": "已修改 calc.py。",
                "root_cause": "符号写反",
                "fix_summary": "改减为加",
            },
            {
                "approved": False,
                "risk_level": "high",
                "review_summary": "检测到额外风险，拦截自动推送。",
                "issues": ["SIMULATED_HIGH_RISK"],
            },
        ]
        agent_rej = SupportAgentService(
            self.cfg_mgr,
            self.store,
            llm_client=HardenedLLMClient(cli_runner=_make_scripted_agy_runner(reject_turns, [])),
        )
        self.agents.append(agent_rej)
        sub1 = agent_rej.submit_chat(session_id=None, message="修 calc 减法 bug", mode="bugfix")
        tk1 = _wait_ticket_terminal(self.store, sub1["ticket"]["id"], timeout_s=45.0)
        self.assertEqual(tk1["status"], "verified_pending_approval")
        self.assertFalse(tk1["verify_result"]["ai_review"]["approved"])
        self.assertIn("return a - b", (self.repo_dir / "dev_modules" / "calc.py").read_text(encoding="utf-8"))

        # Case 2: Independent AI Reviewer APPROVES -> auto-publishes & pushes to remote!
        approve_turns = [
            {
                "action": "tool_call",
                "thought": "修复 add_damage",
                "tool": "edit_file",
                "args": {
                    "rel_path": "dev_modules/calc.py",
                    "old_text": "return a - b",
                    "new_text": "return a + b",
                },
            },
            {
                "action": "final",
                "answer_markdown": "已修复 add_damage 并通过测试。",
                "root_cause": "dev_modules/calc.py 将加法错写为减法",
                "fix_summary": "将 return a - b 改为 return a + b",
            },
            {
                "approved": True,
                "risk_level": "low",
                "review_summary": "最小化精准修复，未触碰敏感逻辑，7 门禁全绿，准予自动发布。",
                "issues": [],
            },
        ]
        agent_ok = SupportAgentService(
            self.cfg_mgr,
            self.store,
            llm_client=HardenedLLMClient(cli_runner=_make_scripted_agy_runner(approve_turns, [])),
        )
        self.agents.append(agent_ok)
        sub2 = agent_ok.submit_chat(session_id=None, message="修 calc 减法 bug 并自动发版", mode="bugfix")
        tk2 = _wait_ticket_terminal(self.store, sub2["ticket"]["id"], timeout_s=45.0)
        self.assertEqual(tk2["status"], "published", tk2)
        self.assertTrue(tk2["verify_result"]["ai_review"]["approved"])
        self.assertEqual(tk2["publish_result"]["new_version"], "3.0.6")
        self.assertIn("return a + b", (self.repo_dir / "dev_modules" / "calc.py").read_text(encoding="utf-8"))
        # Verify remote bare repo received v3.0.6 tag
        tags_out = subprocess.run(
            ["git", "tag", "-l"], cwd=str(bare_remote), check=True, capture_output=True, text=True
        ).stdout
        self.assertIn("v3.0.6", tags_out)

    def test_batch_tool_calls_and_forced_final_synthesis_on_step_limit(self) -> None:
        self.cfg_mgr.update({"ai": {"max_steps_qa": 2}})
        recorded: list[str] = []
        scripted = [
            # Turn 1: batch tool_calls (executes 2 tools in a single LLM turn)
            {
                "action": "tool_calls",
                "thought": "一次并行检索手册与源码",
                "calls": [
                    {"tool": "search_code", "args": {"scope": "docs", "query": "75T"}},
                    {"tool": "read_file", "args": {"scope": "source", "rel_path": "dev_modules/calc.py", "start_line": 1, "end_line": 20}},
                ],
            },
            # Turn 2 (= max_steps_qa): still issues tool_call without final!
            {
                "action": "tool_call",
                "thought": "再查一次 git_log",
                "tool": "git_log",
                "args": {"limit": 5},
            },
            # Turn 3 (forced synthesis turn): synthesizes real answer from prior turns!
            {
                "action": "final",
                "answer_markdown": "综合前两步已读源码与手册，已定位到 `dev_modules/calc.py` 与 75T 配置说明。",
                "suggest_bugfix": True,
                "bugfix_summary": "修复 calc.py",
            },
        ]
        agent = SupportAgentService(
            self.cfg_mgr,
            self.store,
            llm_client=HardenedLLMClient(cli_runner=_make_scripted_agy_runner(scripted, recorded)),
        )
        self.agents.append(agent)
        sub = agent.submit_chat(session_id=None, message="75T 与 calc 模块问题排查", mode="qa")
        tk = _wait_ticket_terminal(self.store, sub["ticket"]["id"], timeout_s=30.0)
        self.assertEqual(tk["status"], "answered")
        self.assertIn("dev_modules/calc.py", tk["answer_markdown"])
        self.assertNotIn("已达到单次沙箱步数上限", tk["answer_markdown"])
        # Verify 3 total tool_call events were recorded across just 2 turns
        tc_events = [e for e in self.store.get_events(sub["ticket"]["id"]) if e["event_type"] == "tool_call"]
        self.assertEqual(len(tc_events), 3)
        self.assertEqual(len(recorded), 3)
        self.assertIn("强制收尾指令", recorded[2])

    def test_orphan_ticket_auto_recovery_on_startup(self) -> None:
        # Simulate a ticket left stuck in 'running' after a sudden server restart
        sess = self.store.create_session(title="中断恢复测试")
        self.store.add_message(sess["id"], "user", "75T DMA 怎么配置？", mode="qa")
        orphan = self.store.create_ticket(sess["id"], "qa", "75T DMA 怎么配置？")
        self.store.update_ticket(orphan["id"], status="running")

        scripted = [
            {
                "action": "final",
                "answer_markdown": "恢复续跑完成：温柔冒险默认使用 75T 只读 DMA。",
                "suggest_bugfix": False,
                "bugfix_summary": "",
            }
        ]
        agent = SupportAgentService(
            self.cfg_mgr,
            self.store,
            llm_client=HardenedLLMClient(cli_runner=_make_scripted_agy_runner(scripted, [])),
            auto_recover=True,
        )
        self.agents.append(agent)
        final_tk = _wait_ticket_terminal(self.store, orphan["id"], timeout_s=30.0)
        self.assertEqual(final_tk["status"], "answered")
        self.assertIn("恢复续跑完成", final_tk["answer_markdown"])
        ev_types = [e["event_type"] for e in self.store.get_events(orphan["id"])]
        self.assertIn("auto_recovered", ev_types)

    def test_verify_failure_auto_repairs_and_passes(self) -> None:
        """When 7-gate verification fails, agent feeds failure details back into the same session and self-heals."""
        self.cfg_mgr.update({"publishing": {"auto_publish_after_verify": False}})
        recorded: list[str] = []
        scripted = [
            # Initial pass: broken edit (multiplies instead of adding)
            {
                "action": "tool_call",
                "thought": "先尝试改 calc.py",
                "tool": "edit_file",
                "args": {
                    "rel_path": "dev_modules/calc.py",
                    "old_text": "return a - b",
                    "new_text": "return a * b",
                },
            },
            {
                "action": "final",
                "answer_markdown": "初版修改完成。",
                "root_cause": "减法符号错误",
                "fix_summary": "初版改动",
            },
            # Auto-repair round 1: fix the regression using exact failure traceback
            {
                "action": "tool_call",
                "thought": "根据核验失败日志修正为加法",
                "tool": "edit_file",
                "args": {
                    "rel_path": "dev_modules/calc.py",
                    "old_text": "return a * b",
                    "new_text": "return a + b",
                },
            },
            {
                "action": "final",
                "answer_markdown": "第 1 轮返工已修正加法逻辑并通过核验。",
                "root_cause": "calc.py 运算符错误",
                "fix_summary": "修正 add() 返回 a + b",
            },
        ]
        agent = SupportAgentService(
            self.cfg_mgr,
            self.store,
            llm_client=HardenedLLMClient(cli_runner=_make_scripted_agy_runner(scripted, recorded)),
        )
        self.agents.append(agent)
        sub = agent.submit_chat(session_id=None, message="修复 calc.py 的加法 bug", mode="bugfix")
        tk = _wait_ticket_terminal(self.store, sub["ticket"]["id"], timeout_s=45.0)
        self.assertEqual(tk["status"], "verified_pending_approval")
        self.assertEqual(tk["verify_result"].get("repair_rounds_used"), 1)
        repair_evs = [e for e in self.store.get_events(sub["ticket"]["id"]) if e["event_type"] == "verify_repair"]
        self.assertEqual(len(repair_evs), 1)
        self.assertEqual(repair_evs[0]["payload"].get("round"), 1)
        # Ensure the repair prompt fed into the LLM contained the failing test details
        self.assertTrue(any("7 大门禁核验未通过" in p and "test_calc" in p for p in recorded))

    def test_verify_failure_stops_after_max_two_repair_rounds(self) -> None:
        """If verification still fails after 2 automatic repair rounds, ticket stops at verify_failed."""
        self.cfg_mgr.update({"publishing": {"auto_publish_after_verify": False}})
        scripted = [
            {
                "action": "tool_call",
                "thought": "初版改动",
                "tool": "edit_file",
                "args": {
                    "rel_path": "dev_modules/calc.py",
                    "old_text": "return a - b",
                    "new_text": "return a * b",
                },
            },
            {"action": "final", "answer_markdown": "初版", "root_cause": "bug", "fix_summary": "初版"},
            # Repair round 1 still broken
            {"action": "final", "answer_markdown": "返工1", "root_cause": "bug", "fix_summary": "返工1"},
            # Repair round 2 still broken
            {"action": "final", "answer_markdown": "返工2", "root_cause": "bug", "fix_summary": "返工2"},
        ]
        agent = SupportAgentService(
            self.cfg_mgr,
            self.store,
            llm_client=HardenedLLMClient(cli_runner=_make_scripted_agy_runner(scripted, [])),
        )
        self.agents.append(agent)
        sub = agent.submit_chat(session_id=None, message="修 calc.py 但故意失败", mode="bugfix")
        tk = _wait_ticket_terminal(self.store, sub["ticket"]["id"], timeout_s=45.0)
        self.assertEqual(tk["status"], "verify_failed")
        self.assertEqual(tk["verify_result"].get("repair_rounds_used"), 2)
        repair_evs = [e for e in self.store.get_events(sub["ticket"]["id"]) if e["event_type"] == "verify_repair"]
        self.assertEqual(len(repair_evs), 2)
        self.assertEqual([e["payload"].get("round") for e in repair_evs], [1, 2])


if __name__ == "__main__":
    unittest.main()
