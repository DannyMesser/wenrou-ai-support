"""Comprehensive unit tests for WenRou security primitives and WorkspaceJail."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from wenrou_support.security import (
    OutputRedactor,
    SecurityViolation,
    WorkspaceJail,
    build_agy_lockdown_settings,
    build_sanitized_env,
)


class TestAgyLockdownSettings(unittest.TestCase):
    """Verify Antigravity CLI lockdown settings deny all native tools."""

    def test_lockdown_settings_structure_and_denials(self) -> None:
        settings = build_agy_lockdown_settings()

        self.assertIs(settings.get("enableTerminalSandbox"), True)
        self.assertEqual(settings.get("toolPermission"), "strict")

        perms = settings.get("permissions")
        self.assertIsInstance(perms, dict)
        self.assertEqual(perms.get("allow"), [])
        self.assertEqual(perms.get("ask"), [])

        deny_set = set(perms.get("deny", []))
        required_denials = (
            "read_file(*)",
            "write_file(*)",
            "edit_file(*)",
            "command(*)",
            "run_command(*)",
            "list_dir(*)",
            "grep_search(*)",
            "view_file(*)",
            "mcp(*)",
            "web(*)",
            "invoke_subagent(*)",
            "browser_subagent(*)",
        )
        for tool_pattern in required_denials:
            with self.subTest(tool_pattern=tool_pattern):
                self.assertIn(tool_pattern, deny_set)


class TestWorkspaceJail(unittest.TestCase):
    """Verify path containment, readonly scopes, sensitive exclusions, and junction blocks."""

    def setUp(self) -> None:
        self._tmp_root = Path(tempfile.mkdtemp(prefix="wra_jail_test_")).resolve()
        self.addCleanup(shutil.rmtree, self._tmp_root, ignore_errors=True)

        self.source_dir = self._tmp_root / "source"
        self.docs_dir = self._tmp_root / "docs"
        (self.source_dir / "dev_modules").mkdir(parents=True)
        (self.source_dir / "modules").mkdir(parents=True)
        (self.source_dir / "authorization").mkdir(parents=True)
        (self.source_dir / ".git").mkdir(parents=True)
        (self.source_dir / "installer").mkdir(parents=True)
        (self.source_dir / "_backup_20261218").mkdir(parents=True)
        self.docs_dir.mkdir(parents=True)

        (self.source_dir / "dev_modules" / "sample.py").write_text(
            "def ok() -> int:\n    return 1\n", encoding="utf-8"
        )
        (self.source_dir / "modules" / "window_controls.js").write_text(
            "export const ready = true;\n", encoding="utf-8"
        )
        (self.docs_dir / "README.md").write_text("# Docs\n", encoding="utf-8")

        self.jail = WorkspaceJail(self.source_dir, self.docs_dir)

    def test_allows_safe_relative_paths_in_source_and_docs(self) -> None:
        src_path = self.jail.resolve_path("source", "dev_modules/sample.py", for_write=False)
        self.assertEqual(src_path, (self.source_dir / "dev_modules" / "sample.py").resolve())

        doc_path = self.jail.resolve_path("docs", "README.md", for_write=False)
        self.assertEqual(doc_path, (self.docs_dir / "README.md").resolve())

        # Backslash relative paths normalize cleanly
        win_rel = self.jail.resolve_path("source", r"dev_modules\sample.py", for_write=False)
        self.assertEqual(win_rel, src_path)

    def test_allows_editing_permitted_source_files(self) -> None:
        py_target = self.jail.resolve_path("source", "dev_modules/sample.py", for_write=True)
        js_target = self.jail.resolve_path("source", "modules/window_controls.js", for_write=True)
        self.assertEqual(py_target, (self.source_dir / "dev_modules" / "sample.py").resolve())
        self.assertEqual(js_target, (self.source_dir / "modules" / "window_controls.js").resolve())

    def test_rejects_traversal_absolute_unc_nul_and_drive_paths(self) -> None:
        bad_paths = [
            "../",
            "../outside.txt",
            "a/../../b",
            "/etc/passwd",
            r"C:\Windows\win.ini",
            r"\\server\share\x",
            "dev_modules/sample\x00.py",
            "D:sample.py",
            r"E:\secret\file.py",
            "C:foo/bar.py",
        ]
        for bad in bad_paths:
            with self.subTest(bad_path=bad):
                with self.assertRaises(SecurityViolation):
                    self.jail.resolve_path("source", bad, for_write=False)
                with self.assertRaises(SecurityViolation):
                    self.jail.resolve_path("source", bad, for_write=True)

    def test_rejects_writing_to_docs_scope(self) -> None:
        with self.assertRaises(SecurityViolation) as ctx:
            self.jail.resolve_path("docs", "README.md", for_write=True)
        self.assertEqual(ctx.exception.code, "READONLY_SCOPE")

    def test_rejects_sensitive_dirs_and_files(self) -> None:
        read_and_write_blocked = [
            ".git/config",
            ".env",
            "authorization/key.py",
            "auto_ap_sp_config.json",
            "anti-macro-forensics.jsonl",
            "foo.pyc",
            "foo.exe",
            "_backup_20261218/a.py",
            "issuer_keys.json",
        ]
        for rel in read_and_write_blocked:
            with self.subTest(read_blocked=rel):
                with self.assertRaises(SecurityViolation) as r_ctx:
                    self.jail.resolve_path("source", rel, for_write=False)
                self.assertEqual(r_ctx.exception.code, "SENSITIVE_PATH")

                with self.assertRaises(SecurityViolation) as w_ctx:
                    self.jail.resolve_path("source", rel, for_write=True)
                self.assertEqual(w_ctx.exception.code, "SENSITIVE_PATH")

        write_forbidden_paths = [
            "dev_modules/license_guard.py",
            "hot_update.py",
            "installer/WenRouMaoXian.iss",
        ]
        for rel in write_forbidden_paths:
            with self.subTest(write_blocked=rel):
                with self.assertRaises(SecurityViolation) as w_ctx:
                    self.jail.resolve_path("source", rel, for_write=True)
                self.assertEqual(w_ctx.exception.code, "FORBIDDEN_WRITE_PATH")
                self.assertIsNotNone(WorkspaceJail.is_sensitive_relpath(rel, for_write=True))

    @unittest.skipUnless(os.name == "nt", "Windows NTFS directory junction test requires Windows")
    def test_windows_ntfs_directory_junction_escape_blocked(self) -> None:
        outside_dir = Path(tempfile.mkdtemp(prefix="wra_outside_")).resolve()
        self.addCleanup(shutil.rmtree, outside_dir, ignore_errors=True)
        outside_secret = outside_dir / "escaped.py"
        outside_secret.write_text("SECRET = 1\n", encoding="utf-8")

        junction_path = self.source_dir / "junction_escape"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction_path), str(outside_dir)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(proc.returncode, 0, f"mklink /J failed: {proc.stdout} {proc.stderr}")

        def _cleanup_junction(target: Path) -> None:
            if target.exists() or os.path.lexists(target):
                try:
                    os.rmdir(target)
                except OSError:
                    subprocess.run(["cmd", "/c", "rmdir", str(target)], capture_output=True)

        # Registered after outside_dir/tmp_root so LIFO removes junction first safely
        self.addCleanup(_cleanup_junction, junction_path)

        # Confirm OS-level junction truly points outside
        self.assertTrue((junction_path / "escaped.py").is_file())

        with self.assertRaises(SecurityViolation) as read_ctx:
            self.jail.resolve_path("source", "junction_escape/escaped.py", for_write=False)
        self.assertEqual(read_ctx.exception.code, "SYMLINK_BLOCKED")

        with self.assertRaises(SecurityViolation) as write_ctx:
            self.jail.resolve_path("source", "junction_escape/escaped.py", for_write=True)
        self.assertEqual(write_ctx.exception.code, "SYMLINK_BLOCKED")

        with self.assertRaises(SecurityViolation) as dir_ctx:
            self.jail.resolve_dir("source", "junction_escape")
        self.assertEqual(dir_ctx.exception.code, "SYMLINK_BLOCKED")

        safe_files = self.jail.iter_safe_files("source")
        self.assertIn("dev_modules/sample.py", safe_files)
        self.assertFalse(
            any(f.startswith("junction_escape/") or f == "junction_escape" for f in safe_files),
            f"Junction files leaked into iter_safe_files: {safe_files}",
        )


class TestWorkspaceJailAuditDiff(unittest.TestCase):
    """Verify diff policy auditor approves clean diffs and blocks redline violations."""

    def setUp(self) -> None:
        self._tmp_root = Path(tempfile.mkdtemp(prefix="wra_diff_test_")).resolve()
        self.addCleanup(shutil.rmtree, self._tmp_root, ignore_errors=True)
        self.jail = WorkspaceJail(self._tmp_root)

    def test_clean_python_diff_passes(self) -> None:
        diff = (
            "diff --git a/dev_modules/sample.py b/dev_modules/sample.py\n"
            "--- a/dev_modules/sample.py\n"
            "+++ b/dev_modules/sample.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def ok() -> int:\n"
            "-    return 1\n"
            "+    value = 2\n"
            "+    return value\n"
        )
        res = self.jail.audit_diff(diff, ["dev_modules/sample.py"])
        self.assertTrue(res["ok"])
        self.assertEqual(res["violations"], [])

    def test_rejects_github_pat_in_diff(self) -> None:
        fake_pat = "ghp_" + "1234567890" * 3
        diff = (
            "+++ b/dev_modules/x.py\n"
            f"+TOKEN = '{fake_pat}'\n"
        )
        res = self.jail.audit_diff(diff, ["dev_modules/x.py"])
        self.assertFalse(res["ok"])
        self.assertTrue(any("GitHub classic PAT" in v for v in res["violations"]))

    def test_rejects_card_key_in_diff(self) -> None:
        fake_card = "WMLIC-" + "ABCDEF123456"
        diff = (
            "+++ b/dev_modules/x.py\n"
            f"+CARD = '{fake_card}'\n"
        )
        res = self.jail.audit_diff(diff, ["dev_modules/x.py"])
        self.assertFalse(res["ok"])
        self.assertTrue(any("License token" in v for v in res["violations"]))

    def test_rejects_forbidden_dma_write_in_dev_modules(self) -> None:
        diff = (
            "+++ b/dev_modules/x.py\n"
            "+kernel32.WriteProcessMemory(handle, addr, buf, size, None)\n"
        )
        res = self.jail.audit_diff(diff, ["dev_modules/x.py"])
        self.assertFalse(res["ok"])
        self.assertTrue(any("WriteProcessMemory" in v for v in res["violations"]))

    def test_rejects_hardcoded_windows_user_path(self) -> None:
        diff = (
            "+++ b/dev_modules/x.py\n"
            r'+DATA_DIR = r"C:\Users\Someone\Documents\wenrou"' + "\n"
        )
        res = self.jail.audit_diff(diff, ["dev_modules/x.py"])
        self.assertFalse(res["ok"])
        self.assertTrue(any("Hardcoded Windows absolute path" in v for v in res["violations"]))

    def test_rejects_modifying_authorization_secret(self) -> None:
        diff = (
            "+++ b/authorization/secret.py\n"
            "+KEY = 'changed'\n"
        )
        res = self.jail.audit_diff(diff, ["authorization/secret.py"])
        self.assertFalse(res["ok"])
        self.assertTrue(any("authorization/secret.py" in v for v in res["violations"]))


class TestOutputRedactorAndSanitizedEnv(unittest.TestCase):
    """Verify secret/path output redaction and environment variable sanitization."""

    def test_output_redactor_masks_secrets_and_host_paths_but_keeps_safe_relpaths(self) -> None:
        redactor = OutputRedactor(enabled=True)

        fake_user_path = r"C:\Users\SampleUser\Documents\foo"
        fake_ghp = "ghp_" + "1234567890" * 3
        fake_fine_pat = "github_pat_" + "11ABCDEF01234567890_abcdef12"
        fake_wmlic = "WMLIC-" + "ABCDEF123456"
        fake_serial = "WM-1234-5678-ABCD-EF90"
        fake_wra = "wra_" + "secret123456"
        fake_pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAsyntheticTestPayloadOnly\n"
            "-----END RSA PRIVATE KEY-----"
        )

        payload = (
            f"path={fake_user_path}\n"
            f"ghp={fake_ghp}\n"
            f"pat={fake_fine_pat}\n"
            f"lic={fake_wmlic}\n"
            f"serial={fake_serial}\n"
            f"admin={fake_wra}\n"
            f"key=\n{fake_pem}\n"
            "safe_rel=dev_modules/foo.py\n"
        )
        redacted = redactor.redact(payload)

        for secret_val in (
            fake_user_path,
            fake_ghp,
            fake_fine_pat,
            fake_wmlic,
            fake_serial,
            fake_wra,
            "MIIEowIBAAKCAQEAsyntheticTestPayloadOnly",
        ):
            self.assertNotIn(secret_val, redacted)

        self.assertIn("[REDACTED_PATH]", redacted)
        self.assertIn("[REDACTED_TOKEN]", redacted)
        self.assertIn("[REDACTED_LICENSE]", redacted)
        self.assertIn("[REDACTED_PRIVATE_KEY]", redacted)
        self.assertIn("dev_modules/foo.py", redacted)

    def test_build_sanitized_env_strips_secrets_and_sets_safe_defaults(self) -> None:
        injected = {
            "GITHUB_TOKEN": "ghp_" + "0" * 30,
            "OPENAI_API_KEY": "sk-" + "1" * 30,
            "MY_CUSTOM_SECRET": "top-secret-value",
            "WENROU_BENIGN_FLAG": "keep_this",
        }
        with mock.patch.dict(os.environ, injected, clear=False):
            env = build_sanitized_env({"WENROU_EXTRA": "yes"})

        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("OPENAI_API_KEY", env)
        self.assertNotIn("MY_CUSTOM_SECRET", env)
        self.assertEqual(env.get("PYTHONUTF8"), "1")
        self.assertEqual(env.get("GIT_TERMINAL_PROMPT"), "0")
        self.assertEqual(env.get("WENROU_BENIGN_FLAG"), "keep_this")
        self.assertEqual(env.get("WENROU_EXTRA"), "yes")


if __name__ == "__main__":
    unittest.main()
