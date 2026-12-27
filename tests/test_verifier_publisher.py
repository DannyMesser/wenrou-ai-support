"""Comprehensive unit and end-to-end tests for ReleaseVerifier and DualTrackPublisher."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from wenrou_support.config import AppConfig, PublishingConfig, SecurityConfig, WorkspacesConfig
from wenrou_support.publisher import DualTrackPublisher
from wenrou_support.security import OutputRedactor, WorkspaceJail
from wenrou_support.tools import WorktreeManager
from wenrou_support.verifier import ReleaseVerifier, parse_run_all_tests_output, parse_unittest_failures


def _git(args: list[str], cwd: Path) -> str:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        creationflags=flags,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed (rc={proc.returncode}) in {cwd}:\n"
            f"STDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
        )
    return (proc.stdout or "").strip()


def _make_tree_writable(root: Path) -> None:
    """Ensure read-only git object files on Windows can be removed cleanly."""
    for dirpath, _dirnames, filenames in os.walk(root):
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            try:
                os.chmod(fpath, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass


class TestParseRunAllTestsOutput(unittest.TestCase):
    """Verify structured 7-gate output parsing for pass and fail lines."""

    def test_parses_all_seven_gates_pass_and_fail(self) -> None:
        sample_output = "\n".join(
            [
                "=== WenRou 7-Gate Release Verification ===",
                "--> [1/7 Python Syntax] PASS (rc=0, 0.32s)",
                "--> [2/7 Core Unit Tests] PASS (rc=0, 1.45s)",
                "--> [3/7 Device Center JS] PASS (rc=0, 0.88s)",
                "--> [4/7 Results UI Panel] FAIL (rc=1, 2.17s)",
                "--> [5/7 Security Redline] PASS (rc=0, 0.21s)",
                "--> [6/7 Read-Only DMA Guard] PASS (rc=0, 0.19s)",
                "--> [7/7 Packaging Dry Check] FAIL (rc=2, 0.54s)",
                "Summary: 5/7 passed",
            ]
        )
        gates = parse_run_all_tests_output(sample_output)
        self.assertEqual(len(gates), 7)

        expected = [
            ("1/7 Python Syntax", True, 0, 0.32),
            ("2/7 Core Unit Tests", True, 0, 1.45),
            ("3/7 Device Center JS", True, 0, 0.88),
            ("4/7 Results UI Panel", False, 1, 2.17),
            ("5/7 Security Redline", True, 0, 0.21),
            ("6/7 Read-Only DMA Guard", True, 0, 0.19),
            ("7/7 Packaging Dry Check", False, 2, 0.54),
        ]
        for gate, (name, passed, rc, dt) in zip(gates, expected, strict=True):
            self.assertEqual(gate["name"], name)
            self.assertIs(gate["passed"], passed)
            self.assertEqual(gate["returncode"], rc)
            self.assertAlmostEqual(gate["duration_s"], dt, places=3)

    def test_parses_empty_output(self) -> None:
        self.assertEqual(parse_run_all_tests_output(""), [])


class TestReleaseVerifier(unittest.TestCase):
    """Verify security audit blocking, syntax precheck blocking, and 7-gate execution."""

    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="wra_verify_test_")).resolve()
        self.addCleanup(shutil.rmtree, self._tmp, ignore_errors=True)
        (self._tmp / "dev_modules").mkdir(parents=True)
        self.jail = WorkspaceJail(self._tmp)
        self.verifier = ReleaseVerifier(sys.executable, timeout_s=60)

    def _write_synthetic_runner(self, *, fail_gate: int | None = None) -> None:
        lines = [
            "from pathlib import Path",
            "import sys",
            "Path('runner_executed.marker').write_text('ran', encoding='utf-8')",
        ]
        for idx in range(1, 8):
            if fail_gate == idx:
                lines.append(f"print('--> [Gate {idx}/7] FAIL (rc=1, 0.12s)')")
            else:
                lines.append(f"print('--> [Gate {idx}/7] PASS (rc=0, 0.10s)')")
        lines.append("sys.exit(1 if " + str(fail_gate is not None) + " else 0)")
        (self._tmp / "run_all_tests.py").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_blocks_security_violating_diff_before_running_tests(self) -> None:
        (self._tmp / "dev_modules" / "demo.py").write_text("x = 1\n", encoding="utf-8")
        self._write_synthetic_runner()

        bad_diff = (
            "+++ b/dev_modules/demo.py\n"
            "+kernel32.WriteProcessMemory(h, addr, data, 4, None)\n"
        )
        result = self.verifier.verify_worktree(
            self._tmp,
            self.jail,
            diff_text=bad_diff,
            changed_files=["dev_modules/demo.py"],
            redactor=OutputRedactor([self._tmp], enabled=True),
        )
        self.assertFalse(result["ok"])
        self.assertFalse(result["security_ok"])
        self.assertEqual(result["returncode"], -1)
        self.assertEqual(result["gates"], [])
        self.assertFalse(
            (self._tmp / "runner_executed.marker").exists(),
            "run_all_tests.py must NOT run when security audit fails",
        )

    def test_blocks_syntax_error_python_edit_cleanly(self) -> None:
        (self._tmp / "dev_modules" / "broken.py").write_text(
            "def invalid_syntax(:\n    return 1\n", encoding="utf-8"
        )
        self._write_synthetic_runner()

        diff = (
            "+++ b/dev_modules/broken.py\n"
            "+def invalid_syntax(:\n"
            "+    return 1\n"
        )
        result = self.verifier.verify_worktree(
            self._tmp,
            self.jail,
            diff_text=diff,
            changed_files=["dev_modules/broken.py"],
            redactor=OutputRedactor([self._tmp], enabled=True),
        )
        self.assertFalse(result["ok"])
        self.assertTrue(result["security_ok"])
        self.assertEqual(result["returncode"], 1)
        self.assertEqual(len(result["gates"]), 1)
        self.assertEqual(result["gates"][0]["name"], "syntax-precheck")
        self.assertFalse(result["gates"][0]["passed"])
        self.assertFalse(
            (self._tmp / "runner_executed.marker").exists(),
            "run_all_tests.py must NOT run when syntax precheck fails",
        )

    def test_passes_clean_edit_with_seven_passing_gates(self) -> None:
        (self._tmp / "dev_modules" / "clean.py").write_text(
            "def add_one(val: int) -> int:\n    return val + 1\n", encoding="utf-8"
        )
        self._write_synthetic_runner()

        diff = (
            "+++ b/dev_modules/clean.py\n"
            "+def add_one(val: int) -> int:\n"
            "+    return val + 1\n"
        )
        events: list[tuple[str, dict[str, Any]]] = []
        result = self.verifier.verify_worktree(
            self._tmp,
            self.jail,
            diff_text=diff,
            changed_files=["dev_modules/clean.py"],
            redactor=OutputRedactor([self._tmp], enabled=True),
            on_event=lambda kind, payload: events.append((kind, payload)),
        )
        self.assertTrue(result["ok"])
        self.assertTrue(result["security_ok"])
        self.assertEqual(result["returncode"], 0)
        self.assertEqual(result["passed_gates"], 7)
        self.assertEqual(result["total_gates"], 7)
        self.assertEqual(len(result["gates"]), 7)
        self.assertTrue(all(g["passed"] for g in result["gates"]))
        self.assertTrue((self._tmp / "runner_executed.marker").exists())
        self.assertTrue(any(kind == "verify_done" for kind, _ in events))

    def test_baseline_diff_allows_preexisting_gate1_failures_and_blocks_new_regressions(self) -> None:
        # Create matching clean source_repo_dir with one pre-existing failing test module
        src_dir = Path(tempfile.mkdtemp(prefix="wra_base_src_")).resolve()
        self.addCleanup(shutil.rmtree, src_dir, ignore_errors=True)
        (src_dir / "tests").mkdir(parents=True)
        (src_dir / "tests" / "test_legacy_broken.py").write_text(
            "import unittest\n\nclass Legacy(unittest.TestCase):\n    def test_old_bug(self):\n        self.fail('preexisting')\n",
            encoding="utf-8",
        )
        (self._tmp / "tests").mkdir(parents=True, exist_ok=True)
        (self._tmp / "tests" / "test_new_fix.py").write_text(
            "import unittest\n\nclass FixCheck(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
            encoding="utf-8",
        )
        (self._tmp / "dev_modules" / "clean.py").write_text("x = 2\n", encoding="utf-8")

        def _write_gate1_runner(fail_lines: list[str]) -> None:
            body = [
                "import sys",
                "print('=== [Gate 1: Python unittest] ===')",
                *[f"print({ln!r})" for ln in fail_lines],
                "print('--> [Gate 1: Python unittest] FAIL (rc=1, 0.25s)')",
                "print('=== [Gate 2: Integrity] ===')",
                "print('--> [Gate 2: Integrity] PASS (rc=0, 0.10s)')",
                "sys.exit(1)",
            ]
            (self._tmp / "run_all_tests.py").write_text("\n".join(body) + "\n", encoding="utf-8")

        diff = "+++ b/dev_modules/clean.py\n+x = 2\n"

        # Case A: Gate 1 fails ONLY on the exact pre-existing legacy test -> PASS with transparent record
        _write_gate1_runner(["FAIL: test_old_bug (test_legacy_broken.Legacy.test_old_bug)"])
        res_ok = self.verifier.verify_worktree(
            self._tmp,
            self.jail,
            diff_text=diff,
            changed_files=["dev_modules/clean.py", "tests/test_new_fix.py"],
            source_repo_dir=src_dir,
        )
        self.assertTrue(res_ok["ok"], f"Expected baseline-aware pass, got: {res_ok}")
        self.assertEqual(res_ok["passed_gates"], 2)
        self.assertEqual(res_ok["preexisting_baseline_failures"], ["test_legacy_broken.Legacy.test_old_bug"])

        # Case B: Gate 1 adds a NEW regression not present in source_repo_dir -> MUST FAIL
        _write_gate1_runner(
            [
                "FAIL: test_old_bug (test_legacy_broken.Legacy.test_old_bug)",
                "FAIL: test_new_regression (test_legacy_broken.Legacy.test_new_regression)",
            ]
        )
        res_fail = self.verifier.verify_worktree(
            self._tmp,
            self.jail,
            diff_text=diff,
            changed_files=["dev_modules/clean.py", "tests/test_new_fix.py"],
            source_repo_dir=src_dir,
        )
        self.assertFalse(res_fail["ok"])
        self.assertEqual(res_fail["passed_gates"], 1)

    def test_parse_unittest_failures_extracts_module_map(self) -> None:
        raw = (
            "FAIL: test_a (test_mod_one.Case.test_a)\n"
            "ERROR: test_b (test_mod_two.Case.test_b)\n"
            "ERROR: test_license_system_v133 (unittest.loader._FailedTest.test_license_system_v133)\n"
        )
        parsed = parse_unittest_failures(raw)
        self.assertEqual(
            parsed,
            {
                "test_mod_one": {"test_mod_one.Case.test_a"},
                "test_mod_two": {"test_mod_two.Case.test_b"},
                "test_license_system_v133": {"unittest.loader._FailedTest.test_license_system_v133"},
            },
        )

    def test_touched_failing_test_blocks_before_full_suite(self) -> None:
        (self._tmp / "tests").mkdir(parents=True, exist_ok=True)
        (self._tmp / "tests" / "test_bad_fix.py").write_text(
            "import unittest\n\nclass BadFix(unittest.TestCase):\n    def test_fail(self):\n        self.assertEqual(1, 2)\n",
            encoding="utf-8",
        )
        self._write_synthetic_runner()
        res = self.verifier.verify_worktree(
            self._tmp,
            self.jail,
            diff_text="+++ b/tests/test_bad_fix.py\n+pass\n",
            changed_files=["tests/test_bad_fix.py"],
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["gates"][0]["name"], "touched-regression-tests")
        self.assertFalse((self._tmp / "runner_executed.marker").exists())


class TestDualTrackPublisherEndToEnd(unittest.TestCase):
    """End-to-end tests for DualTrackPublisher with real local bare git repositories."""

    def _init_dual_repos(self, root: Path) -> tuple[Path, Path, Path, Path]:
        origin_source = root / "origin_source.git"
        origin_release = root / "origin_release.git"
        source_dir = root / "source"
        release_dir = root / "release"

        origin_source.mkdir(parents=True)
        origin_release.mkdir(parents=True)
        _git(["init", "--bare", "--initial-branch=main"], origin_source)
        _git(["init", "--bare", "--initial-branch=main"], origin_release)

        _git(["clone", str(origin_source), str(source_dir)], root)
        _git(["config", "user.name", "WenRou Test Bot"], source_dir)
        _git(["config", "user.email", "test-bot@example.invalid"], source_dir)
        _git(["config", "core.autocrlf", "false"], source_dir)
        _git(["checkout", "-b", "main"], source_dir)

        (source_dir / "VERSION.txt").write_text("3.0.5\n", encoding="utf-8", newline="\n")
        (source_dir / "update_manager.py").write_text(
            "APP_VERSION = '3.0.5'\n", encoding="utf-8", newline="\n"
        )
        (source_dir / "CHANGELOG.md").write_text(
            "# 更新日志（CHANGELOG）\n\n## v3.0.5 (2026-12-01)\n\n- Initial baseline.\n",
            encoding="utf-8",
            newline="\n",
        )
        (source_dir / "dev_modules").mkdir(parents=True)
        (source_dir / "dev_modules" / "demo.py").write_text(
            "def compute(x: int) -> int:\n    return x + 1\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(["add", "-A"], source_dir)
        _git(["commit", "-m", "chore: initial source v3.0.5"], source_dir)
        _git(["push", "-u", "origin", "main"], source_dir)

        _git(["clone", str(origin_release), str(release_dir)], root)
        _git(["config", "user.name", "WenRou Test Bot"], release_dir)
        _git(["config", "user.email", "test-bot@example.invalid"], release_dir)
        _git(["config", "core.autocrlf", "false"], release_dir)
        _git(["checkout", "-b", "main"], release_dir)

        (release_dir / "README.md").write_text(
            "# 温柔冒险\n\n当前版本：3.0.5\n安装包：温柔冒险-3.0.5-Setup.exe\n",
            encoding="utf-8",
            newline="\n",
        )
        (release_dir / "CHANGELOG.md").write_text(
            "# 更新日志（CHANGELOG）\n\n## v3.0.5 (2026-12-01)\n\n- Public baseline.\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(["add", "-A"], release_dir)
        _git(["commit", "-m", "docs: initial release v3.0.5"], release_dir)
        _git(["push", "-u", "origin", "main"], release_dir)

        return origin_source, source_dir, origin_release, release_dir

    def _make_config(
        self,
        source_dir: Path,
        release_dir: Path,
        *,
        emergency_stop: bool = False,
    ) -> AppConfig:
        return AppConfig(
            workspaces=WorkspacesConfig(
                source_repo_dir=str(source_dir),
                release_repo_dir=str(release_dir),
                python_executable=sys.executable,
            ),
            security=SecurityConfig(redact_paths=True),
            publishing=PublishingConfig(
                emergency_stop=emergency_stop,
                source_remote="origin",
                source_branch="main",
                source_repo_slug="example-org/wenrou-source",
                release_remote="origin",
                release_branch="main",
                release_repo_slug="example-org/wenrou-release",
                build_installer=False,
                upload_github_release=False,
            ),
        )

    def test_dual_track_dry_run_publish_rollback_and_emergency_stop(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wra_pub_e2e_") as tmp_str:
            root = Path(tmp_str).resolve()
            origin_source, source_dir, origin_release, release_dir = self._init_dual_repos(root)
            worktrees_root = root / "worktrees"
            wt_mgr = WorktreeManager(source_dir, worktrees_root)
            wt_dir, wt_branch, base_commit = wt_mgr.create_worktree("TK-9001")

            try:
                (wt_dir / "dev_modules" / "demo.py").write_text(
                    "def compute(x: int) -> int:\n    return x + 2\n",
                    encoding="utf-8",
                    newline="\n",
                )
                _, changed_files = WorktreeManager.get_diff_and_files(wt_dir)
                self.assertEqual(changed_files, ["dev_modules/demo.py"])

                cfg = self._make_config(source_dir, release_dir, emergency_stop=False)
                publisher = DualTrackPublisher(cfg)

                # 1. Dry-run must validate patch without touching source or origin
                dry_res = publisher.publish_ticket(
                    ticket_id="TK-9001",
                    title="修复 demo 计算偏差",
                    root_cause="off-by-one increment",
                    fix_summary="将 demo.compute 增量修正为 +2",
                    worktree_dir=wt_dir,
                    changed_files=changed_files,
                    bump_version=True,
                    publish_release=True,
                    dry_run=True,
                )
                self.assertTrue(dry_res["ok"])
                self.assertTrue(dry_res["dry_run"])
                self.assertEqual(dry_res["old_version"], "3.0.5")
                self.assertEqual(dry_res["new_version"], "3.0.6")
                self.assertEqual(_git(["rev-parse", "HEAD"], source_dir), base_commit)
                self.assertEqual((source_dir / "VERSION.txt").read_text(encoding="utf-8").strip(), "3.0.5")
                self.assertIn("return x + 1", (source_dir / "dev_modules" / "demo.py").read_text(encoding="utf-8"))
                self.assertEqual(_git(["status", "--porcelain"], source_dir), "")

                # 2. Real publish to source + release repos
                pub_res = publisher.publish_ticket(
                    ticket_id="TK-9001",
                    title="修复 demo 计算偏差",
                    root_cause="off-by-one increment",
                    fix_summary="将 demo.compute 增量修正为 +2",
                    worktree_dir=wt_dir,
                    changed_files=changed_files,
                    bump_version=True,
                    publish_release=True,
                    dry_run=False,
                )
                self.assertTrue(pub_res["ok"])
                self.assertEqual(pub_res["old_version"], "3.0.5")
                self.assertEqual(pub_res["new_version"], "3.0.6")
                self.assertEqual(pub_res["tag"], "v3.0.6")
                pushed_sha = pub_res["source_commit"]
                self.assertNotEqual(pushed_sha, base_commit)

                # Verify local source repo & bare origin_source.git
                self.assertEqual((source_dir / "VERSION.txt").read_text(encoding="utf-8").strip(), "3.0.6")
                self.assertIn("APP_VERSION = '3.0.6'", (source_dir / "update_manager.py").read_text(encoding="utf-8"))
                self.assertIn("## v3.0.6", (source_dir / "CHANGELOG.md").read_text(encoding="utf-8"))
                self.assertEqual(_git(["rev-parse", "refs/heads/main"], origin_source), pushed_sha)
                self.assertEqual(_git(["rev-parse", "refs/tags/v3.0.6"], origin_source), pushed_sha)
                self.assertEqual(_git(["show", "main:VERSION.txt"], origin_source), "3.0.6")
                self.assertIn("return x + 2", _git(["show", "main:dev_modules/demo.py"], origin_source))

                # Verify local release repo & bare origin_release.git have 3.0.6 docs and ZERO .py leaks
                self.assertIn("## v3.0.6", (release_dir / "CHANGELOG.md").read_text(encoding="utf-8"))
                self.assertIn("3.0.6", (release_dir / "README.md").read_text(encoding="utf-8"))
                self.assertEqual(list(release_dir.rglob("*.py")), [])

                origin_rel_files = _git(["ls-tree", "-r", "--name-only", "main"], origin_release).splitlines()
                self.assertIn("CHANGELOG.md", origin_rel_files)
                self.assertIn("README.md", origin_rel_files)
                self.assertFalse(
                    any(f.lower().endswith(".py") for f in origin_rel_files),
                    f"Source .py file leaked into release repo: {origin_rel_files}",
                )
                self.assertIn("## v3.0.6", _git(["show", "main:CHANGELOG.md"], origin_release))
                self.assertIn("3.0.6", _git(["show", "main:README.md"], origin_release))

                # 3. Rollback commit pushes clean revert to origin_source.git
                rb_res = publisher.rollback_commit(pushed_sha)
                self.assertTrue(rb_res["ok"])
                self.assertEqual(rb_res["reverted_commit"], pushed_sha)
                revert_sha = rb_res["revert_commit"]
                self.assertNotEqual(revert_sha, pushed_sha)
                self.assertEqual(_git(["rev-parse", "refs/heads/main"], origin_source), revert_sha)
                self.assertEqual(_git(["show", "main:VERSION.txt"], origin_source), "3.0.5")
                self.assertIn("return x + 1", _git(["show", "main:dev_modules/demo.py"], origin_source))

                # 4. Emergency stop refuses publishing
                stopped_cfg = self._make_config(source_dir, release_dir, emergency_stop=True)
                stopped_pub = DualTrackPublisher(stopped_cfg)
                with self.assertRaises(RuntimeError) as stop_ctx:
                    stopped_pub.publish_ticket(
                        ticket_id="TK-9002",
                        title="Should be refused",
                        root_cause="n/a",
                        fix_summary="n/a",
                        worktree_dir=wt_dir,
                        changed_files=changed_files,
                        bump_version=True,
                        publish_release=True,
                        dry_run=False,
                    )
                self.assertIn("emergency_stop", str(stop_ctx.exception))
                self.assertEqual(_git(["rev-parse", "refs/heads/main"], origin_source), revert_sha)
            finally:
                wt_mgr.remove_worktree(wt_dir, wt_branch)
                _make_tree_writable(root)


if __name__ == "__main__":
    unittest.main()
