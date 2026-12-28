"""Dual-track GitHub publisher: Private source push + Public installer release + Rollback."""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

from .config import AppConfig, PROJECT_ROOT
from .security import OutputRedactor, WorkspaceJail
from .session_sync import DSHSessionSyncBridge

_VER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def bump_patch_version(ver: str) -> str:
    m = _VER_RE.match((ver or "").strip())
    if not m:
        raise ValueError(f"Unsupported semver version: {ver!r}")
    return f"{m.group(1)}.{m.group(2)}.{int(m.group(3)) + 1}"


def _popen_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0


def _run(
    cmd: list[str],
    *,
    cwd: Path,
    timeout_s: int = 120,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        creationflags=_popen_flags(),
    )


def _read_github_token_via_git_credential(cwd: Path) -> str:
    """Lazily obtain GitHub HTTPS password/PAT from git credential helper (never logged)."""
    for env_key in ("WENROU_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"):
        val = (os.environ.get(env_key) or "").strip()
        if val:
            return val
    try:
        r = _run(
            ["git", "credential", "fill"],
            cwd=cwd,
            timeout_s=15,
            input_text="protocol=https\nhost=github.com\n\n",
        )
        if r.returncode == 0:
            for line in (r.stdout or "").splitlines():
                if line.startswith("password="):
                    return line.split("=", 1)[1].strip()
    except Exception:
        pass
    return ""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _prepend_changelog(path: Path, entry_md: str) -> None:
    existing = path.read_text(encoding="utf-8") if path.is_file() else "# 更新日志（CHANGELOG）\n\n"
    m = re.search(r"^##\s+v?\d+\.\d+", existing, flags=re.M)
    if m:
        updated = existing[: m.start()] + entry_md.rstrip() + "\n\n" + existing[m.start() :]
    else:
        updated = existing.rstrip() + "\n\n" + entry_md.rstrip() + "\n"
    path.write_text(updated, encoding="utf-8")


def _update_release_readme(readme_path: Path, old_ver: str, new_ver: str, sha256_hex: str) -> None:
    if not readme_path.is_file() or not old_ver or old_ver == new_ver:
        return
    text = readme_path.read_text(encoding="utf-8")
    text = text.replace(old_ver, new_ver)
    if sha256_hex:
        text = re.sub(r"`[0-9a-f]{64}`", f"`{sha256_hex}`", text, count=1)
    readme_path.write_text(text, encoding="utf-8")


def _ff_sync_repo(repo_dir: Path, remote: str, branch: str) -> None:
    """Fast-forward a clean local repo against remote/branch before pushing."""
    st = _run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=repo_dir, timeout_s=20)
    if st.returncode != 0 or (st.stdout or "").strip():
        return
    ft = _run(["git", "fetch", remote, branch], cwd=repo_dir, timeout_s=60)
    if ft.returncode == 0:
        _run(["git", "merge", "--ff-only", "FETCH_HEAD"], cwd=repo_dir, timeout_s=30)


def _update_latest_json(
    latest_path: Path,
    *,
    new_ver: str,
    tag_name: str,
    release_slug: str,
    prefix: str,
    title: str,
    fix_summary: str,
    root_cause: str,
    exe_path: Path | None,
    sha_hex: str,
    patch_exe_path: Path | None,
    patch_sha_hex: str,
) -> None:
    """Update v3.0.8+ jsDelivr auto-updater manifest (latest.json, schema=1)."""
    prev: dict[str, Any] = {}
    if latest_path.is_file():
        try:
            loaded = json.loads(latest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                prev = loaded
        except Exception:
            prev = {}

    now_iso = datetime.now().astimezone().isoformat(timespec="seconds")
    rel_url = f"https://github.com/{release_slug}/releases/tag/{tag_name}" if release_slug else ""
    dl_base = f"https://github.com/{release_slug}/releases/download/{tag_name}" if release_slug else ""
    fix_line = fix_summary or title or f"自动修复并经 7 门禁核验通过（v{new_ver}）"
    rc_line = f"根因定位：{root_cause}" if root_cause else ""
    fixes = [fix_line] + ([rc_line] if rc_line else [])

    full_name = f"{prefix}-{new_ver}-Setup.exe"
    patch_name = f"{prefix}-{new_ver}-Patch.exe"
    full_size = exe_path.stat().st_size if (exe_path and exe_path.is_file()) else 0
    patch_size = patch_exe_path.stat().st_size if (patch_exe_path and patch_exe_path.is_file()) else 0

    notes_lines = [
        f"## 温柔冒险 {new_ver}",
        "",
        "> **完全免费使用，仅限学习交流，严禁传播、商用或倒卖。**",
        "",
        "### 🔧 问题修复与核验",
        f"- {fix_line}",
    ]
    if rc_line:
        notes_lines.append(f"- {rc_line}")
    if sha_hex or patch_sha_hex:
        notes_lines.extend(["", "### 文件校验（SHA-256）", "```text"])
        if patch_sha_hex:
            notes_lines.append(f"{patch_sha_hex}  {patch_name}")
        if sha_hex:
            notes_lines.append(f"{sha_hex}  {full_name}")
        notes_lines.append("```")

    manifest: dict[str, Any] = {
        "schema": int(prev.get("schema") or 1),
        "version": new_ver,
        "tag": tag_name,
        "name": f"温柔冒险 {tag_name}",
        "published_at": now_iso,
        "release_url": rel_url,
        "min_patch_from": str(prev.get("min_patch_from") or "3.0.0"),
        "features": [],
        "fixes": fixes,
        "notes": "\n".join(notes_lines) + "\n",
    }
    if patch_exe_path and patch_exe_path.is_file() and patch_sha_hex:
        manifest["patch"] = {
            "name": patch_name,
            "size": patch_size,
            "sha256": patch_sha_hex,
            "url": f"{dl_base}/{patch_name}" if dl_base else "",
            "mirror_urls": list((prev.get("patch") or {}).get("mirror_urls") or []),
        }
    if exe_path and exe_path.is_file() and sha_hex:
        manifest["full"] = {
            "name": full_name,
            "size": full_size,
            "sha256": sha_hex,
            "url": f"{dl_base}/{full_name}" if dl_base else "",
            "mirror_urls": list((prev.get("full") or {}).get("mirror_urls") or []),
        }
    latest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _github_api_json(
    method: str,
    url: str,
    token: str,
    payload: dict[str, Any] | None = None,
    timeout_s: int = 45,
) -> dict[str, Any]:
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "WenRou-AI-Support-Studio/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        body = exc.read(4096).decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"GitHub API HTTP {exc.code}: {body}") from exc


def _github_upload_asset(upload_url_template: str, asset_name: str, file_path: Path, token: str) -> dict[str, Any]:
    base = upload_url_template.split("{", 1)[0]
    url = f"{base}?name={urllib.parse.quote(asset_name)}"
    content_type = "application/octet-stream" if asset_name.endswith(".exe") else "text/plain; charset=utf-8"
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "Content-Type": content_type,
        "User-Agent": "WenRou-AI-Support-Studio/1.0",
    }
    data = file_path.read_bytes()
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        body = exc.read(4096).decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"GitHub asset upload HTTP {exc.code}: {body}") from exc


class DualTrackPublisher:
    """Safely merges verified fixes to private source repo and publishes public installer releases."""

    def __init__(self, cfg: AppConfig, *, data_dir: Path | str | None = None) -> None:
        self.cfg = cfg
        self.data_dir = Path(data_dir).resolve() if data_dir else (PROJECT_ROOT / "data").resolve()

    def _collect_worktree_patch(self, worktree_dir: Path, changed_files: list[str]) -> tuple[str, list[str]]:
        """Generate unified git diff including newly created files inside worktree."""
        # Stage only verified safe changed_files inside the isolated worktree so new files appear in diff
        if changed_files:
            _run(["git", "add", "--"] + list(changed_files), cwd=worktree_dir)
        r = _run(["git", "diff", "--cached", "--binary", "HEAD"], cwd=worktree_dir)
        if r.returncode != 0:
            raise RuntimeError(f"Failed to generate worktree patch: {(r.stderr or r.stdout).strip()[:300]}")
        return r.stdout or "", list(changed_files)

    def _assert_clean_tracked_source(self, source_dir: Path) -> None:
        r = _run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=source_dir)
        if r.returncode != 0:
            raise RuntimeError(f"git status failed on source repo: {r.stderr.strip()}")
        dirty = [ln for ln in (r.stdout or "").splitlines() if ln.strip()]
        if dirty:
            raise RuntimeError(
                "主源码仓存在未提交的已跟踪文件改动，为防止冲突已中止发布：" + ", ".join(dirty[:5])
            )

    def publish_ticket(
        self,
        *,
        ticket_id: str,
        title: str,
        root_cause: str,
        fix_summary: str,
        worktree_dir: Path,
        changed_files: list[str],
        bump_version: bool = True,
        custom_version: str = "",
        publish_release: bool = True,
        dry_run: bool = False,
        on_event: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        emit = on_event or (lambda _t, _p: None)
        pub = self.cfg.publishing
        if pub.emergency_stop:
            raise RuntimeError("发布急停开关（emergency_stop）已开启，拒绝执行任何发布操作。")

        source_dir = Path(self.cfg.workspaces.source_repo_dir).resolve()
        if not (source_dir / ".git").exists():
            raise RuntimeError("未配置有效的温柔冒险主源码仓目录。")
        redactor = OutputRedactor([source_dir, worktree_dir], enabled=self.cfg.security.redact_paths)

        emit("publish_step", {"stage": "patch_audit", "message": "正在生成并复核隔离沙箱补丁..."})
        jail = WorkspaceJail(source_dir)
        patch_text, safe_files = self._collect_worktree_patch(worktree_dir, changed_files)
        if not patch_text.strip():
            raise RuntimeError("工作区补丁为空，没有可发布的改动。")
        audit = jail.audit_diff(patch_text, safe_files)
        if not audit.get("ok"):
            raise RuntimeError("终审安全红线拦截：" + "; ".join(audit.get("violations", [])))

        self._assert_clean_tracked_source(source_dir)
        if not dry_run:
            _ff_sync_repo(source_dir, pub.source_remote, pub.source_branch)

        ver_file = source_dir / "VERSION.txt"
        old_ver = ver_file.read_text(encoding="utf-8").strip() if ver_file.is_file() else ""
        if bump_version and old_ver:
            new_ver = custom_version.strip() or bump_patch_version(old_ver)
        else:
            new_ver = old_ver

        tmp_patch = Path(tempfile.gettempdir()) / f"wra_patch_{ticket_id}.diff"
        tmp_patch.write_text(patch_text, encoding="utf-8", newline="\n")
        try:
            chk = _run(["git", "apply", "--check", str(tmp_patch)], cwd=source_dir)
            if chk.returncode != 0:
                raise RuntimeError(f"补丁无法干净应用到主分支：{redactor.redact((chk.stderr or chk.stdout)[:400])}")

            if dry_run:
                return {
                    "ok": True,
                    "dry_run": True,
                    "old_version": old_ver,
                    "new_version": new_ver,
                    "changed_files": safe_files,
                    "message": f"Dry-run 校验通过：补丁可干净合入，计划版本 {old_ver} -> {new_ver}",
                }

            emit("publish_step", {"stage": "apply_source", "message": f"正在合入补丁到私有源码仓（{old_ver} -> {new_ver or old_ver}）..."})
            ap = _run(["git", "apply", str(tmp_patch)], cwd=source_dir)
            if ap.returncode != 0:
                raise RuntimeError(f"git apply 失败：{redactor.redact((ap.stderr or ap.stdout)[:400])}")
        finally:
            tmp_patch.unlink(missing_ok=True)

        today = datetime.now().strftime("%Y-%m-%d")
        touched_meta: list[str] = []
        if bump_version and new_ver and new_ver != old_ver:
            if ver_file.is_file():
                ver_file.write_text(new_ver + "\n", encoding="utf-8")
                touched_meta.append("VERSION.txt")
            um_file = source_dir / "update_manager.py"
            if um_file.is_file():
                um_txt = um_file.read_text(encoding="utf-8")
                um_new = re.sub(r"APP_VERSION\s*=\s*['\"][^'\"]+['\"]", f"APP_VERSION = '{new_ver}'", um_txt)
                um_file.write_text(um_new, encoding="utf-8")
                touched_meta.append("update_manager.py")
            cl_file = source_dir / "CHANGELOG.md"
            if cl_file.is_file():
                entry = (
                    f"## v{new_ver} ({today})\n\n"
                    f"### {title or 'AI 协助修复与质量核验更新'}\n\n"
                    f"- **`[普通版专属]` 工单 `{ticket_id}` 自动修复并经 7 大门禁核验通过**：\n"
                    f"  - **根因**：{root_cause or '见提交记录'}\n"
                    f"  - **修复**：{fix_summary or title}\n"
                    f"  - **涉及文件**：{', '.join(f'`{f}`' for f in safe_files[:12])}\n"
                )
                _prepend_changelog(cl_file, entry)
                touched_meta.append("CHANGELOG.md")

        stage_paths = sorted(set(safe_files + touched_meta))
        _run(["git", "add", "--"] + stage_paths, cwd=source_dir)
        commit_msg = f"fix(ai-support): {title or ticket_id} [ticket:{ticket_id}]"
        cm = _run(["git", "commit", "-m", commit_msg], cwd=source_dir)
        if cm.returncode != 0:
            raise RuntimeError(f"源码仓 git commit 失败：{redactor.redact((cm.stderr or cm.stdout)[:400])}")
        sha = (_run(["git", "rev-parse", "HEAD"], cwd=source_dir).stdout or "").strip()

        tag_name = f"v{new_ver}" if (bump_version and new_ver and new_ver != old_ver) else ""
        if tag_name:
            _run(["git", "tag", "-f", tag_name], cwd=source_dir)

        emit("publish_step", {"stage": "push_source", "message": f"正在推送提交 {sha[:8]} 到私有源码仓..."})
        push_r = _run(["git", "push", pub.source_remote, f"HEAD:{pub.source_branch}"], cwd=source_dir, timeout_s=120)
        if push_r.returncode != 0:
            raise RuntimeError(f"推送私有源码仓失败：{redactor.redact((push_r.stderr or push_r.stdout)[:400])}")
        if tag_name:
            _run(["git", "push", pub.source_remote, tag_name], cwd=source_dir, timeout_s=120)

        result: dict[str, Any] = {
            "ok": True,
            "ticket_id": ticket_id,
            "source_commit": sha,
            "source_repo": pub.source_repo_slug,
            "old_version": old_ver,
            "new_version": new_ver,
            "tag": tag_name,
            "release_published": False,
            "release_url": "",
            "installer_sha256": "",
        }

        # Track 2: Public release repo + Inno Setup Full & Patch installers + GitHub Release assets + latest.json
        if publish_release and new_ver:
            exe_path: Path | None = None
            sums_path: Path | None = None
            sha_hex = ""
            patch_exe_path: Path | None = None
            patch_sums_path: Path | None = None
            patch_sha_hex = ""
            py_exe = self.cfg.workspaces.resolved_python()
            out_dir = self.cfg.workspaces.resolved_installer_output_dir()
            installer_script = source_dir / "installer" / "build_installer.py"
            if pub.build_installer and installer_script.is_file():
                emit("publish_step", {"stage": "build_installer", "message": f"正在使用 Inno Setup 6 构建温柔冒险 {new_ver} 全量安装包..."})
                bld = _run([py_exe, str(installer_script)], cwd=source_dir, timeout_s=600)
                if bld.returncode != 0:
                    result["release_warning"] = f"安装包构建失败（源码已安全推送）：{redactor.redact((bld.stderr or bld.stdout)[-500:])}"
                    return result
                cand_exe = out_dir / f"温柔冒险-{new_ver}-Setup.exe"
                cand_sums = out_dir / f"温柔冒险-{new_ver}-SHA256SUMS.txt"
                if cand_exe.is_file():
                    exe_path = cand_exe
                    sha_hex = _sha256_file(exe_path)
                    result["installer_sha256"] = sha_hex
                if cand_sums.is_file():
                    sums_path = cand_sums

                patch_script = source_dir / "installer" / "build_patch.py"
                if patch_script.is_file():
                    emit("publish_step", {"stage": "build_patch", "message": f"正在构建温柔冒险 {new_ver} 轻量增量补丁包..."})
                    pbld = _run([py_exe, str(patch_script), "--patch-tag", new_ver], cwd=source_dir, timeout_s=300)
                    if pbld.returncode == 0:
                        cand_pexe = out_dir / f"温柔冒险-{new_ver}-Patch.exe"
                        cand_psums = out_dir / f"温柔冒险-{new_ver}-Patch-SHA256SUMS.txt"
                        if cand_pexe.is_file():
                            patch_exe_path = cand_pexe
                            patch_sha_hex = _sha256_file(patch_exe_path)
                            result["patch_sha256"] = patch_sha_hex
                        if cand_psums.is_file():
                            patch_sums_path = cand_psums

            # Upload GitHub Release assets BEFORE pushing latest.json so in-app auto-updater never hits 404
            if pub.upload_github_release and pub.release_repo_slug and tag_name:
                token = _read_github_token_via_git_credential(source_dir)
                if token:
                    emit("publish_step", {"stage": "github_release", "message": f"正在发布 GitHub Release {tag_name} 与安装包资产..."})
                    api_base = f"https://api.github.com/repos/{pub.release_repo_slug}/releases"
                    rel_body = (
                        f"## 温柔冒险 {new_ver}\n\n"
                        f"- **修复内容**：{fix_summary or title}\n"
                        f"- **根因摘要**：{root_cause or '详见更新日志'}\n"
                        + (f"- **增量补丁 SHA-256**：`{patch_sha_hex}`\n" if patch_sha_hex else "")
                        + (f"- **全量包 SHA-256**：`{sha_hex}`\n" if sha_hex else "")
                        + "\n> 完全免费使用，仅限学习交流，禁止传播。\n"
                    )
                    rel_obj = _github_api_json(
                        "POST",
                        api_base,
                        token,
                        {
                            "tag_name": tag_name,
                            "target_commitish": pub.release_branch,
                            "name": f"温柔冒险 {new_ver}",
                            "body": rel_body,
                            "draft": False,
                            "prerelease": False,
                        },
                    )
                    upload_tpl = str(rel_obj.get("upload_url") or "")
                    result["release_url"] = str(rel_obj.get("html_url") or "")
                    uploaded: list[str] = []
                    for local_file, asset_name in (
                        (exe_path, f"{pub.release_asset_prefix}-{new_ver}-Setup.exe"),
                        (sums_path, f"{pub.release_asset_prefix}-{new_ver}-SHA256SUMS.txt"),
                        (patch_exe_path, f"{pub.release_asset_prefix}-{new_ver}-Patch.exe"),
                        (patch_sums_path, f"{pub.release_asset_prefix}-{new_ver}-Patch-SHA256SUMS.txt"),
                    ):
                        if upload_tpl and local_file and local_file.is_file():
                            _github_upload_asset(upload_tpl, asset_name, local_file, token)
                            uploaded.append(asset_name)
                    result["uploaded_assets"] = uploaded
                    result["release_published"] = True
                else:
                    result["release_warning"] = "未检测到 GitHub API 凭证，已跳过 Release 资产上传（源码与文档已推送）。"

            rel_dir_raw = (self.cfg.workspaces.release_repo_dir or "").strip()
            if rel_dir_raw and Path(rel_dir_raw).is_dir() and (Path(rel_dir_raw) / ".git").exists():
                rel_dir = Path(rel_dir_raw).resolve()
                emit("publish_step", {"stage": "update_release_repo", "message": f"正在同步并更新公开分发仓 {pub.release_repo_slug}（含 latest.json 自动更新清单）..."})
                _ff_sync_repo(rel_dir, pub.release_remote, pub.release_branch)
                rel_cl = rel_dir / "CHANGELOG.md"
                rel_entry = (
                    f"## v{new_ver} ({today})\n\n"
                    f"- **{title or '用户反馈缺陷修复'}**：{fix_summary or root_cause or '修复已知问题并通过全部 7 项发布质量门禁校验。'}\n"
                    f"- **发行说明**：安装包与 SHA-256 校验值见 "
                    f"[Releases · v{new_ver}](https://github.com/{pub.release_repo_slug}/releases/tag/v{new_ver})。\n"
                )
                _prepend_changelog(rel_cl, rel_entry)
                if old_ver and new_ver != old_ver:
                    _update_release_readme(rel_dir / "README.md", old_ver, new_ver, sha_hex)
                for sp in (sums_path, patch_sums_path):
                    if sp and sp.is_file():
                        shutil.copy2(sp, rel_dir / sp.name)
                latest_file = rel_dir / "latest.json"
                if latest_file.is_file() or (exe_path and sha_hex) or (patch_exe_path and patch_sha_hex):
                    _update_latest_json(
                        latest_file,
                        new_ver=new_ver,
                        tag_name=tag_name or f"v{new_ver}",
                        release_slug=pub.release_repo_slug,
                        prefix=pub.release_asset_prefix,
                        title=title,
                        fix_summary=fix_summary,
                        root_cause=root_cause,
                        exe_path=exe_path,
                        sha_hex=sha_hex,
                        patch_exe_path=patch_exe_path,
                        patch_sha_hex=patch_sha_hex,
                    )
                _run(["git", "add", "-A"], cwd=rel_dir)
                _run(["git", "commit", "-m", f"docs: release 温柔冒险 {new_ver} ({title or ticket_id})"], cwd=rel_dir)
                rp = _run(["git", "push", pub.release_remote, f"HEAD:{pub.release_branch}"], cwd=rel_dir, timeout_s=120)
                if rp.returncode != 0:
                    result["release_warning"] = f"公开文档仓推送失败：{redactor.redact((rp.stderr or rp.stdout)[:300])}"

        if pub.notify_dsh_sessions_on_publish and not dry_run:
            try:
                emit("publish_step", {"stage": "session_sync", "message": "正在原生向本机活跃温柔冒险 DSH 会话播报版本同步通知..."})
                sync_res = DSHSessionSyncBridge(self.data_dir).broadcast_publish_result(
                    self.cfg,
                    result,
                    title=title,
                    root_cause=root_cause,
                    fix_summary=fix_summary,
                    changed_files=safe_files,
                    reason="auto_publish",
                )
                result["session_sync"] = sync_res
                emit("session_sync_done", sync_res)
            except Exception as exc:
                result["session_sync"] = {"ok": False, "error": str(exc)[:240]}

        emit("publish_done", result)
        return result

    def rollback_commit(self, commit_sha: str) -> dict[str, Any]:
        pub = self.cfg.publishing
        source_dir = Path(self.cfg.workspaces.source_repo_dir).resolve()
        self._assert_clean_tracked_source(source_dir)
        rv = _run(["git", "revert", "--no-edit", commit_sha], cwd=source_dir, timeout_s=60)
        if rv.returncode != 0:
            _run(["git", "revert", "--abort"], cwd=source_dir)
            raise RuntimeError(f"git revert 失败：{(rv.stderr or rv.stdout)[:300]}")
        new_sha = (_run(["git", "rev-parse", "HEAD"], cwd=source_dir).stdout or "").strip()
        ps = _run(["git", "push", pub.source_remote, f"HEAD:{pub.source_branch}"], cwd=source_dir, timeout_s=120)
        if ps.returncode != 0:
            raise RuntimeError(f"回滚推送失败：{(ps.stderr or ps.stdout)[:300]}")
        return {"ok": True, "reverted_commit": commit_sha, "revert_commit": new_sha}
