"""CLI entrypoint for WenRou AI Support & Auto-Fix Studio."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import webbrowser

from wenrou_support.config import ConfigManager, PROJECT_ROOT
from wenrou_support.llm_backend import HardenedLLMClient, resolve_agy_executable
from wenrou_support.security import WorkspaceJail
from wenrou_support.server import create_server


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(description="WenRou AI Support & Auto-Fix Studio")
    parser.add_argument(
        "--config",
        default=str(PROJECT_ROOT / "config.local.json"),
        help="Path to JSON configuration file (default: config.local.json)",
    )
    parser.add_argument("--host", default=None, help="Override bind host")
    parser.add_argument("--port", type=int, default=None, help="Override bind port")
    parser.add_argument("--log-file", default=None, help="Optional UTF-8 log file (recommended under pythonw.exe)")
    parser.add_argument("--open", action="store_true", help="Open browser UI on startup")
    parser.add_argument("--selfcheck", action="store_true", help="Verify config, sandbox jail, and agy CLI then exit")
    args = parser.parse_args(argv)

    if args.log_file:
        lf = Path(args.log_file)
        lf.parent.mkdir(parents=True, exist_ok=True)
        fh = open(lf, "a", encoding="utf-8", buffering=1)
        sys.stdout = fh
        sys.stderr = fh
    elif sys.stdout is None or sys.stderr is None:
        devnull = open(os.devnull, "w", encoding="utf-8")
        if sys.stdout is None:
            sys.stdout = devnull
        if sys.stderr is None:
            sys.stderr = devnull

    cfg_path = Path(args.config)
    if not cfg_path.is_file():
        example = PROJECT_ROOT / "config.example.json"
        if example.is_file():
            cfg_path.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")

    cfg_mgr = ConfigManager(cfg_path)
    cfg = cfg_mgr.get()

    if args.selfcheck:
        lock = HardenedLLMClient.verify_lockdown_payload()
        src_ok = bool(cfg.workspaces.source_repo_dir and Path(cfg.workspaces.source_repo_dir).is_dir())
        rel_ok = bool(cfg.workspaces.release_repo_dir and Path(cfg.workspaces.release_repo_dir).is_dir())
        if src_ok:
            jail = WorkspaceJail(
                cfg.workspaces.source_repo_dir,
                cfg.workspaces.release_repo_dir if rel_ok else None,
            )
            src_count = len(jail.iter_safe_files("source", max_files=50))
        else:
            src_count = 0
        print(
            f"[SELFCHECK OK] backend={cfg.ai.backend} model={cfg.ai.model} "
            f"agy_cli={bool(resolve_agy_executable())} denied_native_tools={lock['denied_tool_count']} "
            f"source_ok={src_ok} (sample_files={src_count}) release_ok={rel_ok}"
        )
        return 0

    srv = create_server(cfg_mgr, host=args.host, port=args.port)
    bind_host, bind_port = srv.server_address[:2]
    display_host = "127.0.0.1" if bind_host in ("0.0.0.0", "") else bind_host
    url = f"http://{display_host}:{bind_port}/"
    print(f"[WenRou AI Support Studio] Listening on http://{bind_host}:{bind_port}/")
    print(f"  - Local UI       : {url}")
    print(f"  - AI Engine      : {cfg.ai.backend} / {cfg.ai.model if cfg.ai.backend == 'agy_cli' else cfg.ai.openai_model}")
    print(f"  - Sandbox Jail   : STRICT WenRou-Only (native agy tools denied={HardenedLLMClient.verify_lockdown_payload()['denied_tool_count']})")
    print(f"  - Auto-Publish   : {'ON' if cfg.publishing.auto_publish_after_verify else 'OFF (Admin approval required)'}")
    print(f"  - Admin Token FP : {cfg_mgr.admin_token_fingerprint()} (stored in {cfg_path.name})")

    if args.open:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[WenRou AI Support Studio] Shutting down cleanly...")
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
