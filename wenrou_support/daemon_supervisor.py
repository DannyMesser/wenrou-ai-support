"""Detached background supervisor for WenRou AI Support Studio + optional Cloudflare Tunnel.

Designed to run via `pythonw.exe -m wenrou_support.daemon_supervisor` completely detached
from any terminal/agent Job Object, keeping port 18960 and the HTTPS tunnel alive 24x7.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from .config import PROJECT_ROOT

_URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.IGNORECASE)


def _popen_flags() -> int:
    if os.name == "nt":
        return getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    return 0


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
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
        )
        return str(pid) in (r.stdout or "")
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _extract_tunnel_url(log_path: Path) -> str:
    if not log_path.is_file():
        return ""
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    hits = _URL_RE.findall(text)
    return hits[-1] if hits else ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WenRou AI Support Studio detached supervisor")
    parser.add_argument("--config", default=str(PROJECT_ROOT / "config.local.json"))
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=18960)
    parser.add_argument("--with-tunnel", action="store_true", help="Also supervise data/bin/cloudflared.exe")
    args = parser.parse_args(argv)

    data_dir = PROJECT_ROOT / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    pid_file = data_dir / "supervisor.pid"
    if pid_file.is_file():
        try:
            old_pid = int(pid_file.read_text(encoding="utf-8").strip())
            if old_pid != os.getpid() and _pid_alive(old_pid):
                return 0
        except Exception:
            pass
    pid_file.write_text(str(os.getpid()), encoding="utf-8")

    sup_log = data_dir / "supervisor.log"
    srv_log = data_dir / "server.log"
    tun_log = data_dir / "tunnel.log"
    url_file = data_dir / "tunnel_url.txt"

    def log(msg: str) -> None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(sup_log, "a", encoding="utf-8") as fh:
            fh.write(f"[{ts}] {msg}\n")

    py_exe = sys.executable
    cf_bin = data_dir / "bin" / "cloudflared.exe"
    srv_proc: subprocess.Popen[bytes] | None = None
    tun_proc: subprocess.Popen[bytes] | None = None
    last_url = ""

    log(f"Supervisor started pid={os.getpid()} py={py_exe} port={args.port} with_tunnel={args.with_tunnel}")

    try:
        while True:
            if srv_proc is None or srv_proc.poll() is not None:
                if srv_proc is not None:
                    log(f"Server PID={srv_proc.pid} exited rc={srv_proc.returncode}; restarting in 2s...")
                    time.sleep(2.0)
                srv_cmd = [
                    py_exe,
                    str(PROJECT_ROOT / "run_server.py"),
                    "--config",
                    args.config,
                    "--host",
                    args.host,
                    "--port",
                    str(args.port),
                    "--log-file",
                    str(srv_log),
                ]
                srv_proc = subprocess.Popen(
                    srv_cmd,
                    cwd=str(PROJECT_ROOT),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=_popen_flags(),
                )
                log(f"Started server PID={srv_proc.pid}")

            if args.with_tunnel and cf_bin.is_file():
                if tun_proc is None or tun_proc.poll() is not None:
                    if tun_proc is not None:
                        log(f"Tunnel PID={tun_proc.pid} exited rc={tun_proc.returncode}; restarting in 3s...")
                        time.sleep(3.0)
                    try:
                        tun_log.write_text("", encoding="utf-8")
                    except OSError:
                        pass
                    tun_cmd = [
                        str(cf_bin),
                        "tunnel",
                        "--url",
                        f"http://127.0.0.1:{args.port}",
                        "--protocol",
                        "http2",
                        "--no-autoupdate",
                        "--logfile",
                        str(tun_log),
                    ]
                    tun_proc = subprocess.Popen(
                        tun_cmd,
                        cwd=str(PROJECT_ROOT),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        creationflags=_popen_flags(),
                    )
                    log(f"Started cloudflared PID={tun_proc.pid}")

                cur_url = _extract_tunnel_url(tun_log)
                if cur_url and cur_url != last_url:
                    last_url = cur_url
                    url_file.write_text(cur_url + "\n", encoding="utf-8")
                    log(f"Active public tunnel URL: {cur_url}")

            time.sleep(2.0)
    finally:
        for p in (srv_proc, tun_proc):
            if p is not None and p.poll() is None:
                try:
                    p.terminate()
                except Exception:
                    pass
        try:
            pid_file.unlink(missing_ok=True)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
