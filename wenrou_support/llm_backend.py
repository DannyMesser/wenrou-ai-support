"""Hardened LLM execution layer (sandboxed agy CLI & OpenAI-compatible HTTP)."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

from wenrou_support.config import AIConfig
from wenrou_support.security import build_agy_lockdown_settings, build_sanitized_env


_VALID_AGY_EFFORTS: tuple[str, ...] = ("low", "medium", "high", "xhigh")
_QWEN_THINK_OFF_EFFORTS: frozenset[str] = frozenset(
    {"", "none", "off", "false", "0", "low", "medium", "fast"}
)
_THINK_BLOCK_RE = re.compile(
    r"<(?:think|thought|reasoning)\b[^>]*>[\s\S]*?</(?:think|thought|reasoning)>",
    re.IGNORECASE,
)
_STRAY_CLOSE_THINK_RE = re.compile(
    r"^[\s\S]*?</(?:think|thought|reasoning)>",
    re.IGNORECASE,
)
_FENCED_BLOCK_RE = re.compile(
    r"```(?:json|JSON)?\s*([\s\S]*?)```",
)
_WIN_MAX_CMD_CHARS = 29000


@dataclass
class LLMResponse:
    """Normalized structured response returned by HardenedLLMClient."""

    ok: bool
    parsed: dict[str, Any]
    raw_text: str
    latency_ms: float
    backend: str
    model: str
    conversation_id: str = ""
    usage: dict[str, Any] = field(default_factory=dict)
    error: str = ""


def resolve_agy_executable() -> str | None:
    """Locate the Antigravity CLI (`agy`) binary on PATH or standard install paths."""
    override = (os.environ.get("WENROU_AGY_BIN") or "").strip()
    if override and Path(override).is_file():
        return str(Path(override).resolve())

    for name in ("agy", "agy.exe", "agy.EXE", "agy.cmd"):
        found = shutil.which(name)
        if found and Path(found).is_file():
            return found

    candidates: list[Path] = []
    local_app_data = (os.environ.get("LOCALAPPDATA") or "").strip()
    if local_app_data:
        candidates.append(Path(local_app_data) / "agy" / "bin" / "agy.EXE")
        candidates.append(Path(local_app_data) / "agy" / "bin" / "agy.exe")

    try:
        home = Path.home()
        candidates.append(home / "AppData" / "Local" / "agy" / "bin" / "agy.EXE")
        candidates.append(home / "AppData" / "Local" / "agy" / "bin" / "agy.exe")
        if os.name != "nt":
            candidates.append(home / ".local" / "bin" / "agy")
    except RuntimeError:
        pass

    if os.name != "nt":
        candidates.append(Path("/usr/local/bin/agy"))

    for cand in candidates:
        try:
            if cand.is_file():
                return str(cand)
        except OSError:
            continue

    return None


def _matches_required_keys(
    obj: dict[str, Any],
    required_keys: tuple[str, ...] | None,
) -> bool:
    if not required_keys:
        return True
    return all(k in obj for k in required_keys)


def _is_agy_envelope(obj: dict[str, Any]) -> bool:
    return (
        isinstance(obj, dict)
        and isinstance(obj.get("status"), str)
        and "response" in obj
    )


def _strip_reasoning_blocks(text: str) -> str:
    cleaned = _THINK_BLOCK_RE.sub("", text)
    if re.search(r"</(?:think|thought|reasoning)>", cleaned, re.IGNORECASE):
        cleaned = _STRAY_CLOSE_THINK_RE.sub("", cleaned)
    return cleaned.strip()


def _iter_balanced_json_dicts(text: str) -> list[dict[str, Any]]:
    """Scan text for JSON objects using stdlib JSONDecoder.raw_decode."""
    decoder = json.JSONDecoder()
    results: list[dict[str, Any]] = []
    pos = 0
    length = len(text)
    while pos < length:
        brace_idx = text.find("{", pos)
        if brace_idx < 0:
            break
        try:
            obj, end_idx = decoder.raw_decode(text, brace_idx)
        except json.JSONDecodeError:
            pos = brace_idx + 1
            continue
        if isinstance(obj, dict):
            results.append(obj)
            pos = end_idx
        else:
            pos = brace_idx + 1
    return results


def _unwrap_agy_candidate(
    obj: dict[str, Any],
    *,
    prefer_last: bool,
    required_keys: tuple[str, ...] | None,
    depth: int,
) -> dict[str, Any] | None:
    if depth > 4:
        return obj if _matches_required_keys(obj, required_keys) else None

    if _is_agy_envelope(obj):
        # If caller explicitly asked for envelope fields, keep the envelope.
        if required_keys and _matches_required_keys(obj, required_keys):
            return obj
        status_upper = str(obj.get("status") or "").strip().upper()
        resp_val = obj.get("response")
        if status_upper == "ERROR" and not resp_val:
            err = str(obj.get("error") or "agy returned ERROR status")
            raise ValueError(f"agy CLI envelope error: {err}")
        if isinstance(resp_val, dict):
            return _unwrap_agy_candidate(
                resp_val,
                prefer_last=prefer_last,
                required_keys=required_keys,
                depth=depth + 1,
            )
        if isinstance(resp_val, str) and resp_val.strip():
            return _extract_json_object_impl(
                resp_val,
                prefer_last=prefer_last,
                required_keys=required_keys,
                depth=depth + 1,
            )
        return None

    return obj if _matches_required_keys(obj, required_keys) else None


def _extract_json_object_impl(
    text: str,
    *,
    prefer_last: bool,
    required_keys: tuple[str, ...] | None,
    depth: int,
) -> dict[str, Any]:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Empty response text; expected JSON object")

    raw = text.strip()

    # Fast path: raw string is already a single JSON object.
    if raw.startswith("{") and raw.endswith("}"):
        try:
            direct = json.loads(raw)
        except json.JSONDecodeError:
            direct = None
        if isinstance(direct, dict):
            unwrapped = _unwrap_agy_candidate(
                direct,
                prefer_last=prefer_last,
                required_keys=required_keys,
                depth=depth,
            )
            if unwrapped is not None:
                return unwrapped

    cleaned = _strip_reasoning_blocks(raw)
    if cleaned and cleaned != raw and cleaned.startswith("{") and cleaned.endswith("}"):
        try:
            direct_clean = json.loads(cleaned)
        except json.JSONDecodeError:
            direct_clean = None
        if isinstance(direct_clean, dict):
            unwrapped = _unwrap_agy_candidate(
                direct_clean,
                prefer_last=prefer_last,
                required_keys=required_keys,
                depth=depth,
            )
            if unwrapped is not None:
                return unwrapped

    search_text = cleaned or raw

    # Second path: fenced ```json ... ``` blocks.
    fenced_matches: list[dict[str, Any]] = []
    for match in _FENCED_BLOCK_RE.finditer(search_text):
        block = match.group(1).strip()
        if not block:
            continue
        parsed_block: dict[str, Any] | None = None
        try:
            val = json.loads(block)
            if isinstance(val, dict):
                parsed_block = val
        except json.JSONDecodeError:
            sub_objs = _iter_balanced_json_dicts(block)
            if sub_objs:
                for cand in reversed(sub_objs) if prefer_last else sub_objs:
                    unwrapped = _unwrap_agy_candidate(
                        cand,
                        prefer_last=prefer_last,
                        required_keys=required_keys,
                        depth=depth,
                    )
                    if unwrapped is not None:
                        fenced_matches.append(unwrapped)
                continue
        if parsed_block is not None:
            unwrapped = _unwrap_agy_candidate(
                parsed_block,
                prefer_last=prefer_last,
                required_keys=required_keys,
                depth=depth,
            )
            if unwrapped is not None:
                fenced_matches.append(unwrapped)

    if fenced_matches:
        return fenced_matches[-1] if prefer_last else fenced_matches[0]

    # Third path: balanced JSON object scan across cleaned text.
    scanned: list[dict[str, Any]] = []
    for cand in _iter_balanced_json_dicts(search_text):
        unwrapped = _unwrap_agy_candidate(
            cand,
            prefer_last=prefer_last,
            required_keys=required_keys,
            depth=depth,
        )
        if unwrapped is not None:
            scanned.append(unwrapped)

    if scanned:
        return scanned[-1] if prefer_last else scanned[0]

    # Final fallback: if required_keys was requested and nested inside an outer object.
    if required_keys:
        nested: list[dict[str, Any]] = []
        for pos in range(len(search_text)):
            if search_text[pos] != "{":
                continue
            try:
                obj, _ = json.JSONDecoder().raw_decode(search_text, pos)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and _matches_required_keys(obj, required_keys):
                nested.append(obj)
        if nested:
            return nested[-1] if prefer_last else nested[0]

    preview = search_text[:180].replace("\n", " ")
    if required_keys:
        raise ValueError(
            f"No JSON object containing keys {required_keys!r} found in response: {preview!r}"
        )
    raise ValueError(f"No valid JSON object found in response: {preview!r}")


def extract_json_object(
    text: str,
    *,
    prefer_last: bool = False,
    required_keys: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Robustly extract a JSON dict from raw text, fenced blocks, think tags, or agy envelopes."""
    return _extract_json_object_impl(
        text,
        prefer_last=prefer_last,
        required_keys=required_keys,
        depth=0,
    )


def _should_pass_effort(model: str, effort: str) -> bool:
    eff = (effort or "").strip().lower()
    if eff not in _VALID_AGY_EFFORTS:
        return False
    m_low = (model or "").strip().lower()
    for level in _VALID_AGY_EFFORTS:
        if m_low.endswith(f"-{level}") and level != eff:
            return False
    return True


def _build_agy_prompt(
    system_prompt: str,
    user_prompt: str,
    *,
    resuming: bool,
) -> str:
    sys_txt = (system_prompt or "").strip()
    usr_txt = (user_prompt or "").strip()
    if resuming:
        if usr_txt:
            return usr_txt
        return sys_txt
    if sys_txt and usr_txt:
        return (
            "[SYSTEM INSTRUCTIONS]\n"
            f"{sys_txt}\n\n"
            "[USER REQUEST]\n"
            f"{usr_txt}\n\n"
            "[OUTPUT CONTRACT]\n"
            "Respond ONLY with a single valid JSON object. Do not call any tools."
        )
    return usr_txt or sys_txt


def _fit_prompt_for_cmdline(prompt: str, base_cmd: list[str]) -> str:
    if os.name != "nt":
        return prompt
    base_len = sum(len(arg) + 3 for arg in base_cmd) + 16
    budget = max(2048, _WIN_MAX_CMD_CHARS - base_len)
    if len(prompt) <= budget:
        return prompt
    marker = "\n\n...[truncated for Windows CLI command-line length limit]...\n\n"
    keep = max(512, budget - len(marker))
    head_len = int(keep * 0.65)
    tail_len = keep - head_len
    return prompt[:head_len] + marker + prompt[-tail_len:]


def _terminate_process_tree(proc: subprocess.Popen[str]) -> None:
    """Terminate a subprocess and its entire child tree cleanly."""
    if proc.poll() is not None:
        return
    pid = proc.pid
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
                creationflags=creationflags,
            )
        except Exception:
            pass
        try:
            proc.kill()
        except OSError:
            pass
    else:
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
    try:
        proc.communicate(timeout=3)
    except Exception:
        pass


def _default_cli_runner(
    cmd: list[str],
    cwd: str,
    env: dict[str, str],
    timeout_s: int,
) -> tuple[int, str, str]:
    popen_kwargs: dict[str, Any] = {
        "cwd": cwd,
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        flags |= getattr(subprocess, "CREATE_NO_WINDOW", 0)
        popen_kwargs["creationflags"] = flags
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **popen_kwargs)
    hard_timeout = max(5, int(timeout_s)) + min(15, max(5, int(timeout_s) // 3))
    try:
        stdout, stderr = proc.communicate(timeout=hard_timeout)
        return int(proc.returncode or 0), stdout or "", stderr or ""
    except subprocess.TimeoutExpired as exc:
        _terminate_process_tree(proc)
        raise TimeoutError(f"agy CLI timed out after {timeout_s}s") from exc
    except BaseException:
        _terminate_process_tree(proc)
        raise


def _normalize_cli_result(result: Any) -> tuple[int, str, str]:
    if isinstance(result, subprocess.CompletedProcess):
        return (
            int(result.returncode),
            str(result.stdout or ""),
            str(result.stderr or ""),
        )
    if isinstance(result, tuple) and len(result) == 3:
        rc, out, err = result
        return int(rc), str(out or ""), str(err or "")
    if isinstance(result, list) and len(result) == 3:
        rc, out, err = result
        return int(rc), str(out or ""), str(err or "")
    if isinstance(result, dict):
        rc = int(result.get("returncode", result.get("rc", 0)))
        out = str(result.get("stdout", ""))
        err = str(result.get("stderr", ""))
        return rc, out, err
    if isinstance(result, str):
        return 0, result, ""
    raise TypeError(f"Unsupported cli_runner return value: {type(result).__name__}")


def _build_chat_completions_url(base_url: str) -> str:
    cleaned = (base_url or "http://127.0.0.1:8080/v1").strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid openai_base_url: {base_url!r}")
    if cleaned.endswith("/chat/completions"):
        return cleaned
    if not parsed.path or parsed.path == "/":
        return f"{cleaned}/v1/chat/completions"
    return f"{cleaned}/chat/completions"


def _is_loopback_or_lan_url(url: str) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
    if not host:
        return False
    if host in ("localhost", "::1", "0.0.0.0"):
        return True
    if host.startswith(("127.", "10.", "192.168.", "169.254.")):
        return True
    if host.endswith((".local", ".lan")):
        return True
    m = re.fullmatch(r"172\.(\d{1,3})\.\d{1,3}\.\d{1,3}", host)
    if m and 16 <= int(m.group(1)) <= 31:
        return True
    return False


def _default_http_transport(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout_s: int,
) -> tuple[int, str]:
    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method="POST")
    if _is_loopback_or_lan_url(url):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    else:
        opener = urllib.request.build_opener()
    try:
        with opener.open(req, timeout=max(5, int(timeout_s))) as resp:
            status = int(getattr(resp, "status", 200))
            raw = resp.read().decode("utf-8", errors="replace")
            return status, raw
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        return int(exc.code), err_body


def _normalize_http_result(result: Any) -> tuple[int, str]:
    if isinstance(result, tuple) and len(result) == 2:
        code, body = result
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")
        elif isinstance(body, dict):
            body = json.dumps(body, ensure_ascii=False)
        return int(code), str(body or "")
    if isinstance(result, dict):
        return 200, json.dumps(result, ensure_ascii=False)
    if isinstance(result, bytes):
        return 200, result.decode("utf-8", errors="replace")
    if isinstance(result, str):
        return 200, result
    raise TypeError(f"Unsupported http_transport return value: {type(result).__name__}")


def _parse_agy_envelope(stdout: str) -> dict[str, Any] | None:
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
        if isinstance(obj, dict) and _is_agy_envelope(obj):
            return obj
    except json.JSONDecodeError:
        pass
    for cand in _iter_balanced_json_dicts(text):
        if _is_agy_envelope(cand):
            return cand
    return None


class PersistentAgySession:
    """Persistent hardened `agy --input-format stream-json --output-format stream-json` session.

    Streams arbitrarily large prompts over stdin (bypassing the 32 KB Windows command-line ceiling
    and unlocking Gemini Neon's full 1M-token context window) while preserving the exact same
    58-tool deny-all lockdown, empty scratch cwd, `--disable-slash-commands`, `--sandbox`, and
    sanitized environment as single-shot mode.
    """

    def __init__(self, ai_cfg: AIConfig, *, timeout_s: int | None = None) -> None:
        self.ai_cfg = ai_cfg
        self.model = (ai_cfg.model or "gemini-4-neon-medium").strip()
        self.effort = (ai_cfg.effort or "").strip().lower()
        self.default_timeout_s = max(15, int(timeout_s if timeout_s is not None else (ai_cfg.timeout_s or 300)))
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._jail_dir: str | None = None
        self._settings_path: Path | None = None
        self._stderr_lines: list[str] = []
        self._stderr_thread: threading.Thread | None = None
        self.conversation_id: str = ""
        self.turn_count: int = 0

    def __enter__(self) -> "PersistentAgySession":
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def _ensure_started(self, timeout_s: int) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        self.close()
        exe = resolve_agy_executable()
        if not exe:
            raise RuntimeError("Antigravity CLI (agy) executable not found")
        self._jail_dir = tempfile.mkdtemp(prefix="wra_agy_jail_")
        lockdown_payload = build_agy_lockdown_settings()
        fd, settings_name = tempfile.mkstemp(
            prefix=f"wra_agy_settings_{os.getpid()}_{threading.get_ident()}_",
            suffix=".json",
        )
        self._settings_path = Path(settings_name)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(lockdown_payload, fh, ensure_ascii=False, indent=2)

        cmd: list[str] = [exe, "--model", self.model]
        if _should_pass_effort(self.model, self.effort):
            cmd.extend(["--effort", self.effort])
        cmd.extend(
            [
                "--input-format",
                "stream-json",
                "--output-format",
                "stream-json",
                "--disable-slash-commands",
                "--sandbox",
                "--settings",
                str(self._settings_path),
                "--print-timeout",
                "0s",
            ]
        )
        popen_kwargs: dict[str, Any] = {
            "cwd": self._jail_dir,
            "env": build_sanitized_env(),
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if os.name == "nt":
            flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            popen_kwargs["creationflags"] = flags
        else:
            popen_kwargs["start_new_session"] = True

        self._stderr_lines = []
        self._proc = subprocess.Popen(cmd, **popen_kwargs)

        def _drain_stderr(stream: Any, sink: list[str]) -> None:
            try:
                for ln in stream:
                    if len(sink) < 80:
                        sink.append(ln.rstrip())
            except Exception:
                pass

        self._stderr_thread = threading.Thread(
            target=_drain_stderr,
            args=(self._proc.stderr, self._stderr_lines),
            daemon=True,
        )
        self._stderr_thread.start()
        self.turn_count = 0

    def send_turn(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        timeout_s: int | None = None,
    ) -> LLMResponse:
        t0 = time.perf_counter()
        eff_timeout = max(15, int(timeout_s if timeout_s is not None else self.default_timeout_s))
        with self._lock:
            try:
                self._ensure_started(eff_timeout)
            except Exception as exc:
                return LLMResponse(
                    ok=False,
                    parsed={},
                    raw_text="",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    backend="agy_cli",
                    model=self.model,
                    error=str(exc),
                )
            proc = self._proc
            assert proc is not None and proc.stdin is not None and proc.stdout is not None
            resuming = self.turn_count > 0
            prompt_text = _build_agy_prompt(system_prompt, user_prompt, resuming=resuming)
            ndjson_line = json.dumps({"event": "user", "message": {"content": prompt_text}}, ensure_ascii=False) + "\n"

            timed_out = threading.Event()

            def _on_timeout() -> None:
                timed_out.set()
                _terminate_process_tree(proc)

            hard_wait = eff_timeout + min(30, max(10, eff_timeout // 4))
            timer = threading.Timer(hard_wait, _on_timeout)
            timer.daemon = True
            timer.start()
            try:
                proc.stdin.write(ndjson_line)
                proc.stdin.flush()
                result_obj: dict[str, Any] | None = None
                for raw_line in proc.stdout:
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    if ev.get("conversation_id") and not self.conversation_id:
                        self.conversation_id = str(ev["conversation_id"]).strip()
                    if ev.get("event") == "result" and isinstance(ev.get("result"), dict):
                        result_obj = ev["result"]
                        break
            except Exception as exc:
                self.close()
                return LLMResponse(
                    ok=False,
                    parsed={},
                    raw_text="",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    backend="agy_cli",
                    model=self.model,
                    conversation_id=self.conversation_id,
                    error=f"agy stream-json error: {exc}",
                )
            finally:
                timer.cancel()

            if timed_out.is_set():
                self.close()
                return LLMResponse(
                    ok=False,
                    parsed={},
                    raw_text="",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    backend="agy_cli",
                    model=self.model,
                    conversation_id=self.conversation_id,
                    error=f"agy CLI timed out after {eff_timeout}s",
                )

            if result_obj is None:
                stderr_tail = " | ".join(self._stderr_lines[-5:])[:300]
                self.close()
                return LLMResponse(
                    ok=False,
                    parsed={},
                    raw_text="",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    backend="agy_cli",
                    model=self.model,
                    conversation_id=self.conversation_id,
                    error=stderr_tail or "agy stream-json closed before emitting result",
                )

            self.turn_count += 1
            if result_obj.get("conversation_id"):
                self.conversation_id = str(result_obj["conversation_id"]).strip()
            usage = dict(result_obj["usage"]) if isinstance(result_obj.get("usage"), dict) else {}
            status_upper = str(result_obj.get("status") or "").strip().upper()
            resp_field = result_obj.get("response")
            if status_upper == "ERROR" and not resp_field:
                err_msg = str(result_obj.get("error") or "agy returned ERROR")
                return LLMResponse(
                    ok=False,
                    parsed={},
                    raw_text="",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    backend="agy_cli",
                    model=self.model,
                    conversation_id=self.conversation_id,
                    usage=usage,
                    error=err_msg,
                )
            if isinstance(resp_field, dict):
                return LLMResponse(
                    ok=True,
                    parsed=resp_field,
                    raw_text=json.dumps(resp_field, ensure_ascii=False),
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    backend="agy_cli",
                    model=self.model,
                    conversation_id=self.conversation_id,
                    usage=usage,
                )
            raw_text = str(resp_field or "")
            try:
                parsed = extract_json_object(raw_text)
                return LLMResponse(
                    ok=True,
                    parsed=parsed,
                    raw_text=raw_text,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    backend="agy_cli",
                    model=self.model,
                    conversation_id=self.conversation_id,
                    usage=usage,
                )
            except ValueError as exc:
                return LLMResponse(
                    ok=False,
                    parsed={},
                    raw_text=raw_text,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    backend="agy_cli",
                    model=self.model,
                    conversation_id=self.conversation_id,
                    usage=usage,
                    error=str(exc),
                )

    def abort(self) -> None:
        """Immediately terminate any in-flight subprocess without waiting for self._lock."""
        proc = self._proc
        if proc is not None and proc.poll() is None:
            _terminate_process_tree(proc)

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None:
            try:
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.close()
            except Exception:
                pass
            if proc.poll() is None:
                _terminate_process_tree(proc)
        if self._settings_path is not None:
            try:
                self._settings_path.unlink(missing_ok=True)
            except OSError:
                pass
            self._settings_path = None
        if self._jail_dir is not None:
            shutil.rmtree(self._jail_dir, ignore_errors=True)
            self._jail_dir = None


class _FallbackLLMSession:
    """Session adapter delegating to HardenedLLMClient.chat_json (for mocks & openai_compat)."""

    def __init__(self, client: "HardenedLLMClient", ai_cfg: AIConfig) -> None:
        self._client = client
        self._ai_cfg = ai_cfg
        self.conversation_id = ""
        self.is_persistent = False

    def __enter__(self) -> "_FallbackLLMSession":
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def send_turn(self, system_prompt: str, user_prompt: str, *, timeout_s: int | None = None) -> LLMResponse:
        resp = self._client.chat_json(
            self._ai_cfg,
            system_prompt,
            user_prompt,
            conversation_id=self.conversation_id,
            timeout_s=timeout_s,
        )
        if resp.conversation_id:
            self.conversation_id = resp.conversation_id
        return resp

    def abort(self) -> None:
        """Immediately terminate any in-flight subprocess without waiting for self._lock."""
        proc = self._proc
        if proc is not None and proc.poll() is None:
            _terminate_process_tree(proc)

    def close(self) -> None:
        pass


class HardenedLLMClient:
    """Thread-safe LLM client enforcing strict tool lockdown for agy CLI and clean HTTP for local LLMs."""

    def __init__(
        self,
        cli_runner: Callable[..., Any] | None = None,
        http_transport: Callable[..., Any] | None = None,
    ) -> None:
        self._cli_runner = cli_runner
        self._http_transport = http_transport

    @staticmethod
    def verify_lockdown_payload() -> dict[str, Any]:
        """Expose active agy CLI lockdown settings metadata for auditing and UI health checks."""
        settings = build_agy_lockdown_settings()
        perms = (
            settings.get("permissions")
            if isinstance(settings.get("permissions"), dict)
            else {}
        )
        deny_list = perms.get("deny") if isinstance(perms.get("deny"), list) else []
        allow_list = perms.get("allow") if isinstance(perms.get("allow"), list) else []
        ask_list = perms.get("ask") if isinstance(perms.get("ask"), list) else []
        sandbox_flag = bool(settings.get("enableTerminalSandbox", False))
        tool_permission = str(settings.get("toolPermission") or "")
        return {
            "ok": bool(
                sandbox_flag
                and tool_permission == "strict"
                and len(deny_list) >= 50
                and len(allow_list) == 0
                and len(ask_list) == 0
            ),
            "denied_tool_count": len(deny_list),
            "allow_count": len(allow_list),
            "ask_count": len(ask_list),
            "enable_terminal_sandbox": sandbox_flag,
            "sandbox": sandbox_flag,
            "tool_permission": tool_permission,
            "toolPermission": tool_permission,
            "disable_slash_commands": True,
            "cli_sandbox_flag": True,
            "isolated_scratch_cwd": True,
            "sanitized_env": True,
            "transport": "stream-json-stdin",
            "context_window_tokens": 1048576,
        }

    def open_session(self, ai_cfg: AIConfig, *, timeout_s: int | None = None) -> Any:
        """Open a multi-turn session; uses persistent stream-json stdin for real agy CLI (1M ctx)."""
        backend = (ai_cfg.backend or "agy_cli").strip().lower()
        if backend == "agy_cli" and self._cli_runner is None:
            sess = PersistentAgySession(ai_cfg, timeout_s=timeout_s)
            sess.is_persistent = True  # type: ignore[attr-defined]
            return sess
        return _FallbackLLMSession(self, ai_cfg)

    def chat_json(
        self,
        ai_cfg: AIConfig,
        system_prompt: str,
        user_prompt: str,
        *,
        conversation_id: str = "",
        timeout_s: int | None = None,
    ) -> LLMResponse:
        """Execute a structured JSON turn against the configured hardened backend."""
        backend = (ai_cfg.backend or "agy_cli").strip().lower()
        effective_timeout = max(
            5,
            int(timeout_s if timeout_s is not None else (ai_cfg.timeout_s or 120)),
        )
        if backend == "openai_compat":
            return self._chat_openai_compat(
                ai_cfg,
                system_prompt,
                user_prompt,
                timeout_s=effective_timeout,
            )
        return self._chat_agy_cli(
            ai_cfg,
            system_prompt,
            user_prompt,
            conversation_id=(conversation_id or "").strip(),
            timeout_s=effective_timeout,
        )

    def _run_single_agy_turn(
        self,
        *,
        exe: str,
        model: str,
        effort: str,
        prompt: str,
        conversation_id: str,
        timeout_s: int,
    ) -> tuple[bool, dict[str, Any], str, str, dict[str, Any], str, bool]:
        """Run one isolated agy -p turn.

        Returns (ok, parsed, raw_text, out_conv_id, usage, error_msg, timed_out).
        """
        jail_dir = tempfile.mkdtemp(prefix="wra_agy_jail_")
        settings_path: Path | None = None
        try:
            lockdown_payload = build_agy_lockdown_settings()
            fd, settings_name = tempfile.mkstemp(
                prefix=f"wra_agy_settings_{os.getpid()}_{threading.get_ident()}_",
                suffix=".json",
            )
            settings_path = Path(settings_name)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(lockdown_payload, fh, ensure_ascii=False, indent=2)

            cmd: list[str] = [
                exe,
                "--model",
                model,
            ]
            if _should_pass_effort(model, effort):
                cmd.extend(["--effort", effort])
            cmd.extend(
                [
                    "--output-format",
                    "json",
                    "--disable-slash-commands",
                    "--sandbox",
                    "--settings",
                    str(settings_path),
                    "--print-timeout",
                    f"{timeout_s}s",
                ]
            )
            if conversation_id:
                cmd.extend(["--conversation", conversation_id])

            safe_prompt = _fit_prompt_for_cmdline(prompt, cmd)
            cmd.extend(["-p", safe_prompt])

            env = build_sanitized_env()
            runner = self._cli_runner or _default_cli_runner

            try:
                raw_result = runner(cmd, jail_dir, env, timeout_s)
            except TimeoutError as exc:
                return False, {}, "", conversation_id, {}, str(exc), True
            except Exception as exc:
                return False, {}, "", conversation_id, {}, f"agy invocation failed: {exc}", False

            rc, stdout, stderr = _normalize_cli_result(raw_result)
            envelope = _parse_agy_envelope(stdout)

            out_conv_id = conversation_id
            usage: dict[str, Any] = {}
            raw_text = stdout.strip()

            if envelope is not None:
                env_conv = str(envelope.get("conversation_id") or "").strip()
                if env_conv:
                    out_conv_id = env_conv
                if isinstance(envelope.get("usage"), dict):
                    usage = dict(envelope["usage"])
                status_upper = str(envelope.get("status") or "").strip().upper()
                resp_field = envelope.get("response")
                if status_upper == "ERROR" or (rc != 0 and not resp_field):
                    err_detail = str(
                        envelope.get("error")
                        or stderr.strip()
                        or f"agy returned status={status_upper or rc}"
                    )
                    return False, {}, raw_text, out_conv_id, usage, err_detail, False

                if isinstance(resp_field, dict):
                    return (
                        True,
                        resp_field,
                        json.dumps(resp_field, ensure_ascii=False),
                        out_conv_id,
                        usage,
                        "",
                        False,
                    )

                raw_text = str(resp_field or "")
                try:
                    parsed = extract_json_object(raw_text)
                    return True, parsed, raw_text, out_conv_id, usage, "", False
                except ValueError as exc:
                    return False, {}, raw_text, out_conv_id, usage, str(exc), False

            if rc != 0:
                err_detail = stderr.strip() or stdout.strip()[:300] or f"agy exited with code {rc}"
                return False, {}, raw_text, out_conv_id, usage, err_detail, False

            try:
                parsed = extract_json_object(raw_text)
                return True, parsed, raw_text, out_conv_id, usage, "", False
            except ValueError as exc:
                return False, {}, raw_text, out_conv_id, usage, str(exc), False
        finally:
            if settings_path is not None:
                try:
                    settings_path.unlink(missing_ok=True)
                except OSError:
                    pass
            shutil.rmtree(jail_dir, ignore_errors=True)

    def _chat_agy_cli(
        self,
        ai_cfg: AIConfig,
        system_prompt: str,
        user_prompt: str,
        *,
        conversation_id: str,
        timeout_s: int,
    ) -> LLMResponse:
        # Real agy CLI without custom test runner uses stream-json stdin so arbitrarily large
        # prompts (up to 1M tokens) never hit Windows 32 KB command-line truncation.
        if self._cli_runner is None and not conversation_id:
            with PersistentAgySession(ai_cfg, timeout_s=timeout_s) as sess:
                return sess.send_turn(system_prompt, user_prompt, timeout_s=timeout_s)

        t0 = time.perf_counter()
        model = (ai_cfg.model or "gemini-4-neon-medium").strip()
        effort = (ai_cfg.effort or "").strip().lower()

        exe = resolve_agy_executable()
        if not exe:
            if self._cli_runner is not None:
                exe = "agy"
            else:
                return LLMResponse(
                    ok=False,
                    parsed={},
                    raw_text="",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    backend="agy_cli",
                    model=model,
                    conversation_id="",
                    usage={},
                    error="Antigravity CLI (agy) executable not found",
                )

        if conversation_id:
            resume_prompt = _build_agy_prompt(system_prompt, user_prompt, resuming=True)
            ok, parsed, raw_text, out_conv, usage, err, timed_out = self._run_single_agy_turn(
                exe=exe,
                model=model,
                effort=effort,
                prompt=resume_prompt,
                conversation_id=conversation_id,
                timeout_s=timeout_s,
            )
            if ok or timed_out:
                return LLMResponse(
                    ok=ok,
                    parsed=parsed,
                    raw_text=raw_text,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    backend="agy_cli",
                    model=model,
                    conversation_id=out_conv,
                    usage=usage,
                    error=err,
                )

        fresh_prompt = _build_agy_prompt(system_prompt, user_prompt, resuming=False)
        ok, parsed, raw_text, out_conv, usage, err, _ = self._run_single_agy_turn(
            exe=exe,
            model=model,
            effort=effort,
            prompt=fresh_prompt,
            conversation_id="",
            timeout_s=timeout_s,
        )
        return LLMResponse(
            ok=ok,
            parsed=parsed,
            raw_text=raw_text,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            backend="agy_cli",
            model=model,
            conversation_id=out_conv,
            usage=usage,
            error=err,
        )

    def _chat_openai_compat(
        self,
        ai_cfg: AIConfig,
        system_prompt: str,
        user_prompt: str,
        *,
        timeout_s: int,
    ) -> LLMResponse:
        t0 = time.perf_counter()
        model = (ai_cfg.openai_model or "qwen4-35b-a3b-ud-q4_k_xl").strip()
        try:
            url = _build_chat_completions_url(ai_cfg.openai_base_url)
        except ValueError as exc:
            return LLMResponse(
                ok=False,
                parsed={},
                raw_text="",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                backend="openai_compat",
                model=model,
                error=str(exc),
            )

        messages: list[dict[str, str]] = []
        if (system_prompt or "").strip():
            messages.append({"role": "system", "content": system_prompt.strip()})
        messages.append({"role": "user", "content": (user_prompt or "").strip()})

        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": 0.1,
            "stream": False,
        }
        effort = (ai_cfg.effort or "").strip().lower()
        used_template_kwargs = False
        if "qwen" in model.lower() and effort in _QWEN_THINK_OFF_EFFORTS:
            payload["chat_template_kwargs"] = {"enable_thinking": False}
            used_template_kwargs = True

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        api_key = (ai_cfg.openai_api_key or "").strip()
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        transport = self._http_transport or _default_http_transport

        try:
            status_code, body_text = _normalize_http_result(
                transport(url, headers, payload, timeout_s)
            )
            if used_template_kwargs and status_code in (400, 422):
                retry_payload = dict(payload)
                retry_payload.pop("chat_template_kwargs", None)
                status_code, body_text = _normalize_http_result(
                    transport(url, headers, retry_payload, timeout_s)
                )
        except Exception as exc:
            return LLMResponse(
                ok=False,
                parsed={},
                raw_text="",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                backend="openai_compat",
                model=model,
                error=f"OpenAI-compatible HTTP request failed: {exc}",
            )

        if status_code < 200 or status_code >= 300:
            return LLMResponse(
                ok=False,
                parsed={},
                raw_text=body_text[:1000],
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                backend="openai_compat",
                model=model,
                error=f"HTTP {status_code}: {body_text[:300]}",
            )

        try:
            body_json = json.loads(body_text)
        except json.JSONDecodeError as exc:
            return LLMResponse(
                ok=False,
                parsed={},
                raw_text=body_text[:1000],
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                backend="openai_compat",
                model=model,
                error=f"Invalid JSON from endpoint: {exc}",
            )

        usage: dict[str, Any] = {}
        content_text = ""
        if isinstance(body_json, dict):
            if isinstance(body_json.get("usage"), dict):
                usage = dict(body_json["usage"])
            choices = body_json.get("choices")
            if isinstance(choices, list) and choices:
                first = choices[0] if isinstance(choices[0], dict) else {}
                msg = first.get("message") if isinstance(first.get("message"), dict) else {}
                raw_content = msg.get("content")
                if isinstance(raw_content, list):
                    parts = [
                        str(item.get("text", ""))
                        for item in raw_content
                        if isinstance(item, dict)
                    ]
                    content_text = "".join(parts)
                elif isinstance(raw_content, str):
                    content_text = raw_content
                if not content_text.strip():
                    fallback = msg.get("reasoning_content") or first.get("text") or ""
                    content_text = str(fallback)
            elif "response" in body_json and isinstance(body_json["response"], str):
                content_text = body_json["response"]

        try:
            parsed = extract_json_object(content_text)
        except ValueError as exc:
            return LLMResponse(
                ok=False,
                parsed={},
                raw_text=content_text,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                backend="openai_compat",
                model=model,
                usage=usage,
                error=str(exc),
            )

        return LLMResponse(
            ok=True,
            parsed=parsed,
            raw_text=content_text,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            backend="openai_compat",
            model=model,
            conversation_id="",
            usage=usage,
            error="",
        )

    def ping(self, ai_cfg: AIConfig, timeout_s: int = 45) -> dict[str, Any]:
        """Verify backend reachability with a minimal JSON echo ping."""
        resp = self.chat_json(
            ai_cfg,
            system_prompt="You are a health check endpoint. Reply ONLY with valid raw JSON.",
            user_prompt='Reply ONLY with this exact JSON object: {"ok": true, "echo": "pong"}',
            timeout_s=max(5, int(timeout_s)),
        )
        echo_val = resp.parsed.get("echo", "") if isinstance(resp.parsed, dict) else ""
        ping_ok = bool(
            resp.ok
            and isinstance(resp.parsed, dict)
            and resp.parsed.get("ok") is True
            and str(echo_val).strip().lower() == "pong"
        )
        error_msg = ""
        if not ping_ok:
            error_msg = resp.error or f"Unexpected ping response: {resp.raw_text[:200]}"
        result: dict[str, Any] = {
            "ok": ping_ok,
            "backend": resp.backend,
            "model": resp.model,
            "latency_ms": round(resp.latency_ms, 2),
            "echo": echo_val,
            "conversation_id": resp.conversation_id,
            "usage": resp.usage,
            "error": error_msg,
        }
        if resp.backend == "agy_cli":
            result["lockdown"] = self.verify_lockdown_payload()
        return result


__all__ = [
    "HardenedLLMClient",
    "LLMResponse",
    "extract_json_object",
    "resolve_agy_executable",
]
