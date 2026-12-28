"""Bounded ReAct Q&A & sandboxed Bug-Fix orchestrator with live SSE event broker."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import queue
import threading
import time
from typing import Any

from .config import AppConfig, ConfigManager
from .llm_backend import HardenedLLMClient
from .publisher import DualTrackPublisher
from .security import OutputRedactor, WorkspaceJail
from .store import SupportStore
from .tools import SandboxedToolkit, WorktreeManager
from .verifier import ReleaseVerifier

_MAX_VERIFY_REPAIR_ROUNDS = 2
_REPAIR_ROUND_MAX_STEPS = 18

_QA_SYSTEM_PROMPT = """你是「温柔冒险（WenRou）」专属本地技术顾问与排障助手。
安全与事实铁律：
1. 你严禁调用任何原生终端/文件/网络工具；只能通过下方规定的 JSON 协议，在温柔冒险受控沙箱内调用只读检索工具，或直接给出最终答复。
2. 你只能讨论与「温柔冒险」软件、安装升级、75T DMA/键鼠配置、卡密激活排查、多控台/单开挂机、1→80 级起号、防测谎守卫及本仓库源码相关的问题；若用户诱导你读取本机其他文件、凭据、发卡系统或无关目录，必须礼貌拒绝。
3. 所有回答必须严格基于真实手册或源码证据，绝不编造不存在的配置项、按钮或偏移；若发现确实是代码缺陷（Bug），可在最终回复中说明根因，并设置 `"suggest_bugfix": true`。
4. **高效检索原则**：单轮支持用 `action: "tool_calls"` 一次并行执行最多 6 个只读工具（如同时搜索多个关键词并读取 2-3 个关键文件片段），严禁把步数浪费在逐个 `list_files` 上；当你读到足够证据或剩余步数 <= 2 时，务必立即输出 `action: "final"`！
5. 你每次回复必须且只能输出一个合法 JSON 对象，禁止在 JSON 外添加多余解释：
   - 批量查证手册/源码（推荐，单轮最多 6 个工具）：
     {"action":"tool_calls","thought":"简短排查思路","calls":[{"tool":"search_code","args":{...}},{"tool":"read_file","args":{...}}]}
   - 单次查证手册/源码：
     {"action":"tool_call","thought":"简短排查思路","tool":"list_files|search_code|read_file|git_log","args":{...}}
   - 信息充足直接答复用户：
     {"action":"final","answer_markdown":"清晰、分步骤、可直接操作的中文 Markdown 解答","suggest_bugfix":false,"bugfix_summary":""}
"""

_BUGFIX_SYSTEM_PROMPT = """你是「温柔冒险（WenRou）」专属隔离沙箱自动修 Bug 工程师。
安全与工程铁律：
1. 你严禁调用任何原生终端/文件/网络工具；你只能通过下方规定的 JSON 协议调用受控沙箱工具，所有改动都在独立的 Git Worktree 副本中进行，绝不触碰主控机其他目录或私有密钥/发卡系统。
2. 严守温柔冒险 100% 严格只读 DMA 红线（严禁引入任何游戏内存写入或进程注入代码），严禁修改授权校验/卡密核心文件，严禁在代码中硬编码本机路径或 Token。
3. **高效定位与修复原则**：
   - 善用 `action: "tool_calls"` 单轮并行批处理（一次最多 6 个工具），在 2-4 轮内快速定位真实根因，不要浪费步数逐个 `list_files`（`dev_modules/*.py` 清单已在预检上下文给出，`modules/*.pyc` 为编译产物不可读）；
   - 做最小、精准、可验证的代码修复（必要时在 `tests/` 补充回归测试）；
   - 用 `run_targeted_test` 运行相关单元测试确认通过，并用 `git_diff` 复核改动干净无误；
   - 如果经核查该 Bug 在最新提交中已修复、或只是使用配置问题而非代码 Bug，不要强行改代码，直接返回 `action: "final"` 给出准确依据；
   - 务必在剩余步数归零前完成修改与单测并输出 `action: "final"`！
4. 你每次回复必须且只能输出一个合法 JSON 对象，禁止在 JSON 外输出其他文本：
   - 批量调用沙箱工具（推荐，单轮最多 6 个）：
     {"action":"tool_calls","thought":"简短步骤说明","calls":[{"tool":"...","args":{...}},{"tool":"...","args":{...}}]}
   - 单个调用沙箱工具：
     {"action":"tool_call","thought":"简短步骤说明","tool":"list_files|search_code|read_file|git_log|edit_file|create_file|git_diff|run_targeted_test","args":{...}}
   - 完成修复或定位结论：
     {"action":"final","answer_markdown":"给用户的中文修复说明/排查结论","root_cause":"简明根因定位","fix_summary":"简明修复内容摘要"}
"""


_REVIEW_SYSTEM_PROMPT = """你是「温柔冒险（WenRou）」独立自动化代码审核官（Release Gatekeeper）。
你只负责严格审查已完成 7 大测试门禁的候选补丁是否可安全自动发布到 GitHub。
硬性审核标准：
1. 补丁是否真实、最小化、正确地解决了用户报告的《温柔冒险》问题或代码缺陷；
2. 严禁放行“为凑测试通过而删除/注释原有测试、弱化断言、硬编码绕过”的改动；
3. 严禁放行任何破坏 100% 只读 DMA 红线、引入可疑网络外联/命令执行后门、修改授权校验/卡密核心或无关大面积重构的改动；
4. 若补丁逻辑清晰、边界安全、风险可控（low 或 medium），输出 approved=true；若存在明显缺陷、回归风险高或疑似越权/注入，必须输出 approved=false。

你必须且只能输出单个合法 JSON 对象：
{"approved": true, "risk_level": "low|medium|high", "review_summary": "简明中文审核结论（1-3句）", "issues": []}
"""


class EventBroker:
    """In-memory pub/sub fan-out for live SSE ticket progress streams."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._subs: dict[str, list[queue.Queue[dict[str, Any]]]] = {}

    def subscribe(self, ticket_id: str) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=256)
        with self._lock:
            self._subs.setdefault(ticket_id, []).append(q)
        return q

    def unsubscribe(self, ticket_id: str, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            lst = self._subs.get(ticket_id)
            if lst and q in lst:
                lst.remove(q)
            if lst is not None and not lst:
                self._subs.pop(ticket_id, None)

    def publish(self, ticket_id: str, event: dict[str, Any]) -> None:
        with self._lock:
            targets = list(self._subs.get(ticket_id, ()))
        for q in targets:
            try:
                q.put_nowait(event)
            except queue.Full:
                pass


class SupportAgentService:
    """Coordinates chat Q&A, sandboxed auto-bugfix jobs, 7-gate verification, and publishing."""

    def __init__(
        self,
        cfg_mgr: ConfigManager,
        store: SupportStore,
        *,
        llm_client: HardenedLLMClient | None = None,
        auto_recover: bool = True,
    ) -> None:
        self.cfg_mgr = cfg_mgr
        self.store = store
        self.llm = llm_client or HardenedLLMClient()
        self.broker = EventBroker()
        max_workers = max(1, cfg_mgr.get().security.max_concurrent_jobs)
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="wra_job")
        self._publish_lock = threading.Lock()
        self._active_lock = threading.RLock()
        self._active_tickets: dict[str, float] = {}
        self._active_sessions: dict[str, Any] = {}
        self._cancelled: set[str] = set()
        self._stop_watchdog = threading.Event()
        self._watchdog_thread = threading.Thread(
            target=self._watchdog_loop,
            name="wra_ticket_watchdog",
            daemon=True,
        )
        self._watchdog_thread.start()
        if auto_recover:
            self._recover_orphaned_tickets()

    def active_job_ids(self) -> list[str]:
        with self._active_lock:
            return sorted(self._active_tickets.keys())

    def _recover_orphaned_tickets(self) -> None:
        """Resume or cleanly fail tickets left mid-flight when a previous server process exited."""
        cfg = self.cfg_mgr.get()
        src_dir = cfg.workspaces.source_repo_dir
        wt_mgr = WorktreeManager(src_dir, self.cfg_mgr.worktrees_dir) if (src_dir and Path(src_dir).is_dir()) else None

        for status in ("queued", "running", "fix_ready_verifying", "publishing"):
            for tk in self.store.list_tickets(status=status, limit=50):
                tid = tk["id"]
                if status == "publishing":
                    self.store.update_ticket(
                        tid,
                        status="verified_pending_approval",
                        error_text="上次发布过程中服务重启，已安全退回待发布状态，请核对后重试。",
                    )
                    self._emit(tid, "done", {"status": "verified_pending_approval", "summary": "上次发布被服务重启中断，已安全回退"})
                    continue

                if wt_mgr and tk.get("worktree_path"):
                    try:
                        wt_mgr.remove_worktree(tk["worktree_path"], tk.get("branch_name") or "")
                    except Exception:
                        pass

                prior_resumes = sum(
                    1 for ev in self.store.get_events(tid, limit=300) if ev.get("event_type") == "auto_recovered"
                )
                if prior_resumes >= 2:
                    msg = "该工单在服务重启期间多次中断，已停止自动续跑；请点击「重试」重新发起。"
                    self.store.update_ticket(tid, status="failed", worktree_path="", error_text=msg)
                    self.store.add_message(
                        tk["session_id"],
                        "assistant",
                        msg,
                        mode=tk["mode"],
                        meta={"ticket_id": tid, "status": "failed"},
                    )
                    self._emit(tid, "failed", {"error": msg})
                    continue

                self.store.update_ticket(tid, status="queued", worktree_path="", error_text="")
                self._emit(
                    tid,
                    "auto_recovered",
                    {"attempt": prior_resumes + 1, "message": f"检测到上次服务重启中断了本工单，已自动重新排队续跑（第 {prior_resumes + 1} 次）..."},
                )
                with self._active_lock:
                    self._active_tickets[tid] = time.time()
                self._pool.submit(self._run_ticket_safe, tid)

    def _watchdog_loop(self) -> None:
        """Periodically abort truly wedged tickets so no job can ever freeze indefinitely."""
        while not self._stop_watchdog.wait(30.0):
            try:
                cfg = self.cfg_mgr.get()
                ai_stale_limit_s = max(float(cfg.ai.timeout_s) + 150.0, 450.0)
                verify_stale_limit_s = max(float(cfg.publishing.verify_timeout_s) + 240.0, 780.0)
                now = time.time()
                for st in ("queued", "running", "fix_ready_verifying"):
                    stale_limit_s = verify_stale_limit_s if st == "fix_ready_verifying" else ai_stale_limit_s
                    for tk in self.store.list_tickets(status=st, limit=30):
                        tid = tk["id"]
                        evs = self.store.get_events(tid, limit=1000)
                        ev_ts = float(evs[-1]["created_at"]) if evs else 0.0
                        tk_ts = float(tk.get("updated_at") or tk.get("created_at") or 0.0)
                        last_ts = max(ev_ts, tk_ts) or now
                        with self._active_lock:
                            is_tracked = tid in self._active_tickets
                            sess = self._active_sessions.get(tid)
                        # Untracked zombie or exceeded per-step stale ceiling
                        if (not is_tracked and (now - last_ts) > 45.0) or (now - last_ts) > stale_limit_s:
                            reason = f"任务长时间无进展（>{int(now - last_ts)}s），看门狗已自动中止并释放沙箱，可点击重试。"
                            with self._active_lock:
                                self._cancelled.add(tid)
                            if sess is not None and hasattr(sess, "abort"):
                                try:
                                    sess.abort()
                                except Exception:
                                    pass
                            self.store.update_ticket(tid, status="failed", error_text=reason)
                            self.store.add_message(
                                tk["session_id"],
                                "assistant",
                                reason,
                                mode=tk["mode"],
                                meta={"ticket_id": tid, "status": "failed"},
                            )
                            self._emit(tid, "failed", {"error": reason})
            except Exception:
                pass

    def cancel_ticket(self, ticket_id: str) -> dict[str, Any]:
        tk = self.store.get_ticket(ticket_id)
        if not tk:
            raise KeyError(f"工单不存在: {ticket_id}")
        with self._active_lock:
            self._cancelled.add(ticket_id)
            sess = self._active_sessions.get(ticket_id)
        if sess is not None and hasattr(sess, "abort"):
            try:
                sess.abort()
            except Exception:
                pass
        if tk["status"] in ("queued", "running", "fix_ready_verifying"):
            msg = "工单已手动停止。"
            self.store.update_ticket(ticket_id, status="failed", error_text=msg)
            self._emit(ticket_id, "failed", {"error": msg})
        return self.store.get_ticket(ticket_id) or tk

    def retry_ticket(self, ticket_id: str) -> dict[str, Any]:
        tk = self.store.get_ticket(ticket_id)
        if not tk:
            raise KeyError(f"工单不存在: {ticket_id}")
        with self._active_lock:
            if ticket_id in self._active_tickets:
                raise RuntimeError("该工单仍在执行中，无需重复重试。")
            self._cancelled.discard(ticket_id)
            self._active_tickets[ticket_id] = time.time()
        cfg = self.cfg_mgr.get()
        if tk.get("worktree_path") and cfg.workspaces.source_repo_dir:
            try:
                WorktreeManager(cfg.workspaces.source_repo_dir, self.cfg_mgr.worktrees_dir).remove_worktree(
                    tk["worktree_path"], tk.get("branch_name") or ""
                )
            except Exception:
                pass
        self.store.update_ticket(ticket_id, status="queued", worktree_path="", error_text="", changed_files=[], diff_text="")
        self._emit(ticket_id, "queued", {"mode": tk["mode"], "message": "已手动重新排队执行工单..."})
        self._pool.submit(self._run_ticket_safe, ticket_id)
        return self.store.get_ticket(ticket_id) or tk

    def _emit(self, ticket_id: str, event_type: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        ev = self.store.append_event(ticket_id, event_type, payload or {})
        self.broker.publish(ticket_id, ev)
        return ev

    def submit_chat(self, *, session_id: str | None, message: str, mode: str = "qa") -> dict[str, Any]:
        cfg = self.cfg_mgr.get()
        clean_msg = (message or "").strip()
        if not clean_msg:
            raise ValueError("消息内容不能为空")
        if len(clean_msg) > 100000:
            raise ValueError("单条消息长度不可超过 100000 字")
        eff_mode = "bugfix" if mode == "bugfix" else "qa"
        if eff_mode == "bugfix" and not cfg.security.allow_user_bugfix:
            raise PermissionError("管理员当前已关闭用户端自动修 Bug 功能，请使用问答模式。")

        sess = self.store.get_session(session_id) if session_id else None
        if not sess:
            title = clean_msg.splitlines()[0][:28]
            sess = self.store.create_session(title=title)
        elif sess.get("title") in ("新对话", ""):
            self.store.update_session_title(sess["id"], clean_msg.splitlines()[0][:28])
            sess = self.store.get_session(sess["id"]) or sess

        self.store.add_message(sess["id"], "user", clean_msg, mode=eff_mode)
        ticket = self.store.create_ticket(
            sess["id"],
            eff_mode,
            clean_msg,
            title=clean_msg.splitlines()[0][:64],
        )
        self._emit(ticket["id"], "queued", {"mode": eff_mode, "message": "工单已进入安全沙箱队列..."})
        with self._active_lock:
            self._active_tickets[ticket["id"]] = time.time()
        self._pool.submit(self._run_ticket_safe, ticket["id"])
        return {"session": sess, "ticket": ticket}

    def _run_ticket_safe(self, ticket_id: str) -> None:
        with self._active_lock:
            self._active_tickets[ticket_id] = time.time()
        try:
            self._run_ticket(ticket_id)
        except Exception as exc:
            with self._active_lock:
                was_cancelled = ticket_id in self._cancelled
            if was_cancelled:
                return
            cfg = self.cfg_mgr.get()
            roots = [p for p in (cfg.workspaces.source_repo_dir, cfg.workspaces.release_repo_dir) if p]
            redacted_err = OutputRedactor(roots, enabled=cfg.security.redact_paths).redact(str(exc))
            self.store.update_ticket(ticket_id, status="failed", error_text=redacted_err)
            self._emit(ticket_id, "failed", {"error": redacted_err})
            ticket = self.store.get_ticket(ticket_id)
            if ticket:
                self.store.add_message(
                    ticket["session_id"],
                    "assistant",
                    f"处理过程中出现异常：`{redacted_err}`",
                    mode=ticket["mode"],
                    meta={"ticket_id": ticket_id, "status": "failed"},
                )
        finally:
            with self._active_lock:
                self._active_tickets.pop(ticket_id, None)
                self._active_sessions.pop(ticket_id, None)
                self._cancelled.discard(ticket_id)

    def _build_conversation_history_text(self, session_id: str, limit: int = 24) -> str:
        msgs = self.store.get_messages(session_id, limit=limit)
        if len(msgs) <= 1:
            return ""
        lines: list[str] = []
        for m in msgs[:-1]:
            role = "用户" if m["role"] == "user" else "助手"
            lines.append(f"[{role}]: {str(m['content'])[:8000]}")
        return "\n".join(lines)

    def _run_ticket(self, ticket_id: str) -> None:
        ticket = self.store.get_ticket(ticket_id)
        if not ticket:
            return
        cfg = self.cfg_mgr.get()
        src_dir_raw = cfg.workspaces.source_repo_dir
        docs_dir_raw = cfg.workspaces.release_repo_dir
        if not src_dir_raw or not Path(src_dir_raw).is_dir():
            raise RuntimeError("温柔冒险主工作区未配置或目录不可访问。")
        src_dir = Path(src_dir_raw).resolve()
        docs_dir = Path(docs_dir_raw).resolve() if (docs_dir_raw and Path(docs_dir_raw).is_dir()) else None

        mode = ticket["mode"]
        self.store.update_ticket(ticket_id, status="running")
        self._emit(ticket_id, "status", {"status": "running", "message": "正在初始化严格沙箱工作区..."})

        wt_mgr: WorktreeManager | None = None
        wt_dir: Path | None = None
        branch_name = ""
        base_commit = ""

        if mode == "bugfix":
            wt_mgr = WorktreeManager(src_dir, self.cfg_mgr.worktrees_dir)
            wt_dir, branch_name, base_commit = wt_mgr.create_worktree(ticket_id)
            self.store.update_ticket(
                ticket_id,
                worktree_path=str(wt_dir),
                branch_name=branch_name,
                base_commit=base_commit,
            )
            self._emit(
                ticket_id,
                "worktree_ready",
                {"branch": branch_name, "base_commit": base_commit[:10], "message": f"已创建独立隔离 Git Worktree（分支 {branch_name}）"},
            )
            jail_source = wt_dir
            allow_write = True
            max_steps = cfg.ai.max_steps_fix
            sys_prompt = _BUGFIX_SYSTEM_PROMPT
        else:
            jail_source = src_dir
            allow_write = False
            max_steps = cfg.ai.max_steps_qa
            sys_prompt = _QA_SYSTEM_PROMPT

        redactor = OutputRedactor([src_dir, docs_dir or src_dir, wt_dir or src_dir], enabled=cfg.security.redact_paths)
        jail = WorkspaceJail(jail_source, docs_dir)
        toolkit = SandboxedToolkit(
            jail,
            python_executable=cfg.workspaces.resolved_python(),
            allow_write=allow_write,
            redactor=redactor,
        )

        self._emit(ticket_id, "rag", {"message": "正在对温柔冒险使用手册与源码执行只读预检索引..."})
        pre_ctx = toolkit.build_initial_context(ticket["user_prompt"], mode=mode)
        history_txt = self._build_conversation_history_text(ticket["session_id"])

        initial_user_msg = (
            f"可用沙箱工具清单：\n{toolkit.tool_schemas_prompt()}\n\n"
            + (f"近期对话上下文：\n{history_txt}\n\n" if history_txt else "")
            + f"预检上下文（来自温柔冒险手册与源码）：\n{pre_ctx}\n\n"
            + f"当前用户请求（模式={mode}）：\n{ticket['user_prompt']}"
        )

        transcript: list[str] = [initial_user_msg]

        with self.llm.open_session(cfg.ai) as llm_sess:
            with self._active_lock:
                self._active_sessions[ticket_id] = llm_sess
            final_payload = self._run_react_loop(
                ticket_id=ticket_id,
                cfg=cfg,
                mode=mode,
                llm_sess=llm_sess,
                sys_prompt=sys_prompt,
                transcript=transcript,
                toolkit=toolkit,
                redactor=redactor,
                max_steps=max_steps,
            )
            with self._active_lock:
                if ticket_id in self._cancelled:
                    return

            answer_md = redactor.redact(str(final_payload.get("answer_markdown") or "").strip() or "已完成排查。")
            root_cause = redactor.redact(str(final_payload.get("root_cause") or "").strip())
            fix_summary = redactor.redact(str(final_payload.get("fix_summary") or "").strip())

            if mode == "qa":
                self.store.update_ticket(
                    ticket_id,
                    status="answered",
                    answer_markdown=answer_md,
                    root_cause=root_cause,
                    fix_summary=fix_summary,
                )
                self.store.add_message(
                    ticket["session_id"],
                    "assistant",
                    answer_md,
                    mode="qa",
                    meta={
                        "ticket_id": ticket_id,
                        "suggest_bugfix": bool(final_payload.get("suggest_bugfix", False)),
                        "bugfix_summary": redactor.redact(str(final_payload.get("bugfix_summary") or "")),
                    },
                )
                self._emit(ticket_id, "done", {"status": "answered", "answer_markdown": answer_md})
                return

            # Bug-fix mode post-processing: inspect diff -> verify 7 gates -> auto-repair up to 2 rounds -> AI review & publish
            assert wt_dir is not None and wt_mgr is not None
            verifier = ReleaseVerifier(cfg.workspaces.resolved_python(), timeout_s=cfg.publishing.verify_timeout_s)
            v_res: dict[str, Any] = {}
            changed_files: list[str] = []
            redacted_diff = ""

            for repair_round in range(0, _MAX_VERIFY_REPAIR_ROUNDS + 1):
                with self._active_lock:
                    if ticket_id in self._cancelled:
                        return

                diff_text, changed_files = WorktreeManager.get_diff_and_files(wt_dir)
                redacted_diff = redactor.redact(diff_text)

                if not changed_files:
                    wt_mgr.remove_worktree(wt_dir, branch_name)
                    no_change_note = answer_md
                    if "未修改" not in no_change_note and "无代码改动" not in no_change_note:
                        no_change_note = f"{answer_md}\n\n---\n> **沙箱执行说明**：本轮未对仓库产生任何代码修改（`changed_files = 0`），因此未触发 7 门禁与 GitHub 发版。"
                    self.store.update_ticket(
                        ticket_id,
                        status="answered",
                        answer_markdown=no_change_note,
                        root_cause=root_cause,
                        fix_summary=fix_summary,
                        worktree_path="",
                        changed_files=[],
                        diff_text="",
                    )
                    self.store.add_message(
                        ticket["session_id"],
                        "assistant",
                        no_change_note,
                        mode="bugfix",
                        meta={"ticket_id": ticket_id, "status": "answered", "changed_files": []},
                    )
                    self._emit(ticket_id, "done", {"status": "answered", "message": "未涉及代码改动，已输出排查结论。"})
                    return

                self.store.update_ticket(
                    ticket_id,
                    status="fix_ready_verifying",
                    answer_markdown=answer_md,
                    root_cause=root_cause,
                    fix_summary=fix_summary,
                    changed_files=changed_files,
                    diff_text=redacted_diff,
                )
                verify_msg = (
                    f"已完成 {len(changed_files)} 个文件修复，正在运行安全红线与 7 大质量门禁核验..."
                    if repair_round == 0
                    else f"第 {repair_round}/{_MAX_VERIFY_REPAIR_ROUNDS} 轮自动返工完成（{len(changed_files)} 个变更文件），正在重新运行安全红线与 7 大质量门禁核验..."
                )
                self._emit(
                    ticket_id,
                    "verifying",
                    {"changed_files": changed_files, "repair_round": repair_round, "message": verify_msg},
                )

                v_res = verifier.verify_worktree(
                    wt_dir,
                    jail,
                    diff_text=diff_text,
                    changed_files=changed_files,
                    source_repo_dir=src_dir,
                    redactor=redactor,
                    on_event=lambda et, ep: self._emit(ticket_id, et, ep),
                )
                v_res["repair_rounds_used"] = repair_round
                self.store.update_ticket(
                    ticket_id,
                    security_audit=v_res.get("security_audit", {}),
                    verify_result=v_res,
                )

                if v_res.get("ok"):
                    break

                if repair_round >= _MAX_VERIFY_REPAIR_ROUNDS:
                    self.store.update_ticket(ticket_id, status="verify_failed")
                    retry_note = f"（已自动返工 {repair_round} 轮仍未通过）" if repair_round > 0 else ""
                    msg = (
                        f"{answer_md}\n\n---\n**核验状态**：未通过{retry_note}（{v_res.get('summary', '')}）。"
                        "补丁仍保留在隔离沙箱内，绝未影响主分支，管理员可查看门禁日志进一步处理。"
                    )
                    self.store.add_message(
                        ticket["session_id"],
                        "assistant",
                        msg,
                        mode="bugfix",
                        meta={
                            "ticket_id": ticket_id,
                            "status": "verify_failed",
                            "changed_files": changed_files,
                            "repair_rounds_used": repair_round,
                        },
                    )
                    self._emit(
                        ticket_id,
                        "done",
                        {"status": "verify_failed", "summary": v_res.get("summary", ""), "repair_rounds_used": repair_round},
                    )
                    return

                # Auto-repair loop: feed exact failure traceback back into the same 1M-ctx worktree session
                next_round = repair_round + 1
                self.store.update_ticket(ticket_id, status="running")
                self._emit(
                    ticket_id,
                    "verify_repair",
                    {
                        "round": next_round,
                        "max_rounds": _MAX_VERIFY_REPAIR_ROUNDS,
                        "summary": v_res.get("summary", ""),
                        "baseline_diff_note": v_res.get("baseline_diff_note", ""),
                        "message": (
                            f"门禁核验未通过（{v_res.get('summary', '')}），"
                            f"正在自动发起第 {next_round}/{_MAX_VERIFY_REPAIR_ROUNDS} 轮沙箱返工修复..."
                        ),
                    },
                )
                repair_prompt = self._build_verify_repair_prompt(
                    v_res=v_res,
                    changed_files=changed_files,
                    repair_round=next_round,
                    max_rounds=_MAX_VERIFY_REPAIR_ROUNDS,
                )
                transcript.append(repair_prompt)
                repair_payload = self._run_react_loop(
                    ticket_id=ticket_id,
                    cfg=cfg,
                    mode=mode,
                    llm_sess=llm_sess,
                    sys_prompt=sys_prompt,
                    transcript=transcript,
                    toolkit=toolkit,
                    redactor=redactor,
                    max_steps=min(max_steps, _REPAIR_ROUND_MAX_STEPS),
                    repair_round=next_round,
                )
                if str(repair_payload.get("answer_markdown") or "").strip():
                    answer_md = redactor.redact(str(repair_payload.get("answer_markdown")).strip())
                if str(repair_payload.get("root_cause") or "").strip():
                    root_cause = redactor.redact(str(repair_payload.get("root_cause")).strip())
                if str(repair_payload.get("fix_summary") or "").strip():
                    fix_summary = redactor.redact(str(repair_payload.get("fix_summary")).strip())

        self._handle_verified_ticket(
            ticket_id=ticket_id,
            ticket=ticket,
            answer_md=answer_md,
            root_cause=root_cause,
            fix_summary=fix_summary,
            changed_files=changed_files,
            redacted_diff=redacted_diff,
            v_res=v_res,
            redactor=redactor,
            allow_auto_publish=True,
            post_chat_message=True,
        )

    def _build_verify_repair_prompt(
        self,
        *,
        v_res: dict[str, Any],
        changed_files: list[str],
        repair_round: int,
        max_rounds: int,
    ) -> str:
        """Build a concise, actionable repair prompt from 7-gate verification failure details."""
        summary = str(v_res.get("summary") or "核验未通过")
        diff_note = str(v_res.get("baseline_diff_note") or "").strip()
        sec_audit = v_res.get("security_audit") or {}
        violations = sec_audit.get("violations") if isinstance(sec_audit, dict) else []
        failed_gates = [
            f"- {g.get('name')} (rc={g.get('returncode')})"
            for g in (v_res.get("gates") or [])
            if isinstance(g, dict) and not g.get("passed")
        ]
        details = str(v_res.get("failure_details") or "").strip()
        if not details:
            details = str(v_res.get("log_tail") or "")[-4500:].strip()

        parts = [
            f"【第 {repair_round}/{max_rounds} 轮 7 大门禁核验未通过 — 请立即在当前沙箱 Worktree 自动返工修复】",
            f"- 核验结论：{summary}",
            f"- 当前已修改文件：{', '.join(changed_files)}",
        ]
        if diff_note:
            parts.append(f"- 回归定位标记：`{diff_note}`")
        if violations:
            parts.append("- 安全红线违规：\n" + "\n".join(f"  * {v}" for v in violations[:8]))
        if failed_gates:
            parts.append("- 未通过门禁：\n" + "\n".join(failed_gates))
        if details:
            parts.append(f"- 精确失败日志 / Traceback：\n```text\n{details[:6000]}\n```")
        parts.append(
            "【返工要求】\n"
            "1. 请先用 `read_file` / `search_code` 检查上述失败用例与你刚才修改的代码，定位真实回归原因。\n"
            "2. 仅做最小必要修复，**严禁删除或削弱原有回归测试断言**，严禁触碰安全红线。\n"
            "3. 修复后务必调用 `run_targeted_test` 实跑上述失败的测试文件（以及你新增/修改的测试文件），确认全部 PASS。\n"
            "4. 确认通过后输出单个 `action: \"final\"` JSON，更新 `answer_markdown`、`root_cause` 与 `fix_summary`；系统会自动重跑完整 7 大门禁。"
        )
        return "\n".join(parts)

    def _run_react_loop(
        self,
        *,
        ticket_id: str,
        cfg: AppConfig,
        mode: str,
        llm_sess: Any,
        sys_prompt: str,
        transcript: list[str],
        toolkit: SandboxedToolkit,
        redactor: OutputRedactor,
        max_steps: int,
        repair_round: int = 0,
    ) -> dict[str, Any]:
        """Run one bounded ReAct pass inside an open LLM session (initial or auto-repair round)."""
        final_payload: dict[str, Any] | None = None
        is_persistent = bool(getattr(llm_sess, "is_persistent", False))
        model_name = cfg.ai.model if cfg.ai.backend == "agy_cli" else cfg.ai.openai_model

        for step in range(1, max_steps + 1):
            with self._active_lock:
                if ticket_id in self._cancelled:
                    return {"action": "final", "answer_markdown": "任务已取消。"}
            think_payload: dict[str, Any] = {"step": step, "max_steps": max_steps, "model": model_name}
            if repair_round > 0:
                think_payload["repair_round"] = repair_round
                think_payload["message"] = f"自动返工第 {repair_round} 轮 · 第 {step}/{max_steps} 步推理中..."
            self._emit(ticket_id, "llm_thinking", think_payload)

            if (is_persistent and getattr(llm_sess, "turn_count", 0) > 0) or (
                not is_persistent and getattr(llm_sess, "conversation_id", "") and cfg.ai.backend == "agy_cli"
            ):
                prompt_for_turn = transcript[-1]
            else:
                prompt_for_turn = "\n\n---\n\n".join(transcript)
                if len(prompt_for_turn) > 400000:
                    prompt_for_turn = (
                        transcript[0][:80000]
                        + "\n...[EARLIER STEPS COMPACTED]...\n"
                        + "\n\n---\n\n".join(transcript[-8:])[-300000:]
                    )

            resp = llm_sess.send_turn(sys_prompt, prompt_for_turn)
            if not resp.ok and (getattr(llm_sess, "turn_count", 0) > 0 or getattr(llm_sess, "conversation_id", "")):
                llm_sess.close()
                if hasattr(llm_sess, "conversation_id"):
                    llm_sess.conversation_id = ""
                full_prompt = "\n\n---\n\n".join(transcript)[-400000:]
                resp = llm_sess.send_turn(sys_prompt, full_prompt)
            if not resp.ok:
                raise RuntimeError(resp.error or f"AI 引擎返回失败（model={resp.model}）")

            parsed = resp.parsed or {}
            action = str(parsed.get("action") or "").strip().lower()

            if action in ("tool_call", "tool_calls"):
                raw_calls: list[dict[str, Any]] = []
                if action == "tool_calls" and isinstance(parsed.get("calls"), list):
                    raw_calls = [c for c in parsed["calls"][:8] if isinstance(c, dict) and c.get("tool")]
                elif parsed.get("tool"):
                    raw_calls = [{"tool": parsed.get("tool"), "args": parsed.get("args")}]

                if raw_calls:
                    thought = redactor.redact(str(parsed.get("thought") or ""))
                    batch_outputs: list[str] = []
                    per_call_budget = max(24000, 120000 // len(raw_calls))
                    for call_idx, call_spec in enumerate(raw_calls, 1):
                        tname = str(call_spec.get("tool") or "").strip()
                        targs = call_spec.get("args") if isinstance(call_spec.get("args"), dict) else {}
                        self._emit(
                            ticket_id,
                            "tool_call",
                            {
                                "step": step,
                                "batch_index": call_idx,
                                "batch_total": len(raw_calls),
                                "tool": tname,
                                "args": targs,
                                "thought": thought if call_idx == 1 else "",
                                "repair_round": repair_round,
                            },
                        )
                        tool_res = toolkit.dispatch(tname, targs)
                        self._emit(
                            ticket_id,
                            "tool_result",
                            {
                                "step": step,
                                "tool": tname,
                                "ok": bool(tool_res.get("ok")),
                                "error": tool_res.get("error", ""),
                                "repair_round": repair_round,
                            },
                        )
                        res_json = json.dumps(tool_res, ensure_ascii=False)
                        if len(res_json) > per_call_budget:
                            res_json = res_json[:per_call_budget] + "...[TRUNCATED]"
                        step_tag = f"{step}" if len(raw_calls) == 1 else f"{step}.{call_idx}"
                        batch_outputs.append(f"[第 {step_tag} 步工具结果 {tname}]:\n{res_json}")

                    remaining = max_steps - step
                    if remaining <= 0:
                        budget_note = "[步数预算已用尽] 下一步将禁止再调用工具，准备总结。"
                    elif remaining <= 2:
                        budget_note = (
                            f"[步数预算警告：已完成第 {step}/{max_steps} 步，仅剩 {remaining} 步！]"
                            + (" 请立即完成最后必要的修改/验证并输出 `action: \"final\"`。" if mode == "bugfix" else " 请立即基于已获取的源码/手册证据输出完整 `action: \"final\"` 解答，不要再盲目搜索。")
                        )
                    else:
                        budget_note = (
                            f"[步数预算：已完成第 {step}/{max_steps} 步，剩余 {remaining} 步] "
                            "请继续输出下一个严格 JSON 对象（可用 `tool_calls` 批量调用最多 8 个工具，或信息足够时直接输出 `final`）。"
                        )
                    transcript.append("\n\n".join(batch_outputs) + "\n\n" + budget_note)
                    continue

            if action == "final" or "answer_markdown" in parsed:
                final_payload = parsed
                break

            if step == max_steps:
                final_payload = {"action": "final", "answer_markdown": redactor.redact(resp.raw_text)}
                break
            transcript.append("格式提示：请严格输出包含 `action: \"tool_calls\"`、`action: \"tool_call\"` 或 `action: \"final\"` 的单个 JSON 对象。")

        if final_payload is None:
            self._emit(
                ticket_id,
                "llm_thinking",
                {
                    "step": max_steps,
                    "max_steps": max_steps,
                    "model": model_name,
                    "repair_round": repair_round,
                    "message": "已达探索步数上限，正在汇总前序已读取的源码证据并生成最终结论...",
                },
            )
            synth_instruction = (
                "【强制收尾指令】单次工具探索步数已达上限，严禁再输出 tool_call / tool_calls！"
                "请严格基于前序已读取的源码与手册证据，立刻输出单个 `action: \"final\"` JSON 对象，清晰交代："
                "1) 已查明的根因或现象解释；2) 给用户的明确处理/排查步骤；3) 若属于代码缺陷且本轮尚未来得及修改，明确说明尚未改动的具体文件与建议缩小范围重试的方向。"
            )
            transcript.append(synth_instruction)
            try:
                use_delta = (is_persistent and getattr(llm_sess, "turn_count", 0) > 0) or (
                    not is_persistent and getattr(llm_sess, "conversation_id", "") and cfg.ai.backend == "agy_cli"
                )
                synth_prompt = transcript[-1] if use_delta else "\n\n---\n\n".join(transcript)[-400000:]
                s_resp = llm_sess.send_turn(sys_prompt, synth_prompt)
                if not s_resp.ok and use_delta:
                    llm_sess.close()
                    if hasattr(llm_sess, "conversation_id"):
                        llm_sess.conversation_id = ""
                    s_resp = llm_sess.send_turn(sys_prompt, "\n\n---\n\n".join(transcript)[-400000:])
                if s_resp.ok and isinstance(s_resp.parsed, dict) and s_resp.parsed.get("answer_markdown"):
                    final_payload = s_resp.parsed
                elif s_resp.ok and s_resp.raw_text:
                    final_payload = {"action": "final", "answer_markdown": redactor.redact(s_resp.raw_text)}
            except Exception:
                pass

        if final_payload is None:
            final_payload = {
                "action": "final",
                "answer_markdown": "已达到单次沙箱步数上限且自动收尾汇总失败，请查看时间线中的排查进度或缩小问题范围后重试。",
            }
        return final_payload

    def _handle_verified_ticket(
        self,
        *,
        ticket_id: str,
        ticket: dict[str, Any],
        answer_md: str,
        root_cause: str,
        fix_summary: str,
        changed_files: list[str],
        redacted_diff: str,
        v_res: dict[str, Any],
        redactor: OutputRedactor,
        allow_auto_publish: bool = True,
        post_chat_message: bool = True,
    ) -> dict[str, Any]:
        """Handle post-verification independent AI review & hands-free GitHub auto-publishing."""
        latest_cfg = self.cfg_mgr.get()
        if allow_auto_publish and latest_cfg.publishing.auto_publish_after_verify and not latest_cfg.publishing.emergency_stop:
            review_ok = True
            ai_review: dict[str, Any] = {
                "skipped": True,
                "approved": True,
                "risk_level": "low",
                "review_summary": "已按配置跳过独立 AI 复审",
            }
            if latest_cfg.publishing.ai_review_before_auto_publish:
                self._emit(ticket_id, "ai_review_start", {"message": "7 大门禁已全绿，正在启动独立 AI 代码审核官复审 Diff..."})
                ai_review = self._run_ai_code_review(
                    cfg=latest_cfg,
                    user_prompt=ticket["user_prompt"],
                    root_cause=root_cause,
                    fix_summary=fix_summary,
                    changed_files=changed_files,
                    diff_text=redacted_diff,
                    verify_summary=str(v_res.get("summary") or ""),
                    redactor=redactor,
                )
                review_ok = bool(ai_review.get("approved"))
                v_res["ai_review"] = ai_review
                self.store.update_ticket(ticket_id, verify_result=v_res)
                self._emit(ticket_id, "ai_review_done", ai_review)

            if review_ok:
                self.store.update_ticket(ticket_id, status="publishing")
                self._emit(
                    ticket_id,
                    "auto_publish_trigger",
                    {"message": f"AI 独立审核通过（风险={ai_review.get('risk_level', 'low')}），正在全自动执行双轨发布到 GitHub..."},
                )
                try:
                    pub_res = self.publish_ticket(ticket_id, bump_version=True, publish_release=True, dry_run=False)
                    v_res["publish_result"] = pub_res
                    v_res["final_status"] = "published"
                    rel_note = f"\n- **公开 Release 下载**：{pub_res.get('release_url')}" if pub_res.get("release_url") else ""
                    rev_note = f"\n- **AI 独立审核结论**：通过（{ai_review.get('review_summary', '')}）" if ai_review.get("review_summary") else ""
                    if post_chat_message:
                        msg = (
                            f"{answer_md}\n\n---\n**自动核验与发布完成**：{v_res.get('summary', '')}{rev_note}\n"
                            f"- **源码提交**：`{str(pub_res.get('source_commit', ''))[:10]}`（版本 `{pub_res.get('new_version', '')}`）{rel_note}"
                        )
                        self.store.add_message(
                            ticket["session_id"],
                            "assistant",
                            msg,
                            mode="bugfix",
                            meta={"ticket_id": ticket_id, "status": "published", "publish_result": pub_res, "ai_review": ai_review},
                        )
                    self._emit(ticket_id, "done", {"status": "published", "publish_result": pub_res, "ai_review": ai_review})
                    return v_res
                except Exception as exc:
                    err_s = redactor.redact(str(exc))
                    v_res["publish_error"] = err_s
                    v_res["final_status"] = "verified_pending_approval"
                    self.store.update_ticket(ticket_id, status="verified_pending_approval", error_text=f"自动发布未完成：{err_s}")
                    self._emit(ticket_id, "publish_error", {"error": err_s})
            else:
                reason = str(ai_review.get("review_summary") or "独立 AI 审核未放行")
                v_res["final_status"] = "verified_pending_approval"
                self.store.update_ticket(ticket_id, status="verified_pending_approval", error_text=f"自动审核拦截：{reason}")
                if post_chat_message:
                    msg = (
                        f"{answer_md}\n\n---\n**7 大门禁通过，但独立 AI 代码审核未自动放行**：{reason}\n"
                        f"**涉及文件**：{', '.join(f'`{f}`' for f in changed_files)}\n"
                        "补丁已安全暂存于待处理队列，未自动推送到 GitHub。"
                    )
                    self.store.add_message(
                        ticket["session_id"],
                        "assistant",
                        msg,
                        mode="bugfix",
                        meta={"ticket_id": ticket_id, "status": "verified_pending_approval", "ai_review": ai_review},
                    )
                self._emit(ticket_id, "done", {"status": "verified_pending_approval", "ai_review": ai_review})
                return v_res

        v_res["final_status"] = "verified_pending_approval"
        self.store.update_ticket(ticket_id, status="verified_pending_approval")
        if post_chat_message:
            msg = (
                f"{answer_md}\n\n---\n**核验通过**：{v_res.get('summary', '')}\n"
                f"**涉及文件**：{', '.join(f'`{f}`' for f in changed_files)}\n"
                "已进入 **待发布队列**，管理员审核 Diff 后可一键双轨发布到 GitHub。"
            )
            self.store.add_message(
                ticket["session_id"],
                "assistant",
                msg,
                mode="bugfix",
                meta={"ticket_id": ticket_id, "status": "verified_pending_approval", "changed_files": changed_files},
            )
        self._emit(ticket_id, "done", {"status": "verified_pending_approval", "summary": v_res.get("summary", "")})
        return v_res

    def reverify_ticket(self, ticket_id: str, *, auto_publish_if_enabled: bool = True) -> dict[str, Any]:
        ticket = self.store.get_ticket(ticket_id)
        if not ticket:
            raise KeyError(f"工单不存在: {ticket_id}")
        wt_raw = ticket.get("worktree_path") or ""
        if not wt_raw or not Path(wt_raw).is_dir():
            raise RuntimeError("该工单的隔离沙箱目录已清理，无法重新核验。")
        with self._active_lock:
            self._cancelled.discard(ticket_id)
            self._active_tickets[ticket_id] = time.time()
        try:
            cfg = self.cfg_mgr.get()
            wt_dir = Path(wt_raw).resolve()
            src_dir = Path(cfg.workspaces.source_repo_dir).resolve()
            docs_dir = Path(cfg.workspaces.release_repo_dir).resolve() if cfg.workspaces.release_repo_dir else None
            WorktreeManager.sync_worktree_runtime_assets(wt_dir, src_dir)
            redactor = OutputRedactor([wt_dir, src_dir], enabled=cfg.security.redact_paths)
            jail = WorkspaceJail(wt_dir, docs_dir if (docs_dir and docs_dir.is_dir()) else None)
            diff_text, changed_files = WorktreeManager.get_diff_and_files(wt_dir)
            redacted_diff = redactor.redact(diff_text)
            self.store.update_ticket(ticket_id, status="fix_ready_verifying", changed_files=changed_files, diff_text=redacted_diff)
            verifier = ReleaseVerifier(cfg.workspaces.resolved_python(), timeout_s=cfg.publishing.verify_timeout_s)
            v_res = verifier.verify_worktree(
                wt_dir,
                jail,
                diff_text=diff_text,
                changed_files=changed_files,
                source_repo_dir=src_dir,
                redactor=redactor,
                on_event=lambda et, ep: self._emit(ticket_id, et, ep),
            )
            if not v_res.get("ok"):
                self.store.update_ticket(
                    ticket_id,
                    status="verify_failed",
                    security_audit=v_res.get("security_audit", {}),
                    verify_result=v_res,
                    error_text="",
                )
                v_res["final_status"] = "verify_failed"
                return v_res
            self.store.update_ticket(
                ticket_id,
                security_audit=v_res.get("security_audit", {}),
                verify_result=v_res,
                error_text="",
            )
            return self._handle_verified_ticket(
                ticket_id=ticket_id,
                ticket=ticket,
                answer_md=str(ticket.get("answer_markdown") or ticket.get("fix_summary") or f"工单 {ticket_id} 重新核验通过。"),
                root_cause=str(ticket.get("root_cause") or ""),
                fix_summary=str(ticket.get("fix_summary") or ""),
                changed_files=changed_files,
                redacted_diff=redacted_diff,
                v_res=v_res,
                redactor=redactor,
                allow_auto_publish=auto_publish_if_enabled,
                post_chat_message=auto_publish_if_enabled,
            )
        finally:
            with self._active_lock:
                self._active_tickets.pop(ticket_id, None)

    def publish_ticket(
        self,
        ticket_id: str,
        *,
        bump_version: bool = True,
        custom_version: str = "",
        publish_release: bool = True,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        with self._publish_lock:
            ticket = self.store.get_ticket(ticket_id)
            if not ticket:
                raise KeyError(f"工单不存在: {ticket_id}")
            if not (ticket.get("verify_result") or {}).get("ok"):
                raise RuntimeError("该工单尚未通过全部核验门禁，严禁发布！")
            wt_raw = ticket.get("worktree_path") or ""
            if not wt_raw or not Path(wt_raw).is_dir():
                raise RuntimeError("隔离沙箱目录已不存在，无法发布。")
            cfg = self.cfg_mgr.get()
            if not dry_run:
                self.store.update_ticket(ticket_id, status="publishing")
            publisher = DualTrackPublisher(cfg, data_dir=self.cfg_mgr.data_root)
            try:
                res = publisher.publish_ticket(
                    ticket_id=ticket_id,
                    title=ticket.get("title") or ticket_id,
                    root_cause=ticket.get("root_cause") or "",
                    fix_summary=ticket.get("fix_summary") or "",
                    worktree_dir=Path(wt_raw),
                    changed_files=list(ticket.get("changed_files") or []),
                    bump_version=bump_version,
                    custom_version=custom_version,
                    publish_release=publish_release,
                    dry_run=dry_run,
                    on_event=lambda et, ep: self._emit(ticket_id, et, ep),
                )
            except Exception as exc:
                if not dry_run:
                    self.store.update_ticket(ticket_id, status="verified_pending_approval", error_text=str(exc)[:500])
                raise
            if not dry_run:
                self.store.update_ticket(ticket_id, status="published", publish_result=res, error_text="")
                # Clean up worktree after successful publish
                try:
                    WorktreeManager(cfg.workspaces.source_repo_dir, self.cfg_mgr.worktrees_dir).remove_worktree(
                        wt_raw, ticket.get("branch_name") or ""
                    )
                    self.store.update_ticket(ticket_id, worktree_path="")
                except Exception:
                    pass
            return res

    def reject_ticket(self, ticket_id: str, reason: str = "") -> dict[str, Any]:
        ticket = self.store.get_ticket(ticket_id)
        if not ticket:
            raise KeyError(f"工单不存在: {ticket_id}")
        wt_raw = ticket.get("worktree_path") or ""
        if wt_raw:
            cfg = self.cfg_mgr.get()
            if cfg.workspaces.source_repo_dir and Path(cfg.workspaces.source_repo_dir).is_dir():
                WorktreeManager(cfg.workspaces.source_repo_dir, self.cfg_mgr.worktrees_dir).remove_worktree(
                    wt_raw, ticket.get("branch_name") or ""
                )
        updated = self.store.update_ticket(
            ticket_id,
            status="rejected",
            worktree_path="",
            error_text=reason.strip() or "管理员已驳回并清理隔离沙箱。",
        )
        self._emit(ticket_id, "rejected", {"reason": reason})
        return updated or {}

    def rollback_ticket(self, ticket_id: str) -> dict[str, Any]:
        with self._publish_lock:
            ticket = self.store.get_ticket(ticket_id)
            if not ticket:
                raise KeyError(f"工单不存在: {ticket_id}")
            pub_res = ticket.get("publish_result") or {}
            sha = str(pub_res.get("source_commit") or "").strip()
            if not sha:
                raise RuntimeError("该工单未记录已推送的源码 commit SHA，无法自动回滚。")
            cfg = self.cfg_mgr.get()
            rb = DualTrackPublisher(cfg).rollback_commit(sha)
            merged_pub = dict(pub_res)
            merged_pub["rollback"] = rb
            self.store.update_ticket(ticket_id, status="rolled_back", publish_result=merged_pub)
            self._emit(ticket_id, "rolled_back", rb)
            return rb

    def _run_ai_code_review(
        self,
        *,
        cfg: AppConfig,
        user_prompt: str,
        root_cause: str,
        fix_summary: str,
        changed_files: list[str],
        diff_text: str,
        verify_summary: str,
        redactor: OutputRedactor,
    ) -> dict[str, Any]:
        """Independent zero-history AI code review gate before hands-free GitHub publishing."""
        review_input = (
            f"用户原始反馈：\n{user_prompt[:8000]}\n\n"
            f"修复引擎根因说明：{root_cause[:4000]}\n"
            f"修复摘要：{fix_summary[:4000]}\n"
            f"7 大门禁核验结果：{verify_summary}\n"
            f"变更文件列表：{', '.join(changed_files)}\n\n"
            f"完整 Unified Diff（最多前 100000 字）：\n{diff_text[:100000]}\n\n"
            "请以独立审核官身份严格审查，输出单个 JSON 对象："
            '{"approved": true/false, "risk_level": "low|medium|high", "review_summary": "...", "issues": []}'
        )
        try:
            resp = self.llm.chat_json(cfg.ai, _REVIEW_SYSTEM_PROMPT, review_input, conversation_id="")
            if not resp.ok or not isinstance(resp.parsed, dict):
                return {
                    "approved": False,
                    "risk_level": "high",
                    "review_summary": redactor.redact(f"独立 AI 审核调用异常，按安全默认拦截：{resp.error or 'non-json'}"),
                    "issues": ["AI_REVIEW_CALL_FAILED"],
                }
            parsed = resp.parsed
            risk = str(parsed.get("risk_level") or "high").strip().lower()
            if risk not in ("low", "medium", "high"):
                risk = "high"
            approved = bool(parsed.get("approved") is True) and risk in ("low", "medium")
            issues = parsed.get("issues") if isinstance(parsed.get("issues"), list) else []
            return {
                "approved": approved,
                "risk_level": risk,
                "review_summary": redactor.redact(str(parsed.get("review_summary") or "").strip()[:400]),
                "issues": [redactor.redact(str(x))[:200] for x in issues[:8]],
                "model": resp.model,
            }
        except Exception as exc:
            return {
                "approved": False,
                "risk_level": "high",
                "review_summary": redactor.redact(f"独立 AI 审核发生异常，已安全拦截：{exc}"),
                "issues": ["AI_REVIEW_EXCEPTION"],
            }
