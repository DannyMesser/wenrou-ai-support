(() => {
  'use strict';

  const STORAGE_KEYS = {
    theme: 'wra_theme',
    accessCode: 'wra_access_code',
    adminToken: 'wra_admin_token',
    activeTab: 'wra_active_tab',
    mode: 'wra_chat_mode',
  };

  const STATUS_META = {
    queued: { label: '排队中', cls: 'status-queued' },
    running: { label: '执行中', cls: 'status-running' },
    answered: { label: '已解答', cls: 'status-pass' },
    fix_ready_verifying: { label: '门禁核验中', cls: 'status-running' },
    verify_failed: { label: '门禁未过', cls: 'status-verify_failed' },
    verified_pending_approval: { label: '待管理员发布', cls: 'status-verified_pending_approval' },
    publishing: { label: '发布中', cls: 'status-running' },
    published: { label: '已发布', cls: 'status-published' },
    rejected: { label: '已驳回', cls: 'status-rejected' },
    rolled_back: { label: '已回滚', cls: 'status-rolled_back' },
    failed: { label: '异常', cls: 'status-failed' },
  };

  const TERMINAL_STATUSES = new Set([
    'answered',
    'verify_failed',
    'verified_pending_approval',
    'published',
    'rejected',
    'rolled_back',
    'failed',
  ]);

  const MODE_COPY = {
    qa: {
      meta: '只读检索 · 零代码写入',
      hint: '只读问答模式：检索温柔冒险源码与文档，不会改动仓库。',
    },
    bugfix: {
      meta: '隔离 Git Worktree · 7 门禁核验',
      hint: '隔离沙箱修 Bug 模式：将在独立 Worktree 中修改代码并自动跑通 7 大发布门禁，绝不直接触碰主分支。',
    },
  };

  const state = {
    theme: 'graphite',
    accessCode: '',
    adminToken: '',
    role: 'guest', // 'guest' | 'user' | 'admin'
    activeTab: 'chat',
    mode: 'qa',
    sessionId: null,
    sessions: [],
    ticketId: null,
    ticketFilter: 'all',
    tickets: [],
    currentTicket: null,
    currentEvents: [],
    publicInfo: null,
    adminConfig: null,
    sending: false,
    sse: null,
    sseTicketId: null,
    ssePollTimer: null,
  };

  const $ = (id) => document.getElementById(id);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  function readStorage(key, fallback = '') {
    try {
      const val = window.localStorage.getItem(key);
      return val === null ? fallback : val;
    } catch {
      return fallback;
    }
  }

  function writeStorage(key, value) {
    try {
      if (value === null || value === undefined || value === '') {
        window.localStorage.removeItem(key);
      } else {
        window.localStorage.setItem(key, String(value));
      }
    } catch {
      // Ignore storage quota / privacy mode errors
    }
  }

  function escapeHtml(raw) {
    return String(raw ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatTime(ts) {
    if (!ts) return '-';
    const d = new Date(Number(ts) * 1000);
    if (Number.isNaN(d.getTime())) return '-';
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function formatShortTime(ts) {
    if (!ts) return '';
    const d = new Date(Number(ts) * 1000);
    if (Number.isNaN(d.getTime())) return '';
    const pad = (n) => String(n).padStart(2, '0');
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function statusInfo(status) {
    return STATUS_META[status] || { label: String(status || '未知'), cls: 'status-queued' };
  }

  function showToast(message, type = 'info', durationMs = 3600) {
    const container = $('toastContainer');
    if (!container) return;
    const el = document.createElement('div');
    el.className = `toast toast-${type}`;
    el.textContent = String(message || '');
    container.appendChild(el);
    window.setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 0.25s ease';
      window.setTimeout(() => el.remove(), 260);
    }, durationMs);
  }

  function applyTheme(theme) {
    const next = theme === 'paper' ? 'paper' : 'graphite';
    state.theme = next;
    document.documentElement.dataset.theme = next;
    writeStorage(STORAGE_KEYS.theme, next);
    const label = document.querySelector('#themeToggleBtn .btn-label');
    if (label) {
      label.textContent = next === 'paper' ? '石墨' : '暖纸';
    }
  }

  function toggleTheme() {
    applyTheme(state.theme === 'paper' ? 'graphite' : 'paper');
  }

  function isSafeHttpUrl(url) {
    return /^https?:\/\/[^\s<>"'`]+$/i.test(url);
  }

  function formatInlineMarkdown(escapedLine) {
    const codeTokens = [];
    let text = escapedLine.replace(/`([^`\n]+)`/g, (_m, code) => {
      const idx = codeTokens.length;
      codeTokens.push(`<code>${code}</code>`);
      return `\u0000CODE${idx}\u0000`;
    });

    const linkTokens = [];
    text = text.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, (_m, label, url) => {
      if (!isSafeHttpUrl(url)) return label;
      const idx = linkTokens.length;
      linkTokens.push(`<a href="${url}" target="_blank" rel="noopener noreferrer">${label}</a>`);
      return `\u0000LINK${idx}\u0000`;
    });

    text = text.replace(/(^|[\s(（])(https?:\/\/[^\s<>"'`），。；]+)/g, (m, pre, rawUrl) => {
      let url = rawUrl;
      let trail = '';
      while (url.length > 8) {
        const last = url[url.length - 1];
        if (last === ';' && /&(?:amp|lt|gt|quot|#39)$/.test(url.slice(0, -1))) break;
        if (/[.,;:!?)]/.test(last)) {
          trail = last + trail;
          url = url.slice(0, -1);
        } else {
          break;
        }
      }
      if (!isSafeHttpUrl(url)) return m;
      const idx = linkTokens.length;
      linkTokens.push(`<a href="${url}" target="_blank" rel="noopener noreferrer">${url}</a>`);
      return `${pre}\u0000LINK${idx}\u0000${trail}`;
    });

    text = text.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
    text = text.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, '$1<em>$2</em>');

    text = text.replace(/\u0000LINK(\d+)\u0000/g, (_m, i) => linkTokens[Number(i)] || '');
    text = text.replace(/\u0000CODE(\d+)\u0000/g, (_m, i) => codeTokens[Number(i)] || '');
    return text;
  }

  function renderMarkdown(rawText) {
    const src = String(rawText ?? '').replace(/\r\n?/g, '\n');
    if (!src.trim()) return '';

    const codeBlocks = [];
    const withPlaceholders = src.replace(/```([a-zA-Z0-9_+-]*)\n?([\s\S]*?)```/g, (_m, lang, code) => {
      const idx = codeBlocks.length;
      const safeLang = escapeHtml(lang || '').trim();
      const cls = safeLang ? ` class="lang-${safeLang}"` : '';
      codeBlocks.push(`<pre><code${cls}>${escapeHtml(code.replace(/\n$/, ''))}</code></pre>`);
      return `\n\u0000FENCE${idx}\u0000\n`;
    });

    const lines = withPlaceholders.split('\n');
    const out = [];
    let inUl = false;
    let inOl = false;
    let paraBuf = [];

    const flushPara = () => {
      if (paraBuf.length) {
        out.push(`<p>${paraBuf.map((l) => formatInlineMarkdown(escapeHtml(l))).join('<br>')}</p>`);
        paraBuf = [];
      }
    };
    const closeLists = () => {
      if (inUl) { out.push('</ul>'); inUl = false; }
      if (inOl) { out.push('</ol>'); inOl = false; }
    };

    for (const line of lines) {
      const trimmed = line.trim();
      const fenceMatch = /^\u0000FENCE(\d+)\u0000$/.exec(trimmed);
      if (fenceMatch) {
        flushPara();
        closeLists();
        out.push(codeBlocks[Number(fenceMatch[1])] || '');
        continue;
      }
      if (!trimmed) {
        flushPara();
        closeLists();
        continue;
      }
      if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
        flushPara();
        closeLists();
        out.push('<hr>');
        continue;
      }
      const headMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
      if (headMatch) {
        flushPara();
        closeLists();
        const lvl = headMatch[1].length;
        out.push(`<h${lvl}>${formatInlineMarkdown(escapeHtml(headMatch[2]))}</h${lvl}>`);
        continue;
      }
      const quoteMatch = /^>\s?(.*)$/.exec(trimmed);
      if (quoteMatch) {
        flushPara();
        closeLists();
        out.push(`<blockquote>${formatInlineMarkdown(escapeHtml(quoteMatch[1]))}</blockquote>`);
        continue;
      }
      const ulMatch = /^(?:[-*•])\s+(.+)$/.exec(trimmed);
      if (ulMatch) {
        flushPara();
        if (inOl) { out.push('</ol>'); inOl = false; }
        if (!inUl) { out.push('<ul>'); inUl = true; }
        out.push(`<li>${formatInlineMarkdown(escapeHtml(ulMatch[1]))}</li>`);
        continue;
      }
      const olMatch = /^\d+\.\s+(.+)$/.exec(trimmed);
      if (olMatch) {
        flushPara();
        if (inUl) { out.push('</ul>'); inUl = false; }
        if (!inOl) { out.push('<ol>'); inOl = true; }
        out.push(`<li>${formatInlineMarkdown(escapeHtml(olMatch[1]))}</li>`);
        continue;
      }
      closeLists();
      paraBuf.push(line);
    }
    flushPara();
    closeLists();
    return out.join('\n');
  }

  function renderDiffHtml(diffText) {
    const src = String(diffText || '').replace(/\r\n?/g, '\n');
    if (!src.trim()) {
      return '<div class="empty-state">无代码差异记录。</div>';
    }
    const lines = src.split('\n');
    const htmlLines = lines.map((line) => {
      let cls = 'diff-ctx';
      if (
        line.startsWith('diff --git') ||
        line.startsWith('index ') ||
        line.startsWith('--- ') ||
        line.startsWith('+++ ') ||
        line.startsWith('new file') ||
        line.startsWith('deleted file')
      ) {
        cls = 'diff-meta';
      } else if (line.startsWith('@@')) {
        cls = 'diff-hunk';
      } else if (line.startsWith('+')) {
        cls = 'diff-add';
      } else if (line.startsWith('-')) {
        cls = 'diff-del';
      }
      return `<span class="diff-line ${cls}">${escapeHtml(line) || ' '}</span>`;
    });
    return `<div class="diff-viewer">${htmlLines.join('')}</div>`;
  }

  function authHeaders(extra = {}) {
    const headers = { ...extra };
    if (state.accessCode) headers['X-Access-Code'] = state.accessCode;
    if (state.adminToken) headers['X-Admin-Token'] = state.adminToken;
    return headers;
  }

  function buildSseUrl(ticketId) {
    const params = new URLSearchParams();
    if (state.accessCode) params.set('access_code', state.accessCode);
    if (state.adminToken) params.set('admin_token', state.adminToken);
    const qs = params.toString();
    return `/api/tickets/${encodeURIComponent(ticketId)}/stream${qs ? `?${qs}` : ''}`;
  }

  async function apiFetch(url, options = {}) {
    const opts = {
      method: options.method || 'GET',
      headers: authHeaders(options.headers || {}),
    };
    if (options.body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = typeof options.body === 'string' ? options.body : JSON.stringify(options.body);
    }
    const resp = await window.fetch(url, opts);
    let data = {};
    try {
      data = await resp.json();
    } catch {
      data = { ok: false, error: `HTTP ${resp.status}` };
    }
    if (resp.status === 401 && data.code === 'ACCESS_CODE_REQUIRED') {
      openAuthModal('请输入有效访问码以继续使用服务');
    }
    if (!resp.ok || data.ok === false) {
      const err = new Error(data.error || `请求失败 (HTTP ${resp.status})`);
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function describeEvent(ev) {
    const t = String(ev?.event_type || '');
    const p = ev?.payload && typeof ev.payload === 'object' ? ev.payload : {};
    if (p.message) return String(p.message);
    switch (t) {
      case 'queued':
        return '工单已进入隔离沙箱队列';
      case 'status':
        return `状态更新：${statusInfo(p.status).label}`;
      case 'worktree_ready':
        return `已创建隔离 Worktree（分支 ${p.branch || '-'}，基线 ${p.base_commit || '-'}）`;
      case 'rag':
        return '正在检索温柔冒险手册与源码索引...';
      case 'llm_thinking':
        return `AI 推理中（第 ${p.step || '?'}/${p.max_steps || '?'} 步 · ${p.model || ''}）`;
      case 'tool_call':
        return `调用沙箱工具 ${p.tool || ''}${p.thought ? `：${p.thought}` : ''}`;
      case 'tool_result':
        return `工具 ${p.tool || ''} ${p.ok ? '执行成功' : `返回异常：${p.error || ''}`}`;
      case 'verifying':
        return '正在执行安全红线与 7 大质量门禁核验...';
      case 'verify_step':
        return `门禁阶段：${p.stage || ''}`;
      case 'verify_done':
        return p.summary || (p.ok ? '全部核验门禁通过' : '核验未通过');
      case 'verify_repair':
        return `核验未通过，自动启动第 ${p.round || 1}/${p.max_rounds || 2} 轮沙箱返工修复...`;
      case 'ai_review_start':
        return '7 大门禁已全绿，正在启动独立 AI 代码审核官复审 Diff...';
      case 'ai_review_done':
        return p.approved
          ? `独立 AI 审核通过（风险=${p.risk_level || 'low'}）：${p.review_summary || ''}`
          : `独立 AI 审核拦截（风险=${p.risk_level || 'high'}）：${p.review_summary || ''}`;
      case 'auto_publish_trigger':
        return '门禁与独立 AI 审核全绿，正在全自动双轨发布到 GitHub...';
      case 'publish_step':
        return `发布阶段：${p.stage || ''}`;
      case 'publish_done':
        return `双轨发布完成（版本 ${p.new_version || '-'}，提交 ${String(p.source_commit || '').slice(0, 8)}）`;
      case 'publish_error':
        return `发布异常：${p.error || '未知错误'}`;
      case 'rejected':
        return `工单已驳回${p.reason ? `：${p.reason}` : ''}`;
      case 'rolled_back':
        return `已回滚提交 ${String(p.reverted_commit || '').slice(0, 8)}`;
      case 'failed':
        return `执行异常：${p.error || '未知错误'}`;
      case 'auto_recovered':
        return p.message || '检测到服务曾重启，已自动续跑本工单...';
      case 'done':
        return p.summary || `处理完成（${statusInfo(p.status).label}）`;
      default:
        return t || '事件更新';
    }
  }

  function updatePublicUi(info) {
    if (!info) return;
    state.publicInfo = info;
    if (info.app_name) {
      $('appTitle').textContent = info.app_name;
      document.title = info.app_name;
    }
    const modelLabel = info.ai_backend === 'openai_compat'
      ? `OpenAI Compat · ${info.ai_model || ''}`
      : `${info.ai_model || 'AGY'} (${info.ai_effort || 'medium'})`;
    $('modelBadge').textContent = modelLabel;

    const sandboxBadge = $('sandboxBadge');
    if (sandboxBadge) {
      const span = sandboxBadge.querySelector('span');
      if (span) {
        span.textContent = info.emergency_stop
          ? '仅限温柔冒险沙箱 · 已开启发布急停'
          : '仅限温柔冒险沙箱 · 零越界';
      }
      sandboxBadge.classList.toggle('audit-fail', Boolean(info.emergency_stop));
    }

    const stats = info.stats || {};
    const byStatus = stats.by_status || {};
    const pending =
      (byStatus.verified_pending_approval || 0) +
      (byStatus.running || 0) +
      (byStatus.queued || 0) +
      (byStatus.fix_ready_verifying || 0) +
      (byStatus.publishing || 0);
    const total = Number(stats.tickets || 0);
    const badge = $('ticketCountBadge');
    if (badge) {
      const count = pending > 0 ? pending : total;
      badge.textContent = String(count);
      badge.classList.toggle('hidden', count <= 0);
      badge.title = `待处理 ${pending} / 全部工单 ${total}`;
    }

    const bugfixBtn = document.querySelector('.mode-btn[data-mode="bugfix"]');
    if (bugfixBtn) {
      const allowed = info.allow_user_bugfix !== false || state.role === 'admin';
      bugfixBtn.disabled = !allowed;
      bugfixBtn.title = allowed ? '' : '管理员当前已关闭用户端自动修 Bug 功能';
      if (!allowed && state.mode === 'bugfix') {
        setMode('qa');
      }
    }
  }

  async function loadPublicInfo() {
    try {
      const info = await apiFetch('/api/public/info');
      updatePublicUi(info);
      return info;
    } catch (err) {
      showToast(`无法获取服务状态：${err.message}`, 'error');
      return null;
    }
  }

  function updateAuthUi() {
    const label = $('authBtnLabel');
    const btn = $('authModalBtn');
    if (state.role === 'admin') {
      label.textContent = '管理员已解锁';
      btn.classList.add('btn-auth-admin');
    } else if (state.role === 'user') {
      label.textContent = '已验证用户';
      btn.classList.remove('btn-auth-admin');
    } else {
      label.textContent = '访问码 / 管理员';
      btn.classList.remove('btn-auth-admin');
    }

    const isAdmin = state.role === 'admin';
    $('adminLockedNotice').classList.toggle('hidden', isAdmin);
    $('adminPanel').classList.toggle('hidden', !isAdmin);
    updateTicketAdminActions();
    if (state.publicInfo) updatePublicUi(state.publicInfo);
  }

  async function verifyStoredAuth() {
    if (!state.adminToken && !state.accessCode) {
      if (state.publicInfo && !state.publicInfo.requires_access_code) {
        state.role = 'user';
      } else {
        state.role = 'guest';
      }
      updateAuthUi();
      return state.role;
    }
    try {
      const res = await apiFetch('/api/auth/check', {
        method: 'POST',
        body: {
          access_code: state.accessCode,
          admin_token: state.adminToken,
        },
      });
      state.role = res.role === 'admin' ? 'admin' : 'user';
    } catch {
      state.role = state.publicInfo && !state.publicInfo.requires_access_code ? 'user' : 'guest';
      if (state.adminToken) {
        state.adminToken = '';
        writeStorage(STORAGE_KEYS.adminToken, '');
      }
    }
    updateAuthUi();
    return state.role;
  }

  function openAuthModal(errorMessage = '') {
    $('accessCodeInput').value = state.accessCode || '';
    $('adminTokenInput').value = state.adminToken || '';
    const errEl = $('authError');
    if (errorMessage) {
      errEl.textContent = errorMessage;
      errEl.classList.remove('hidden');
    } else {
      errEl.textContent = '';
      errEl.classList.add('hidden');
    }
    $('authModal').classList.remove('hidden');
    window.setTimeout(() => {
      if (state.activeTab === 'admin') {
        $('adminTokenInput').focus();
      } else {
        $('accessCodeInput').focus();
      }
    }, 30);
  }

  function closeAuthModal() {
    $('authModal').classList.add('hidden');
  }

  async function handleAuthSubmit(evt) {
    evt.preventDefault();
    const errEl = $('authError');
    errEl.classList.add('hidden');
    const accessCode = $('accessCodeInput').value.trim();
    const adminToken = $('adminTokenInput').value.trim();
    const submitBtn = $('authSubmitBtn');
    submitBtn.disabled = true;
    try {
      const res = await apiFetch('/api/auth/check', {
        method: 'POST',
        body: { access_code: accessCode, admin_token: adminToken },
      });
      state.accessCode = accessCode;
      state.adminToken = res.role === 'admin' ? adminToken : '';
      state.role = res.role === 'admin' ? 'admin' : 'user';
      writeStorage(STORAGE_KEYS.accessCode, state.accessCode);
      writeStorage(STORAGE_KEYS.adminToken, state.adminToken);
      updateAuthUi();
      closeAuthModal();
      showToast(state.role === 'admin' ? '管理员令牌验证通过' : '用户访问凭据已验证', 'success');
      await refreshAllAuthorizedViews();
    } catch (err) {
      errEl.textContent = err.message || '凭据验证失败';
      errEl.classList.remove('hidden');
    } finally {
      submitBtn.disabled = false;
    }
  }

  function switchTab(tabName) {
    const valid = ['chat', 'tickets', 'admin'].includes(tabName) ? tabName : 'chat';
    state.activeTab = valid;
    writeStorage(STORAGE_KEYS.activeTab, valid);
    $$('.tab-btn').forEach((btn) => {
      const active = btn.dataset.tab === valid;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    $$('.view-panel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === `view-${valid}`);
    });
    if (valid === 'tickets' && state.role !== 'guest') {
      loadTickets();
    } else if (valid === 'admin' && state.role === 'admin') {
      loadAdminConfig();
    }
  }

  function setMode(mode) {
    const next = mode === 'bugfix' ? 'bugfix' : 'qa';
    state.mode = next;
    writeStorage(STORAGE_KEYS.mode, next);
    $$('.mode-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.mode === next);
    });
    const copy = MODE_COPY[next];
    $('chatSessionMeta').textContent = copy.meta;
    $('modeHint').textContent = copy.hint;
  }

  function renderEmptyChatHero() {
    return `
      <div class="empty-hero">
        <div class="hero-kicker">WENROU INSTRUMENT · SANDBOXED AI</div>
        <h2>温柔冒险技术问答与隔离沙箱修 Bug</h2>
        <p>左侧可一键点选常见问题；切换到「自动修 Bug · 隔离沙箱」后，Agent 将在独立 Git Worktree 中定位根因、生成最小补丁并执行 7 大门禁自动核验。</p>
      </div>
    `;
  }

  function renderSessions() {
    const list = $('sessionList');
    if (!state.sessions.length) {
      list.innerHTML = '<div class="empty-state">暂无历史会话</div>';
      return;
    }
    list.innerHTML = state.sessions
      .map((s) => {
        const active = s.id === state.sessionId ? ' active' : '';
        return `
          <button type="button" class="session-item${active}" data-session-id="${escapeHtml(s.id)}" role="listitem">
            <span class="session-title">${escapeHtml(s.title || '新对话')}</span>
            <span class="session-sub mono-meta">${escapeHtml(formatShortTime(s.updated_at || s.created_at))}</span>
          </button>
        `;
      })
      .join('');
  }

  async function loadSessions(autoSelect = false) {
    try {
      const res = await apiFetch('/api/sessions');
      state.sessions = Array.isArray(res.sessions) ? res.sessions : [];
      renderSessions();
      if (autoSelect && !state.sessionId && state.sessions.length > 0) {
        await selectSession(state.sessions[0].id);
      }
    } catch (err) {
      if (err.status !== 401) {
        showToast(`加载会话失败：${err.message}`, 'error');
      }
    }
  }

  async function createNewSession() {
    stopTicketStream();
    setLiveProgressVisible(false);
    try {
      const res = await apiFetch('/api/sessions', {
        method: 'POST',
        body: { title: '新对话' },
      });
      if (res.session) {
        state.sessionId = res.session.id;
        state.sessions = [res.session, ...state.sessions.filter((s) => s.id !== res.session.id)];
        renderSessions();
        $('chatMessages').innerHTML = renderEmptyChatHero();
        $('chatInput').focus();
      }
    } catch (err) {
      showToast(`新建会话失败：${err.message}`, 'error');
    }
  }

  function renderMessages(messages) {
    const box = $('chatMessages');
    if (!messages || !messages.length) {
      box.innerHTML = renderEmptyChatHero();
      return;
    }
    let lastUserPrompt = '';
    const html = messages
      .map((m) => {
        const isUser = m.role === 'user';
        if (isUser) lastUserPrompt = String(m.content || '');
        const modeTag = m.mode === 'bugfix' ? '隔离沙箱修 Bug' : '只读技术问答';
        const roleLabel = isUser ? '我' : '温柔冒险 AI';
        const meta = m.meta && typeof m.meta === 'object' ? m.meta : {};
        const bodyHtml = isUser
          ? `<p>${escapeHtml(m.content).replace(/\n/g, '<br>')}</p>`
          : renderMarkdown(m.content);

        let extras = '';
        if (!isUser && meta.ticket_id) {
          const st = meta.status ? statusInfo(meta.status) : null;
          const badge = st
            ? `<span class="status-badge ${st.cls}">${escapeHtml(st.label)}</span>`
            : '';
          extras += `
            <div class="ticket-link-card">
              <span>关联工单 <code class="mono">${escapeHtml(meta.ticket_id)}</code> ${badge}</span>
              <button type="button" class="btn btn-outline btn-sm" data-jump-ticket="${escapeHtml(meta.ticket_id)}">查看工单与 Diff</button>
            </div>
          `;
        }
        if (!isUser && meta.suggest_bugfix) {
          const summary = meta.bugfix_summary || lastUserPrompt || '请根据上述分析在隔离沙箱中定位并修复该 Bug。';
          extras += `
            <div class="step-card">
              <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
                <span>检测到可能属于代码缺陷，可一键切换至隔离沙箱自动定位修复。</span>
                <button type="button" class="btn btn-primary btn-sm" data-suggest-bugfix="${escapeHtml(summary)}">以此问题发起隔离沙箱自动修 Bug</button>
              </div>
            </div>
          `;
        }

        return `
          <div class="msg ${isUser ? 'msg-user' : 'msg-assistant'}">
            <div class="msg-meta">
              <span>${roleLabel}</span>
              <span>·</span>
              <span>${modeTag}</span>
              <span>·</span>
              <span class="mono-meta">${escapeHtml(formatShortTime(m.created_at))}</span>
            </div>
            <div class="msg-bubble">${bodyHtml}${extras}</div>
          </div>
        `;
      })
      .join('');
    box.innerHTML = html;
    box.scrollTop = box.scrollHeight;
  }

  function appendOptimisticMessage(text, mode) {
    const box = $('chatMessages');
    if (box.querySelector('.empty-hero')) {
      box.innerHTML = '';
    }
    const modeTag = mode === 'bugfix' ? '隔离沙箱修 Bug' : '只读技术问答';
    const wrapper = document.createElement('div');
    wrapper.className = 'msg msg-user';
    wrapper.innerHTML = `
      <div class="msg-meta">
        <span>我</span>
        <span>·</span>
        <span>${modeTag}</span>
        <span>·</span>
        <span class="mono-meta">刚刚</span>
      </div>
      <div class="msg-bubble"><p>${escapeHtml(text).replace(/\n/g, '<br>')}</p></div>
    `;
    box.appendChild(wrapper);
    box.scrollTop = box.scrollHeight;
  }

  async function selectSession(sessionId) {
    state.sessionId = sessionId;
    renderSessions();
    try {
      const res = await apiFetch(`/api/sessions/${encodeURIComponent(sessionId)}/messages`);
      renderMessages(res.messages || []);
      const activeTicket = (res.tickets || []).find((t) => !TERMINAL_STATUSES.has(t.status));
      if (activeTicket) {
        startTicketStream(activeTicket.id);
      } else if (state.sseTicketId) {
        stopTicketStream();
        setLiveProgressVisible(false);
      }
    } catch (err) {
      showToast(`加载会话消息失败：${err.message}`, 'error');
    }
  }

  function setLiveProgressVisible(visible, summary = '') {
    const box = $('liveProgressBox');
    if (!visible) {
      box.classList.add('hidden');
      $('liveProgressSteps').innerHTML = '';
      return;
    }
    box.classList.remove('hidden', 'collapsed');
    $('liveProgressToggle').setAttribute('aria-expanded', 'true');
    if (summary) {
      $('liveProgressSummary').textContent = summary;
    }
  }

  function appendLiveStep(ev) {
    const text = describeEvent(ev);
    $('liveProgressSummary').textContent = text;
    const stepsEl = $('liveProgressSteps');
    const row = document.createElement('div');
    row.className = 'live-step-row';
    const ts = ev?.created_at ? formatShortTime(ev.created_at) : '';
    row.innerHTML = `
      <span class="mono-meta">${escapeHtml(ts)}</span>
      <span>${escapeHtml(text)}</span>
    `;
    stepsEl.appendChild(row);
    stepsEl.scrollTop = stepsEl.scrollHeight;
  }

  function stopTicketStream() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    if (state.ssePollTimer) {
      window.clearInterval(state.ssePollTimer);
      state.ssePollTimer = null;
    }
    state.sseTicketId = null;
  }

  function startTicketStream(ticketId) {
    stopTicketStream();
    state.sseTicketId = ticketId;
    setLiveProgressVisible(true, `工单 ${ticketId} 正在隔离沙箱中执行，实时同步进度...`);
    $('liveProgressSteps').innerHTML = '';
    const seenEventIds = new Set();
    let finalized = false;

    const recordStep = (ev) => {
      if (!ev) return;
      const eid = ev.id !== undefined ? String(ev.id) : '';
      if (eid && seenEventIds.has(eid)) return;
      if (eid) seenEventIds.add(eid);
      appendLiveStep(ev);
    };

    const es = new window.EventSource(buildSseUrl(ticketId));
    state.sse = es;

    const finalizeStream = async (ticket) => {
      if (finalized) return;
      finalized = true;
      stopTicketStream();
      state.sending = false;
      $('sendBtn').disabled = false;
      setLiveProgressVisible(false);
      if (state.sessionId) {
        await selectSession(state.sessionId);
      }
      await Promise.all([loadSessions(false), loadTickets(), loadPublicInfo()]);
      if (state.ticketId === ticketId) {
        await selectTicket(ticketId);
      }
      if (ticket) {
        const st = statusInfo(ticket.status);
        const toastType =
          ticket.status === 'failed' || ticket.status === 'verify_failed'
            ? 'error'
            : ticket.status === 'published' || ticket.status === 'verified_pending_approval' || ticket.status === 'answered'
              ? 'success'
              : 'info';
        showToast(`工单 ${ticket.id}：${st.label}`, toastType);
      }
    };

    const syncFromApi = async () => {
      if (finalized || state.sseTicketId !== ticketId) return;
      try {
        const detail = await apiFetch(`/api/tickets/${encodeURIComponent(ticketId)}`);
        if (Array.isArray(detail.events)) {
          detail.events.forEach(recordStep);
        }
        if (detail.ticket && TERMINAL_STATUSES.has(detail.ticket.status)) {
          await finalizeStream(detail.ticket);
        }
      } catch {
        // Transient network hiccup; next 4s poll will retry cleanly
      }
    };

    state.ssePollTimer = window.setInterval(syncFromApi, 4000);
    syncFromApi();

    es.addEventListener('step', (evt) => {
      try {
        const ev = JSON.parse(evt.data);
        recordStep(ev);
      } catch {
        // Ignore malformed frame
      }
    });

    es.addEventListener('done', async (evt) => {
      let ticket = null;
      try {
        const payload = JSON.parse(evt.data);
        ticket = payload.ticket || null;
      } catch {
        // Ignore parse error
      }
      await finalizeStream(ticket);
    });

    es.onerror = () => {
      if (state.sse !== es) return;
      syncFromApi();
    };
  }

  async function handleChatSubmit(evt) {
    evt.preventDefault();
    if (state.sending) return;
    const input = $('chatInput');
    const message = input.value.trim();
    if (!message) return;

    state.sending = true;
    $('sendBtn').disabled = true;
    const mode = state.mode;
    appendOptimisticMessage(message, mode);
    input.value = '';

    try {
      const res = await apiFetch('/api/chat', {
        method: 'POST',
        body: {
          session_id: state.sessionId,
          message,
          mode,
        },
      });
      if (res.session && res.session.id) {
        state.sessionId = res.session.id;
      }
      state.sending = false;
      $('sendBtn').disabled = false;
      await loadSessions(false);
      if (res.ticket && res.ticket.id) {
        startTicketStream(res.ticket.id);
      }
    } catch (err) {
      state.sending = false;
      $('sendBtn').disabled = false;
      showToast(err.message || '发送失败', 'error');
      if (state.sessionId) {
        await selectSession(state.sessionId);
      }
    }
  }

  function renderTicketList() {
    const list = $('ticketList');
    if (!state.tickets.length) {
      list.innerHTML = '<div class="empty-state">当前筛选条件下暂无修复工单，可在问答区切换至「自动修 Bug」提交。</div>';
      return;
    }
    list.innerHTML = state.tickets
      .map((t) => {
        const active = t.id === state.ticketId ? ' active' : '';
        const st = statusInfo(t.status);
        const modeLabel = t.mode === 'bugfix' ? '自动修 Bug' : '技术问答';
        const filesCnt = Array.isArray(t.changed_files) ? t.changed_files.length : 0;
        return `
          <div class="ticket-card${active}" data-ticket-id="${escapeHtml(t.id)}" role="button" tabindex="0">
            <div class="ticket-card-top">
              <span class="status-badge ${st.cls}">${escapeHtml(st.label)}</span>
              <span class="mode-tag">${modeLabel}</span>
            </div>
            <div class="ticket-card-title">${escapeHtml(t.title || t.id)}</div>
            <div class="ticket-card-meta">
              <span class="mono">${escapeHtml(t.id)}</span>
              ${filesCnt > 0 ? `<span>改动 ${filesCnt} 文件</span>` : ''}
              <span>${escapeHtml(formatShortTime(t.updated_at || t.created_at))}</span>
            </div>
          </div>
        `;
      })
      .join('');
  }

  async function loadTickets() {
    try {
      const qs = state.ticketFilter && state.ticketFilter !== 'all'
        ? `?status=${encodeURIComponent(state.ticketFilter)}`
        : '';
      const res = await apiFetch(`/api/tickets${qs}`);
      state.tickets = Array.isArray(res.tickets) ? res.tickets : [];
      renderTicketList();
      if (state.ticketId && state.tickets.some((t) => t.id === state.ticketId)) {
        // Keep current selection highlighted
        renderTicketList();
      }
    } catch (err) {
      if (err.status !== 401) {
        showToast(`加载工单列表失败：${err.message}`, 'error');
      }
    }
  }

  function renderTicketDetail(ticket, events) {
    const container = $('ticketDetailContent');
    if (!ticket) {
      container.innerHTML = '<div class="empty-state">请选择左侧工单，查看根因分析、安全红线审计、7 大门禁矩阵与 Unified Diff。</div>';
      return;
    }

    const st = statusInfo(ticket.status);
    const modeLabel = ticket.mode === 'bugfix' ? '隔离沙箱修 Bug' : '只读技术问答';
    const files = Array.isArray(ticket.changed_files) ? ticket.changed_files : [];
    const audit = ticket.security_audit && typeof ticket.security_audit === 'object' ? ticket.security_audit : {};
    const vr = ticket.verify_result && typeof ticket.verify_result === 'object' ? ticket.verify_result : {};
    const pr = ticket.publish_result && typeof ticket.publish_result === 'object' ? ticket.publish_result : {};

    const fileTagsHtml = files.length
      ? `<div class="detail-meta-row">${files.map((f) => `<span class="mode-tag mono">${escapeHtml(f)}</span>`).join('')}</div>`
      : '';

    const errorHtml = ticket.error_text
      ? `<div class="audit-banner audit-fail" style="margin-top:10px;"><strong>异常说明：</strong><span>${escapeHtml(ticket.error_text)}</span></div>`
      : '';

    let html = `
      <section class="detail-section">
        <div class="detail-header">
          <div>
            <h3>${escapeHtml(ticket.title || ticket.id)}</h3>
            <div class="detail-meta-row">
              <span class="mono">ID: ${escapeHtml(ticket.id)}</span>
              <span>模式: ${modeLabel}</span>
              ${ticket.branch_name ? `<span class="mono">分支: ${escapeHtml(ticket.branch_name)}</span>` : ''}
              ${ticket.base_commit ? `<span class="mono">基线: ${escapeHtml(String(ticket.base_commit).slice(0, 10))}</span>` : ''}
              <span class="mono-meta">更新: ${escapeHtml(formatTime(ticket.updated_at || ticket.created_at))}</span>
            </div>
          </div>
          <span class="status-badge ${st.cls}">${escapeHtml(st.label)}</span>
        </div>
        ${fileTagsHtml}
        ${ticket.user_prompt ? `<div class="step-card"><strong>原始请求：</strong>${escapeHtml(ticket.user_prompt)}</div>` : ''}
        ${errorHtml}
      </section>
    `;

    if (ticket.root_cause || ticket.fix_summary || ticket.answer_markdown) {
      html += `
        <section class="detail-section">
          <h4>根因定位与修复摘要</h4>
          ${ticket.root_cause ? `<p><strong>根因：</strong>${escapeHtml(ticket.root_cause)}</p>` : ''}
          ${ticket.fix_summary ? `<p><strong>修复摘要：</strong>${escapeHtml(ticket.fix_summary)}</p>` : ''}
          ${ticket.answer_markdown ? `<div class="msg-bubble" style="margin-top:8px;">${renderMarkdown(ticket.answer_markdown)}</div>` : ''}
        </section>
      `;
    }

    if (Object.keys(audit).length > 0) {
      const violations = Array.isArray(audit.violations) ? audit.violations : [];
      const auditOk = Boolean(audit.ok);
      const bannerCls = auditOk ? 'audit-pass' : 'audit-fail';
      const titleTxt = auditOk
        ? '安全红线与只读 DMA 差异审计通过（零越界、零内存写入、零敏感泄露）'
        : `安全红线审计拦截（发现 ${violations.length} 项违规）`;
      const violHtml = violations.length
        ? `<ul style="margin:6px 0 0;padding-left:18px;width:100%;">${violations.map((v) => `<li>${escapeHtml(v)}</li>`).join('')}</ul>`
        : '';
      html += `
        <section class="detail-section">
          <h4>安全红线审计</h4>
          <div class="audit-banner ${bannerCls}">
            <strong>${escapeHtml(titleTxt)}</strong>
            ${violHtml}
          </div>
        </section>
      `;
    }

    if (Object.keys(vr).length > 0) {
      if (vr.ai_review && typeof vr.ai_review === 'object' && !vr.ai_review.skipped) {
        const rev = vr.ai_review;
        const revOk = Boolean(rev.approved);
        const revCls = revOk ? 'audit-pass' : 'audit-fail';
        const revIssues = Array.isArray(rev.issues) ? rev.issues : [];
        const revTitle = revOk
          ? `独立 AI 代码审核通过（风险等级：${rev.risk_level || 'low'}）`
          : `独立 AI 代码审核拦截（风险等级：${rev.risk_level || 'high'}）`;
        const issueList = revIssues.length
          ? `<ul style="margin:6px 0 0;padding-left:18px;width:100%;">${revIssues.map((x) => `<li>${escapeHtml(x)}</li>`).join('')}</ul>`
          : '';
        html += `
          <section class="detail-section">
            <h4>独立 AI 自动代码审核</h4>
            <div class="audit-banner ${revCls}">
              <strong>${escapeHtml(revTitle)}</strong>
              ${rev.review_summary ? `<div style="margin-top:4px;width:100%;">${escapeHtml(rev.review_summary)}</div>` : ''}
              ${issueList}
            </div>
          </section>
        `;
      }

      const gates = Array.isArray(vr.gates) ? vr.gates : [];
      const gateRows = gates.length
        ? gates
            .map((g, idx) => {
              const pass = Boolean(g.passed);
              const rowCls = pass ? 'gate-pass' : 'gate-fail';
              const pillCls = pass ? 'status-pass' : 'status-failed';
              const dt = typeof g.duration_s === 'number' ? `${g.duration_s.toFixed(2)}s` : '-';
              return `
                <div class="gate-row ${rowCls}">
                  <span class="mono-meta">#${idx + 1}</span>
                  <span>${escapeHtml(g.name || 'gate')}</span>
                  <span class="status-badge ${pillCls}">${pass ? 'PASS' : `FAIL (rc=${g.returncode ?? '?'})`}</span>
                  <span class="gate-time">${escapeHtml(dt)}</span>
                </div>
              `;
            })
            .join('')
        : '<div class="muted">暂无分项门禁记录。</div>';

      const logTail = vr.log_tail
        ? `<details style="margin-top:10px;"><summary style="cursor:pointer;font-size:12.5px;color:var(--text-muted);">展开核验日志尾部（${escapeHtml(String(vr.log_tail).length)} 字符）</summary><pre class="diff-viewer" style="padding:10px 12px;margin-top:8px;white-space:pre-wrap;">${escapeHtml(vr.log_tail)}</pre></details>`
        : '';

      html += `
        <section class="detail-section">
          <div class="detail-header" style="margin-bottom:8px;">
            <h4 style="margin:0;">7 大质量门禁核验矩阵</h4>
            <span class="status-badge ${vr.ok ? 'status-pass' : 'status-verify_failed'}">${escapeHtml(vr.summary || (vr.ok ? '核验通过' : '核验未通过'))}</span>
          </div>
          <div class="gate-matrix">${gateRows}</div>
          ${logTail}
        </section>
      `;
    }

    if (ticket.diff_text) {
      html += `
        <section class="detail-section">
          <h4>Unified Diff 变更预览</h4>
          ${renderDiffHtml(ticket.diff_text)}
        </section>
      `;
    }

    if (Object.keys(pr).length > 0 && (pr.source_commit || pr.new_version || pr.release_url || pr.rollback)) {
      const relLink = pr.release_url && isSafeHttpUrl(pr.release_url)
        ? `<a href="${escapeHtml(pr.release_url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(pr.release_url)}</a>`
        : '<span class="muted">未发布公开 Release</span>';
      const warnBox = pr.release_warning
        ? `<div class="audit-banner audit-warn" style="margin-top:10px;">${escapeHtml(pr.release_warning)}</div>`
        : '';
      const rbBox = pr.rollback && pr.rollback.revert_commit
        ? `<div class="audit-banner audit-warn" style="margin-top:10px;">已回滚：revert commit <code class="mono">${escapeHtml(String(pr.rollback.revert_commit).slice(0, 10))}</code></div>`
        : '';

      html += `
        <section class="detail-section">
          <h4>双轨发布结果</h4>
          <div class="kv-grid">
            <div class="kv-item">
              <div class="kv-label">源码提交 SHA</div>
              <div class="kv-val mono">${escapeHtml(String(pr.source_commit || '-').slice(0, 12))}</div>
            </div>
            <div class="kv-item">
              <div class="kv-label">版本号变更</div>
              <div class="kv-val mono">${escapeHtml(pr.old_version || '-')} → ${escapeHtml(pr.new_version || '-')}</div>
            </div>
            <div class="kv-item">
              <div class="kv-label">GitHub Release</div>
              <div class="kv-val">${relLink}</div>
            </div>
            ${pr.installer_sha256 ? `<div class="kv-item"><div class="kv-label">安装包 SHA-256</div><div class="kv-val mono">${escapeHtml(String(pr.installer_sha256).slice(0, 24))}...</div></div>` : ''}
          </div>
          ${warnBox}
          ${rbBox}
        </section>
      `;
    }

    const evList = Array.isArray(events) ? events : [];
    const timelineHtml = evList.length
      ? evList
          .map((ev) => `
            <div class="timeline-item">
              <span class="timeline-time">${escapeHtml(formatTime(ev.created_at))} · <code class="mono">${escapeHtml(ev.event_type)}</code></span>
              <span>${escapeHtml(describeEvent(ev))}</span>
            </div>
          `)
          .join('')
      : '<div class="muted">暂无审计事件。</div>';

    html += `
      <section class="detail-section">
        <h4>全链路审计时间线</h4>
        <div class="audit-timeline">${timelineHtml}</div>
      </section>
    `;

    container.innerHTML = html;
  }

  function updateTicketAdminActions() {
    const bar = $('ticketAdminActions');
    const t = state.currentTicket;
    const isAdmin = state.role === 'admin';
    if (!isAdmin || !t) {
      bar.classList.add('hidden');
      return;
    }
    bar.classList.remove('hidden');
    const emergency = Boolean(state.publicInfo?.emergency_stop);
    const hasWorktree = Boolean(t.worktree_path);
    const busy = ['queued', 'running', 'fix_ready_verifying', 'publishing'].includes(t.status);

    const reverifyBtn = $('reverifyTicketBtn');
    const publishBtn = $('approvePublishBtn');
    const rejectBtn = $('rejectTicketBtn');
    const rollbackBtn = $('rollbackTicketBtn');

    reverifyBtn.disabled = busy || t.mode !== 'bugfix' || !hasWorktree || ['published', 'rejected', 'rolled_back'].includes(t.status);
    publishBtn.disabled = emergency || t.status !== 'verified_pending_approval' || !(t.verify_result && t.verify_result.ok);
    publishBtn.title = emergency ? '发布急停已开启，禁止发布' : '';
    rejectBtn.disabled = busy || ['published', 'rejected', 'rolled_back', 'answered'].includes(t.status);
    rollbackBtn.disabled = busy || t.status !== 'published' || !(t.publish_result && t.publish_result.source_commit);
  }

  async function selectTicket(ticketId) {
    state.ticketId = ticketId;
    renderTicketList();
    try {
      const res = await apiFetch(`/api/tickets/${encodeURIComponent(ticketId)}`);
      state.currentTicket = res.ticket || null;
      state.currentEvents = Array.isArray(res.events) ? res.events : [];
      renderTicketDetail(state.currentTicket, state.currentEvents);
      updateTicketAdminActions();
    } catch (err) {
      showToast(`加载工单详情失败：${err.message}`, 'error');
    }
  }

  async function handleTicketAction(action) {
    const t = state.currentTicket;
    if (!t) return;
    const btns = ['reverifyTicketBtn', 'approvePublishBtn', 'rejectTicketBtn', 'rollbackTicketBtn'].map($);

    let endpoint = '';
    let body = {};
    if (action === 'verify') {
      endpoint = `/api/admin/tickets/${encodeURIComponent(t.id)}/verify`;
    } else if (action === 'publish') {
      const bump = $('optBumpVersion').checked;
      const pubRel = $('optPublishPublic').checked;
      const ok = window.confirm(
        `确认批准并双轨发布工单 ${t.id}？\n- 递增版本号：${bump ? '是' : '否'}\n- 同步公开 Release：${pubRel ? '是' : '否'}`
      );
      if (!ok) return;
      endpoint = `/api/admin/tickets/${encodeURIComponent(t.id)}/publish`;
      body = { bump_version: bump, publish_release: pubRel };
    } else if (action === 'reject') {
      const reason = window.prompt('请输入驳回原因（可选，点击取消将中止操作）：', '');
      if (reason === null) return;
      endpoint = `/api/admin/tickets/${encodeURIComponent(t.id)}/reject`;
      body = { reason };
    } else if (action === 'rollback') {
      const ok = window.confirm(`确认对工单 ${t.id} 执行 git revert 回滚并推送源码仓？`);
      if (!ok) return;
      endpoint = `/api/admin/tickets/${encodeURIComponent(t.id)}/rollback`;
    } else {
      return;
    }

    btns.forEach((b) => { if (b) b.disabled = true; });
    try {
      showToast(`正在执行操作 (${action})，请稍候...`, 'info', 2500);
      const res = await apiFetch(endpoint, { method: 'POST', body });
      if (action === 'verify') {
        const passed = Boolean(res.verify_result?.ok);
        showToast(res.verify_result?.summary || (passed ? '重新核验通过' : '核验未通过'), passed ? 'success' : 'error');
      } else if (action === 'publish') {
        showToast(`双轨发布成功！版本 ${res.publish_result?.new_version || ''}`, 'success');
      } else if (action === 'reject') {
        showToast('工单已驳回并清理隔离沙箱', 'warn');
      } else if (action === 'rollback') {
        showToast(`已成功回滚提交 ${String(res.rollback?.revert_commit || '').slice(0, 8)}`, 'warn');
      }
      await Promise.all([loadTickets(), loadPublicInfo(), selectTicket(t.id)]);
    } catch (err) {
      showToast(`操作失败：${err.message}`, 'error', 5000);
      await selectTicket(t.id);
    }
  }

  function ensureSelectOption(selectEl, value) {
    if (!selectEl || !value) return;
    const exists = Array.from(selectEl.options).some((opt) => opt.value === value);
    if (!exists) {
      const opt = document.createElement('option');
      opt.value = value;
      opt.textContent = value;
      selectEl.appendChild(opt);
    }
    selectEl.value = value;
  }

  function populateAdminForm(cfg) {
    if (!cfg) return;
    state.adminConfig = cfg;
    const pub = cfg.publishing || {};
    const ai = cfg.ai || {};
    const sec = cfg.security || {};

    $('emergencyStopToggle').checked = Boolean(pub.emergency_stop);
    $('emergencyBanner').classList.toggle('active', Boolean(pub.emergency_stop));

    $('autoPublishToggle').checked = Boolean(pub.auto_publish_after_verify);
    $('autoPublishDesc').textContent = pub.auto_publish_after_verify
      ? '已开启全自动发布：全部 7 项门禁与安全红线通过后，将自动独立复审、提交源码并发布公开 Release。'
      : '关闭时（推荐）：全部门禁与安全红线通过后，仍需管理员在工单详情页一键确认发布。';

    const syncToggle = $('dshSyncNotifyToggle');
    if (syncToggle) {
      syncToggle.checked = Boolean(pub.notify_dsh_sessions_on_publish);
    }
    const autoDet = $('cfgDshAutoDetect');
    if (autoDet) {
      autoDet.checked = pub.dsh_sync_auto_detect !== false;
    }
    const sidsInput = $('cfgDshSessionIds');
    if (sidsInput) {
      const arr = Array.isArray(pub.dsh_sync_session_ids) ? pub.dsh_sync_session_ids : [];
      sidsInput.value = arr.join(', ');
    }

    ensureSelectOption($('cfgAiBackend'), ai.backend || 'agy_cli');
    ensureSelectOption($('cfgAiModel'), ai.model || 'gemini-4-neon-medium');
    ensureSelectOption($('cfgAiEffort'), ai.effort || 'medium');
    $('cfgAiTimeout').value = String(ai.timeout_s ?? 120);
    $('cfgOpenaiUrl').value = ai.openai_base_url || '';
    $('cfgOpenaiModel').value = ai.openai_model || '';
    $('cfgOpenaiKey').value = '';
    $('cfgOpenaiKey').placeholder = ai.openai_api_key_set
      ? `已设置 (${ai.openai_api_key_masked || '****'})，留空保持不变`
      : '留空表示本地免密或保持不变';

    $('cfgUserAccessCode').value = sec.user_access_code || '';
    $('cfgRateLimit').value = String(sec.rate_limit_per_min ?? 20);
    $('cfgMaxConcurrent').value = String(sec.max_concurrent_jobs ?? 2);
    $('cfgAllowUserBugfix').checked = sec.allow_user_bugfix !== false;
  }

  function renderWorkspaceStatus(data) {
    const box = $('workspaceStatusBox');
    const cfg = data.config || {};
    const ws = cfg.workspaces || {};
    const pub = cfg.publishing || {};
    const stats = data.stats || {};
    const byStatus = stats.by_status || {};
    const lockdown = data.lockdown || {};

    box.innerHTML = `
      <div class="kv-grid">
        <div class="kv-item">
          <div class="kv-label">私有源码仓（工作区）</div>
          <div class="kv-val">${ws.source_configured ? `已挂载 · ${escapeHtml(ws.source_name || '已配置')}` : '未配置或目录不可访问'}</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">公开文档 / Release 仓</div>
          <div class="kv-val">${ws.release_configured ? `已挂载 · ${escapeHtml(ws.release_name || '已配置')}` : '未配置'}</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">本地 AGY CLI 状态</div>
          <div class="kv-val">${data.agy_cli_ready ? '已就绪 · 零工具锁定生效' : '未检测到 agy 可执行文件'}</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">双轨目标仓库</div>
          <div class="kv-val mono">${escapeHtml(pub.source_repo_slug || '-')} → ${escapeHtml(pub.release_repo_slug || '-')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">累计会话 / 工单</div>
          <div class="kv-val mono">${Number(stats.sessions || 0)} 会话 · ${Number(stats.tickets || 0)} 工单（待发布 ${Number(byStatus.verified_pending_approval || 0)} / 已发布 ${Number(byStatus.published || 0)}）</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">沙箱工具锁定校验</div>
          <div class="kv-val">${lockdown.ok === false ? '警告：锁定未完整' : 'STRICT LOCKDOWN PASS'}</div>
        </div>
      </div>
    `;
  }

  function renderTunnelStatus(tunnel) {
    const box = $('tunnelStatusBox');
    if (!box) return;
    const t = tunnel || {};
    state.tunnelInfo = t;
    const supLabel = t.supervisor_alive
      ? `独立守护运行中 (PID ${t.supervisor_pid})`
      : '未检测到独立守护（请运行 启动公网穿透.bat）';
    const pubMagic = t.magic_link || t.public_url || '未检测到活跃公网链接';
    const locMagic = t.local_magic_link || t.local_url || 'http://127.0.0.1:18960/';
    box.innerHTML = `
      <div class="kv-grid">
        <div class="kv-item">
          <div class="kv-label">独立守护状态</div>
          <div class="kv-val">${escapeHtml(supLabel)}</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">本机零延迟入口</div>
          <div class="kv-val mono"><a href="${escapeHtml(locMagic)}" target="_blank" rel="noopener">${escapeHtml(locMagic)}</a></div>
        </div>
        <div class="kv-item" style="grid-column:1 / -1;">
          <div class="kv-label">发给用户的免输码公网链接</div>
          <div class="kv-val mono">${t.magic_link ? `<a href="${escapeHtml(pubMagic)}" target="_blank" rel="noopener">${escapeHtml(pubMagic)}</a>` : escapeHtml(pubMagic)}</div>
        </div>
      </div>
    `;
  }

  function renderDshSessions(data) {
    const box = $('dshSessionsBox');
    if (!box) return;
    const h = data.bridge_health || {};
    const repo = data.repo_state || {};
    const sessions = Array.isArray(data.sessions) ? data.sessions : [];
    const history = Array.isArray(data.history) ? data.history : [];
    const wenrouList = sessions.filter((s) => s.matched_wenrou).slice(0, 6);

    const sessRows = wenrouList.length
      ? wenrouList
          .map((s) => {
            const liveBadge = s.has_live_agent ? '活跃' : '待机';
            return `<div class="timeline-item" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
              <span><code class="mono">${escapeHtml(s.id)}</code> · ${escapeHtml(s.cwd_short || '-')} · ${escapeHtml(s.model || 'idle')} (${liveBadge})</span>
              <button type="button" class="btn btn-outline btn-sm" data-pick-dsh-sid="${escapeHtml(s.id)}">指定此会话</button>
            </div>`;
          })
          .join('')
      : '<div class="muted">当前未匹配到活跃的温柔冒险本地会话。</div>';

    const histRows = history.slice(0, 5)
      .map((ev) => {
        const sentCnt = Array.isArray(ev.sent) ? ev.sent.length : 0;
        const failCnt = Array.isArray(ev.failed) ? ev.failed.length : 0;
        const tag = ev.ok ? `成功(${sentCnt})` : `异常(成${sentCnt}/败${failCnt})`;
        return `<div class="timeline-item"><span class="mono-meta">${escapeHtml(ev.timestamp || '')} · ${escapeHtml(ev.reason || '')} · ${escapeHtml(tag)}</span><span>${escapeHtml((ev.preview || '').slice(0, 120))}</span></div>`;
      })
      .join('');

    box.innerHTML = `
      <div class="kv-grid" style="margin-bottom:10px;">
        <div class="kv-item">
          <div class="kv-label">本机 DSH 会话桥</div>
          <div class="kv-val">${h.available ? `在线 · ${Number(h.active_session_count || 0)} 活跃会话（匹配温柔冒险 ${Number(data.matched_count || 0)}）` : `未连通（${escapeHtml(h.error || '离线')}）`}</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">当前版本状态</div>
          <div class="kv-val mono">源码 v${escapeHtml(repo.source_version || '?')} · 公开 v${escapeHtml(repo.release_version || '?')}</div>
        </div>
        <div class="kv-item" style="grid-column:1 / -1;">
          <div class="kv-label">私有源码最新提交</div>
          <div class="kv-val mono">${escapeHtml(repo.source_head || '-')}</div>
        </div>
      </div>
      <div class="section-label" style="margin-top:8px;">最新活跃的温柔冒险本地会话</div>
      <div class="audit-timeline">${sessRows}</div>
      ${histRows ? `<div class="section-label" style="margin-top:10px;">最近跨会话播报记录</div><div class="audit-timeline">${histRows}</div>` : ''}
    `;
  }

  async function loadDshSessions() {
    if (state.role !== 'admin') return;
    try {
      const data = await apiFetch('/api/admin/dsh-sessions');
      renderDshSessions(data);
    } catch (err) {
      const box = $('dshSessionsBox');
      if (box) box.innerHTML = `<div class="muted">加载 DSH 会话状态失败：${escapeHtml(err.message)}</div>`;
    }
  }

  async function handleManualDshSync() {
    const btn = $('manualDshSyncBtn');
    if (btn) btn.disabled = true;
    try {
      const rawIds = ($('cfgDshSessionIds')?.value || '').split(',').map((s) => s.trim()).filter(Boolean);
      const res = await apiFetch('/api/admin/dsh-sync/notify', {
        method: 'POST',
        body: {
          session_ids: rawIds,
          auto_detect: Boolean($('cfgDshAutoDetect')?.checked ?? true),
        },
      });
      const sent = res.sync_result?.sent || [];
      showToast(`已向 ${sent.length} 个本地会话推送最新版本号同步通知`, 'success');
      await loadDshSessions();
    } catch (err) {
      showToast(`跨会话播报失败：${err.message}`, 'error', 5000);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function loadAdminConfig() {
    if (state.role !== 'admin') return;
    try {
      const data = await apiFetch('/api/admin/config');
      populateAdminForm(data.config);
      renderWorkspaceStatus(data);
      renderTunnelStatus(data.tunnel);
      loadDshSessions();
    } catch (err) {
      showToast(`加载管理员配置失败：${err.message}`, 'error');
    }
  }

  async function handleQuickToggle(field, toggleEl) {
    const nextVal = Boolean(toggleEl.checked);
    toggleEl.disabled = true;
    try {
      const res = await apiFetch('/api/admin/config', {
        method: 'POST',
        body: { publishing: { [field]: nextVal } },
      });
      populateAdminForm(res.config);
      await loadPublicInfo();
      updateTicketAdminActions();
      const label = field === 'emergency_stop'
        ? (nextVal ? '已开启发布急停熔断' : '已解除发布急停')
        : field === 'notify_dsh_sessions_on_publish'
          ? (nextVal ? '已开启发版后自动向本机开发会话播报同步' : '已关闭发版后自动跨会话播报')
          : (nextVal ? '已开启 7 门禁全绿自动发布' : '已切换为管理员人工审批发布');
      showToast(label, field === 'emergency_stop' && nextVal ? 'warn' : 'success');
    } catch (err) {
      toggleEl.checked = !nextVal;
      showToast(`开关保存失败：${err.message}`, 'error');
    } finally {
      toggleEl.disabled = false;
    }
  }

  async function handleAdminConfigSubmit(evt) {
    evt.preventDefault();
    const saveBtn = $('saveAdminConfigBtn');
    saveBtn.disabled = true;
    const aiPatch = {
      backend: $('cfgAiBackend').value,
      model: $('cfgAiModel').value,
      effort: $('cfgAiEffort').value,
      timeout_s: Number($('cfgAiTimeout').value) || 120,
      openai_base_url: $('cfgOpenaiUrl').value.trim(),
      openai_model: $('cfgOpenaiModel').value.trim(),
    };
    const rawKey = $('cfgOpenaiKey').value.trim();
    if (rawKey) {
      aiPatch.openai_api_key = rawKey;
    }
    const patch = {
      ai: aiPatch,
      security: {
        user_access_code: $('cfgUserAccessCode').value.trim(),
        rate_limit_per_min: Number($('cfgRateLimit').value) || 20,
        max_concurrent_jobs: Number($('cfgMaxConcurrent').value) || 2,
        allow_user_bugfix: Boolean($('cfgAllowUserBugfix').checked),
      },
      publishing: {
        emergency_stop: Boolean($('emergencyStopToggle').checked),
        auto_publish_after_verify: Boolean($('autoPublishToggle').checked),
        notify_dsh_sessions_on_publish: Boolean($('dshSyncNotifyToggle')?.checked),
        dsh_sync_auto_detect: Boolean($('cfgDshAutoDetect')?.checked ?? true),
        dsh_sync_session_ids: ($('cfgDshSessionIds')?.value || '').split(',').map((s) => s.trim()).filter(Boolean),
      },
    };
    try {
      const res = await apiFetch('/api/admin/config', {
        method: 'POST',
        body: patch,
      });
      populateAdminForm(res.config);
      await loadPublicInfo();
      showToast('配置已原子保存并立即生效', 'success');
    } catch (err) {
      showToast(`保存配置失败：${err.message}`, 'error');
    } finally {
      saveBtn.disabled = false;
    }
  }

  async function handleTestLlm() {
    const btn = $('testLlmBtn');
    const box = $('llmTestResult');
    btn.disabled = true;
    box.className = 'test-result';
    box.textContent = '正在向当前配置的本地 AI 后端发送 JSON 回显测试...';
    box.classList.remove('hidden');
    try {
      const res = await apiFetch('/api/admin/test-llm', { method: 'POST', body: {} });
      box.className = 'test-result test-ok';
      box.textContent = `连通成功 · 后端: ${res.backend || '-'} · 模型: ${res.model || '-'} · 延迟: ${res.latency_ms ?? '-'} ms · 回显: ${res.echo || 'pong'}`;
    } catch (err) {
      const detail = err.data || {};
      box.className = 'test-result test-err';
      box.textContent = `连通失败 · 模型: ${detail.model || '-'} · 延迟: ${detail.latency_ms ?? '-'} ms · 错误: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  }

  async function refreshAllAuthorizedViews() {
    await loadPublicInfo();
    if (state.role !== 'guest') {
      await Promise.all([loadSessions(true), loadTickets()]);
    }
    if (state.role === 'admin' && state.activeTab === 'admin') {
      await loadAdminConfig();
    }
  }

  function bindEvents() {
    $('themeToggleBtn').addEventListener('click', toggleTheme);
    $('authModalBtn').addEventListener('click', () => openAuthModal());
    $('adminUnlockBtn').addEventListener('click', () => openAuthModal());
    $('authCloseBtn').addEventListener('click', closeAuthModal);
    $('authModal').addEventListener('click', (evt) => {
      if (evt.target === $('authModal')) closeAuthModal();
    });
    document.addEventListener('keydown', (evt) => {
      if (evt.key === 'Escape' && !$('authModal').classList.contains('hidden')) {
        closeAuthModal();
      }
    });
    $('authForm').addEventListener('submit', handleAuthSubmit);

    $$('.tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    $('newSessionBtn').addEventListener('click', createNewSession);

    $('sessionList').addEventListener('click', (evt) => {
      const item = evt.target.closest('.session-item[data-session-id]');
      if (item) selectSession(item.dataset.sessionId);
    });

    $$('.quick-chip').forEach((chip) => {
      chip.addEventListener('click', () => {
        const chipMode = chip.dataset.mode === 'bugfix' ? 'bugfix' : 'qa';
        const allowBugfix = state.publicInfo?.allow_user_bugfix !== false || state.role === 'admin';
        setMode(chipMode === 'bugfix' && !allowBugfix ? 'qa' : chipMode);
        const input = $('chatInput');
        input.value = chip.dataset.prompt || '';
        input.focus();
      });
    });

    $$('.mode-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (!btn.disabled) setMode(btn.dataset.mode);
      });
    });

    $('liveProgressToggle').addEventListener('click', () => {
      const box = $('liveProgressBox');
      const collapsed = box.classList.toggle('collapsed');
      $('liveProgressToggle').setAttribute('aria-expanded', collapsed ? 'false' : 'true');
    });

    $('chatMessages').addEventListener('click', (evt) => {
      const jumpBtn = evt.target.closest('[data-jump-ticket]');
      if (jumpBtn) {
        const tid = jumpBtn.getAttribute('data-jump-ticket');
        switchTab('tickets');
        selectTicket(tid);
        return;
      }
      const fixBtn = evt.target.closest('[data-suggest-bugfix]');
      if (fixBtn) {
        const summary = fixBtn.getAttribute('data-suggest-bugfix') || '';
        const allowBugfix = state.publicInfo?.allow_user_bugfix !== false || state.role === 'admin';
        if (!allowBugfix) {
          showToast('管理员当前已关闭用户端自动修 Bug 功能', 'warn');
          return;
        }
        setMode('bugfix');
        const input = $('chatInput');
        input.value = summary;
        input.focus();
      }
    });

    $('chatInput').addEventListener('keydown', (evt) => {
      if (evt.key === 'Enter' && !evt.shiftKey && !evt.isComposing) {
        evt.preventDefault();
        $('chatForm').requestSubmit();
      }
    });
    $('chatForm').addEventListener('submit', handleChatSubmit);

    $$('.filter-pill').forEach((pill) => {
      pill.addEventListener('click', () => {
        state.ticketFilter = pill.dataset.status || 'all';
        $$('.filter-pill').forEach((p) => p.classList.toggle('active', p === pill));
        loadTickets();
      });
    });
    $('refreshTicketsBtn').addEventListener('click', () => {
      loadTickets();
      loadPublicInfo();
      if (state.ticketId) selectTicket(state.ticketId);
    });

    $('ticketList').addEventListener('click', (evt) => {
      const card = evt.target.closest('.ticket-card[data-ticket-id]');
      if (card) selectTicket(card.dataset.ticketId);
    });
    $('ticketList').addEventListener('keydown', (evt) => {
      if (evt.key === 'Enter' || evt.key === ' ') {
        const card = evt.target.closest('.ticket-card[data-ticket-id]');
        if (card) {
          evt.preventDefault();
          selectTicket(card.dataset.ticketId);
        }
      }
    });

    $('reverifyTicketBtn').addEventListener('click', () => handleTicketAction('verify'));
    $('approvePublishBtn').addEventListener('click', () => handleTicketAction('publish'));
    $('rejectTicketBtn').addEventListener('click', () => handleTicketAction('reject'));
    $('rollbackTicketBtn').addEventListener('click', () => handleTicketAction('rollback'));

    $('emergencyStopToggle').addEventListener('change', (evt) => {
      handleQuickToggle('emergency_stop', evt.currentTarget);
    });
    $('autoPublishToggle').addEventListener('change', (evt) => {
      handleQuickToggle('auto_publish_after_verify', evt.currentTarget);
    });
    if ($('dshSyncNotifyToggle')) {
      $('dshSyncNotifyToggle').addEventListener('change', (evt) => {
        handleQuickToggle('notify_dsh_sessions_on_publish', evt.currentTarget);
      });
    }
    if ($('refreshDshSessionsBtn')) {
      $('refreshDshSessionsBtn').addEventListener('click', loadDshSessions);
    }
    if ($('manualDshSyncBtn')) {
      $('manualDshSyncBtn').addEventListener('click', handleManualDshSync);
    }
    if ($('dshSessionsBox')) {
      $('dshSessionsBox').addEventListener('click', (evt) => {
        const pick = evt.target.closest('[data-pick-dsh-sid]');
        if (pick && $('cfgDshSessionIds')) {
          $('cfgDshSessionIds').value = pick.getAttribute('data-pick-dsh-sid') || '';
          showToast('已填入目标本地会话 ID，点「保存配置」或直接「立即播报」生效', 'info');
        }
      });
    }
    if ($('copyMagicLinkBtn')) {
      $('copyMagicLinkBtn').addEventListener('click', async () => {
        const link = state.tunnelInfo?.magic_link || state.tunnelInfo?.public_url || '';
        if (!link) {
          showToast('当前未检测到公网链接', 'warn');
          return;
        }
        try {
          await navigator.clipboard.writeText(link);
          showToast('已复制免输码公网链接到剪贴板', 'success');
        } catch {
          window.prompt('请手动复制公网链接：', link);
        }
      });
    }
    $('testLlmBtn').addEventListener('click', handleTestLlm);
    $('adminConfigForm').addEventListener('submit', handleAdminConfigSubmit);
  }

  async function boot() {
    applyTheme(readStorage(STORAGE_KEYS.theme, 'graphite'));
    state.accessCode = readStorage(STORAGE_KEYS.accessCode, '');
    state.adminToken = readStorage(STORAGE_KEYS.adminToken, '');
    try {
      const urlParams = new URLSearchParams(window.location.search);
      const urlCode = (urlParams.get('code') || urlParams.get('access_code') || '').trim();
      if (urlCode) {
        state.accessCode = urlCode;
        writeStorage(STORAGE_KEYS.accessCode, urlCode);
        urlParams.delete('code');
        urlParams.delete('access_code');
        const cleanQs = urlParams.toString();
        const cleanUrl = window.location.pathname + (cleanQs ? `?${cleanQs}` : '') + window.location.hash;
        window.history.replaceState({}, '', cleanUrl);
      }
    } catch {
      // Ignore URL parsing errors
    }
    state.mode = readStorage(STORAGE_KEYS.mode, 'qa') === 'bugfix' ? 'bugfix' : 'qa';
    state.activeTab = readStorage(STORAGE_KEYS.activeTab, 'chat');

    setMode(state.mode);
    bindEvents();
    switchTab(state.activeTab);

    const info = await loadPublicInfo();
    await verifyStoredAuth();

    if (info && info.requires_access_code && state.role === 'guest') {
      openAuthModal('站点已开启访问码保护，请输入访问码或管理员令牌');
      return;
    }

    await refreshAllAuthorizedViews();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
