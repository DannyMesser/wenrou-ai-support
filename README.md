# WenRou AI Support & Auto-Fix Studio

面向 **《温柔冒险》（WenRou）** 的严格工作区沙箱化 **本地 AI 问答与自动修 Bug 工作台**。

用户通过浏览器即可直接向本机 AI（默认对接 **Antigravity CLI · `Gemini Neon (Medium)`**，支持一键切换本地 OpenAI 兼容模型如 Strata `Qwen4-35B-A3B` / Ollama / llama.cpp）咨询使用与排障问题，或提报 Bug 触发隔离沙箱修复；所有修改经过安全红线审计与完整 **7 大发布质量门禁（`run_all_tests.py`）** 核验后，支持管理员一键确认（或可切换全自动）执行 **安全双轨发布**：

1. **私有源码轨**：补丁合入私有源码仓（如 `wenrou-classic`）、自动递增版本、更新 `CHANGELOG.md`、打 Tag 并推送（源码始终保持私有）。
2. **公开分发轨**：自动调用 Inno Setup 6 构建安装包与 SHA-256 校验清单，更新公开文档/校验仓（如 `wenrou-classic-release`，零源码）并上传 GitHub Release 资产。

---

## 三层零越界安全架构（Defense-in-Depth）

本项目专为“允许外部用户访问本机 AI，但**绝不读取或触碰本机除温柔冒险工作区以外任何文件**”设计：

| 安全层 | 防护机制 | 防御目标 |
| :--- | :--- | :--- |
| **Layer 1 · `agy` 进程零权限牢笼** | 每次调用 `agy -p` 均在独立空临时目录运行，强制传入 `--disable-slash-commands --sandbox --settings <lockdown.json>`，通过 `permissions.deny` **硬拒绝全部 58+ 项原生文件/终端/浏览器/MCP/子智能体工具**，并净化子进程环境变量（剔除 GitHub Token / API Key 等一切凭据）。 | 即使遭遇强对抗 Prompt Injection，模型本身也完全没有宿主机 OS/文件/命令执行能力。 |
| **Layer 2 · 确定性 `WorkspaceJail` + 隔离 Git Worktree** | AI 只能通过结构化 JSON 协议调用受控白名单工具（无通用 Shell 工具）；所有路径均经规范化、禁止 `..` / 绝对路径 / 盘符 / UNC / Windows NTFS Junction 与符号链接逃逸，且对 `.git`、`authorization/`、发卡器、`license_guard.py`、密钥/卡密/运行日志实施硬黑名单；修 Bug 一律在独立 `git worktree` 副本执行，绝不干扰正在运行的主目录实例。 | 杜绝目录穿越、符号链接逃逸、敏感凭据泄露与主分支污染。 |
| **Layer 3 · 脱敏守卫 + 7 大门禁 + 管理员放行/急停** | 所有工具输出、报错与 AI 回复均过 `OutputRedactor`（自动遮蔽宿主机绝对路径、GitHub PAT、卡密与私钥）；发布前强制执行差异安全审计（含 **100% 只读 DMA 红线**）+ `run_all_tests.py` 全量 7 门禁核验；默认进入管理员待审队列（支持一键发布、全自动开关、急停开关与 `git revert` 一键回滚）。 | 杜绝坏补丁上线、源码误公开或敏感信息外泄。 |

---

## 快速启动

### 1. 运行环境
- **Python 3.12**（纯标准库实现，**零第三方 pip 依赖**）
- **Git**（用于隔离 Worktree 与双轨发布）
- **Antigravity CLI (`agy`)** 已登录（默认使用 `gemini-4-neon-medium`），或任意本地 OpenAI 兼容模型服务（如 `http://127.0.0.1:8080/v1`）
- （可选）**Node.js**（运行前端单测与 JS 语法门禁）与 **Inno Setup 6**（构建 Windows 安装包）

### 2. 配置本地工作区
复制 `config.example.json` 为 `config.local.json`（已加入 `.gitignore`，不会被提交）：

```json
{
  "host": "0.0.0.0",
  "port": 18960,
  "workspaces": {
    "source_repo_dir": "C:/path/to/wenrou-classic",
    "release_repo_dir": "C:/path/to/wenrou-classic-release",
    "installer_output_dir": "C:/path/to/installer-output",
    "python_executable": "python"
  },
  "ai": {
    "backend": "agy_cli",
    "model": "gemini-4-neon-medium",
    "effort": "medium"
  }
}
```

### 3. 自检与启动
```powershell
# 运行安全牢笼与环境自检
python run_server.py --selfcheck

# 启动 Web 服务（默认 http://127.0.0.1:18960/）
python run_server.py --open
```

首次启动若 `admin_token` 为占位符，程序会自动生成高强度随机管理员口令并写入 `config.local.json`。

### 4. 对外开放给用户访问（可选）
本服务默认监听 `0.0.0.0:18960`，建议对外暴露前：
1. 在管理员后台设置 **用户访问码 (`user_access_code`)** 并开启合理的每分钟限流；
2. 通过 **Cloudflare Tunnel (`cloudflared`)**、**FRP**、**Tailscale Funnel** 或反向代理（Nginx / Caddy + HTTPS）将 `127.0.0.1:18960` 映射至公网域名；
3. 保持默认 **「核验全绿后由管理员一键确认发布」**（确认稳定后再按需打开全自动发布）。

---

## 运行自动化测试与安全渗透校验

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

测试套件涵盖：
- 路径穿越 / 盘符 / UNC / Windows NTFS Junction 逃逸拦截
- 敏感文件黑名单、只读 DMA 红线审计、输出脱敏与 `agy` 全工具 `permissions.deny` 牢笼验证
- 隔离 Git Worktree 修复、Pre-RAG 检索、ReAct 工具循环与 7 门禁解析
- 私有源仓合入推送 / 公开文档仓同步 / `git revert` 一键回滚
- HTTP / SSE 接口与普通用户越权拦截（401 / 403 / 429）

## License

[MIT](LICENSE)
