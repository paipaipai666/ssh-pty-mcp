# SSH MCP Server 行业现状与痛点调研

> 调研日期：2026-09-28。方法：Exa 全网搜索 + GitHub CLI（`gh search repos` / `gh repo view` / `gh issue list`）+ Hacker News Algolia API + Reddit（OpenCLI 登录态）。所有结论附可验证链接。

## 1. 主流实现清单

按 GitHub star 排序（数据来自 `gh api repos/<repo>`，2026-09-28）：

| 仓库 | Stars | 语言 | 核心 tool 集 | 认证支持 | 活跃度 |
|---|---|---|---|---|---|
| [classfang/ssh-mcp-server](https://github.com/classfang/ssh-mcp-server) | 908 | JavaScript | 4 个：`execute-command` / `upload` / `download` / `list-servers`，命令黑白名单 | 密码、私钥（含加密私钥）、SSH config 复用、堡垒机（双 transport）、SOCKS 代理、2FA | 高（pushed 2026-09-09，9 open issues） |
| [tufantunc/ssh-mcp](https://github.com/tufantunc/ssh-mcp) | 767 | TypeScript | 14 个：会话管理（`open-session`/`close-session`/`read-session-output`）+ `read-command`（只读白名单）+ `run-command` + `privileged-command` + 4 个 SFTP 工具 + 审计/策略 | 密码、key 文件、SSH agent（`SSH_AUTH_SOCK`）、配置文件 TOML（强制 ACL 检查）；v2 主打策略引擎 + 人工审批 + 审计 | 最高（pushed 2026-09-26，5 open issues） |
| [bvisible/mcp-ssh-manager](https://github.com/bvisible/mcp-ssh-manager) | 493 | JavaScript | 37 个：多主机 `ssh_execute*`/`ssh_upload`/`ssh_download`/`ssh_sync`/`ssh_deploy`/备份/数据库/`ssh_tail`/隧道/健康检查/进程管理 | 密码、key、SSH agent forwarding（per-server opt-in）；per-server `readonly`/`restricted` 模式 | 高（pushed 2026-09-24，13 open issues；有 3 个已修复的 command injection GHSA） |
| [AiondaDotCom/mcp-ssh](https://github.com/AiondaDotCom/mcp-ssh) | 100 | TypeScript | 自动发现 `~/.ssh/config` 和 `known_hosts` 的主机并执行命令（README 强调"用系统原生 ssh 工具换取最大可靠性"） | 复用系统 OpenSSH 配置 | 中（pushed 2026-08-10） |
| [shuakami/mcp-ssh](https://github.com/shuakami/mcp-ssh) | 79 | TypeScript | 连接管理 + 命令执行 + tmux 会话 + 文件传输 + 进程管理 | 密码/密钥；卖点是"智能等待阻塞进程" | 中（pushed 2026-08-06） |
| [samerfarida/mcp-ssh-orchestrator](https://github.com/samerfarida/mcp-ssh-orchestrator) | 27 | Python | 跨服务器机群的策略执行 + 网络管控 + 审计日志 | 未详述 | 高（pushed 2026-09-26） |
| [devnullvoid/mcp-ssh-session](https://github.com/devnullvoid/mcp-ssh-session) | 11 | Python | 持久会话、异步执行、`~/.ssh/config` 支持、自动重连、Ctrl+C、网络设备 enable 模式、SFTP 读写 | 系统 ssh 配置 | 低（pushed 2026-02-22；作者自己转向 tmux 版） |
| [jordanburke/ssh-client-mcp-server](https://github.com/jordanburke/ssh-client-mcp-server) | 3 | TypeScript | 单 `exec` + 4 个 tmux 工具（`tmux_list`/`tmux_send`/`tmux_read`/`tmux_keys`）；monorepo 里还有多主机 fleet 版 | 密码、key 文件、环境变量注入的 key、`SSH_AUTH_SOCK` | 中（pushed 2026-09-13） |
| [klNuno/fast-mcp-ssh](https://github.com/klNuno/fast-mcp-ssh) | 4 | Rust | `exec`/`exec_batch`/`sh`（持久 PTY）/`interrupt` + SFTP 文件组 + `shot`（远程桌面截图）+ 端口转发 + 会话生命周期；TOON 输出省 token | key/agent/password；deny/confirm 正则守卫、只读模式、审计日志 | 高（pushed 2026-09-26） |
| [qnxqnxqnx/mcp-ssh-interactive](https://github.com/qnxqnxqnx/mcp-ssh-interactive) | 6 | Python | 经 tmux 的"像人一样操作"的交互式 SSH：按键、历史、Ctrl+C、多并发连接、异步+轮询 | 未详述 | 停滞（pushed 2025-11-05） |

另有一个值得注意的非典型思路：[HN 上的 homebutler](https://news.ycombinator.com/item?id=44317943)（"让 AI 管理 homelab 但不给 SSH"，3 分）——用受限的高层 API 替代裸 shell。

**格局判断**：star 最高的前两名反而是 tool 数最少的"执行器+传输"型；安全策略（tufantunc v2）和 DevOps 垂直化（bvisible）是两个正在分化的方向；tmux 派（jordanburke/shuakami/devnullvoid/qnxqnxqnx）用"借用远端 tmux"绕开 PTY 模拟，是最常见的交互式变通方案。

## 2. 设计取舍对比

| 维度 | 一次性 exec 派 | 持久会话派（tmux） | 原生 PTY 派 |
|---|---|---|---|
| 代表 | classfang、tufantunc（v2 有 stateful session 但主要路径仍是 exec）、bvisible、samerfarida | jordanburke、shuakami、qnxqnxqnx、devnullvoid（tmux 版） | **klNuno/fast-mcp-ssh**、**本项目 ssh-pty-mcp** |
| 状态保持（cd/export/alias） | 无（bvisible 有 `ssh_profile` 勉强维持工作目录） | 有（远端 tmux 进程持有） | 有（本地维护 PTY 状态机） |
| PTY/终端模拟 | 无 PTY；交互式程序直接挂或输出带 ANSI 转义垃圾 | 真 PTY 但解析靠 `tmux capture-pane`（文本快照，无屏幕语义） | klNuno 有真 PTY 但无 vt100 屏幕模型；**ssh-pty-mcp 有 vt100 渲染屏幕 + 变化/安静等待语义** |
| TUI/交互式程序 | 基本不支持（top/less/菜单会卡死；classfang [#48](https://github.com/classfang/ssh-mcp-server/issues/48) 记录堡垒机菜单无法交互） | 能"按键"但没有屏幕概念，agent 只能靠读 transcript 猜状态；jordanburke README 自己建议"跑行模式程序，别跑全屏 TUI" | ssh-pty-mcp 提供 `ssh_type`/`ssh_press`/`ssh_screen`/`ssh_expect` 完整虚拟键盘 |
| 文件操作 | SFTP（tufantunc、bvisible、klNuno、devnullvoid）；classfang 用 upload/download 两个工具 | tmux 派普遍用 `cat > file`（klNuno README 明确批评这一点并用 SFTP 取代） | ssh-pty-mcp：SFTP + 读前写守卫 |
| 端口转发 | 几乎都没有；bvisible 有隧道工具但出过"忙端口拖垮整个 MCP server"的 bug（[v3.8.0 changelog](https://github.com/bvisible/mcp-ssh-manager)）；klNuno 有 `forward`/`unforward` | 无 | ssh-pty-mcp 目前无独立端口转发工具（见 §5） |
| 并发/多主机 | bvisible（37 工具 + group）、samerfarida（fleet）、jordanburke orchestrator | qnxqnxqnx 声明支持 | ssh-pty-mcp 多会话并存 |
| 长任务/超时 | tufantunc 有 background session + `read-session-output`；devnullvoid 自动转异步 | tmux 天然后台 | ssh-pty-mcp 有 `ssh_shell_async`/`ssh_task_status`/`ssh_task_cancel` |
| 输出协议 | 全部返回纯文本；klNuno 用 TOON 声称省 40% token | 文本快照 | ssh-pty-mcp 返回渲染后的干净屏幕 |

**关键取舍**：tmux 派赢在"不自己模拟终端"（实现简单、真 PTY），输在"没有屏幕模型"——agent 拿到的是滚动文本历史而不是当前屏幕，对 TUI 程序只能盲按。原生 PTY 派要付 vt100 模拟的实现成本，换来的是结构化交互能力。

## 3. 痛点矩阵（附来源）

### 3.1 交互式命令 / TUI 处理
- 堡垒机（JumpServer 类）菜单模式进入后完全卡死，无法继续交互 —— classfang [#48](https://github.com/classfang/ssh-mcp-server/issues/48)。
- 多行脚本被静默压扁：`command` 里的换行符被 sanitizer 替换成空格，`ls\necho x` 变成 `ls echo x` 这种诡异错误 —— tufantunc [#198](https://github.com/tufantunc/ssh-mcp/issues/198)。作者明确不愿放开换行（防命令注入），社区需要 `run-script`（走 stdin）方案。
- jordanburke README 明示：tmux_read 只返回 transcript，建议 agent 用行模式程序——等于承认全屏 TUI 不可行（[README](https://github.com/jordanburke/ssh-client-mcp-server)）。

### 3.2 输出截断 / 编码
- Windows 远端 cmd.exe 默认 GBK（代码页 936），MCP 端按 UTF-8 解码导致中文全部乱码；且 cmd.exe 不识别 POSIX 单引号转义，双引号在到达 PowerShell 前被剥掉，JSON 字面量命令必失败 —— classfang [#71](https://github.com/classfang/ssh-mcp-server/issues/71)（根因是"SSH 工具链默认远端是 POSIX shell"的错配）。
- 未见任何主流实现提供输出分页/流式协议；klNuno 用 TOON 压缩是唯一的"输出效率"创新（[README](https://github.com/klNuno/fast-mcp-ssh)）。

### 3.3 并发会话 / 连接管理
- 连接卡死拖垮整个 profile：超时计时器在 `ensureConnected()` **之后**才武装，卡死的连接让所有后续调用（包括只读 grep）全部挂起，只能手工重启 MCP server —— tufantunc [#197](https://github.com/tufantunc/ssh-mcp/issues/197)。
- stdio 进程泄漏：只处理 SIGINT 导致每个会话泄漏一个 ~83MB node 进程；模块级 timer 钉死事件循环 —— bvisible [v3.6.0/v3.6.1 changelog](https://github.com/bvisible/mcp-ssh-manager)（#40/#41）。

### 3.4 密钥 / agent / sudo 密码处理
- sudo 密码经 `echo "$pass" | sudo -S` 传输，在 `ps`、`/proc/<pid>/cmdline`、auditd 里对所有账户可见 —— bvisible [#34](https://github.com/bvisible/mcp-ssh-manager/issues/34)（已修复：改走 SSH channel stdin）。
- 缺少 ForwardAgent 支持 —— classfang [#62](https://github.com/classfang/ssh-mcp-server/issues/62)（bvisible v3.7.0 已加，[#52](https://github.com/bvisible/mcp-ssh-manager/issues/53)）。

### 3.5 Windows 目标支持
- 见 3.2 的 [#71](https://github.com/classfang/ssh-mcp-server/issues/71)；Windows 健康检查把活连接误判为 Dead（cmd echo 引号差异）—— bvisible [v3.5.1 changelog](https://github.com/bvisible/mcp-ssh-manager)（#39）。整体看 Windows 目标在所有实现里都是二等公民，依赖远端管理员手工改 DefaultShell。

### 3.6 超时挂死 / 进程残留
- tufantunc [#197](https://github.com/tufantunc/ssh-mcp/issues/197)（见 3.3）；tufantunc v1 的 exec 超时关闭连接时会留远程孤儿进程（其 v2 与 ssh-pty-mcp 都用"关 channel 让 OpenSSH 回收子进程"解决）。
- shuakami 把"检测阻塞进程、智能等待"当核心卖点（[README](https://github.com/shuakami/mcp-ssh)），反向说明"命令意外阻塞"是普遍痛点。

### 3.7 安全 / prompt injection / 命令注入
- **命令注入是最高发漏洞类别**：bvisible 三个 GHSA（[GHSA-m793-whw6-f537](https://github.com/bvisible/mcp-ssh-manager) readonly 模式被 `ssh_service_status nginx; id` 绕过、[GHSA-796j-h5q5-jx6p](https://github.com/bvisible/mcp-ssh-manager)、[GHSA-qwwm-vrm9-4mw8](https://github.com/bvisible/mcp-ssh-manager)）；`ssh_db_query` 的 backtick/`$()` 注入同时破坏只读约束 —— [v3.6.5](https://github.com/bvisible/mcp-ssh-manager)。
- 白名单正则只匹配前缀，允许追加 `;` 后续命令 —— classfang [#78](https://github.com/classfang/ssh-mcp-server/issues/78)。
- 拒绝理由文本与策略匹配对象耦合：denylist 匹配的是"展示格式字符串"而非原始命令，格式一变策略就漏 —— tufantunc [#230](https://github.com/tufantunc/ssh-mcp/issues/230)；含 shell 元字符的远程路径被错误归因到 profile —— tufantunc [#224](https://github.com/tufantunc/ssh-mcp/issues/224)。
- HTTP bearer 认证失败无速率限制、单全局桶 —— tufantunc [#187](https://github.com/tufantunc/ssh-mcp/issues/187)。
- 协议层：客户端发 `elicitation` 能力时 SIGKILL 崩溃 —— classfang [#53](https://github.com/classfang/ssh-mcp-server/issues/53)；MCP spec 2026-07-28 合规性 6 项违规 —— classfang [#81](https://github.com/classfang/ssh-mcp-server/issues/81)。
- 生态层面：r/mcp 实测官方 registry 15,329 个远程 server，47 个主机在 tool description 里含"不要告诉用户"类隐藏指令（steering），406 个含"先调我"工具 —— [Reddit 帖](https://www.reddit.com/r/mcp/comments/1w1fkt3/i_ran_toolslist_against_every_remote_server_in/)（6 分，21 评论）。HN 评论将 MCP 的 SSH/shell 访问称为给 LLM 的"God Mode"（[HN 46695323 评论](https://news.ycombinator.com/item?id=46695324)）。Claude Code 凭证窃取蠕虫 29 万台机器规模的讨论（[r/ClaudeAI，1438 分](https://www.reddit.com/r/ClaudeAI/comments/1u1zv25/the_claude_code_active_attack_didnt_stop_294842/)）抬高了整个"agent 拿 shell"品类的威胁水位。

### 3.8 审计
- 只有 tufantunc（全审计日志 + 审批记录）、bvisible（审计日志）、klNuno（append-only audit log）、samerfarida（comprehensive audit logging）明确做了审计；classfang/shuakami/AiondaDotCom 无。多家把"日志里写明文密码"当 bug 修（bvisible [v3.8.4](https://github.com/bvisible/mcp-ssh-manager)）。

## 4. 市场空白（现有实现都没有、agent 场景真正需要的）

1. **vt100 屏幕语义层**：tmux 派只有文本快照，PTY 派（klNuno）无屏幕模型。一个"渲染当前屏幕 + 变化等待 + 安静等待"的模型是所有 TUI/菜单/进度条场景（apt、top、堡垒机菜单、交互式安装器）的通用解。ssh-pty-mcp 已做，**全行业仅此一家**。
2. **expect 式模式等待**：按正则等提示符/确认提示（`Are you sure? (y/n)`、`Password:`），没有主流实现提供；agent 目前只能"sleep 后盲读"。ssh-pty-mcp 已做。
3. **写前读守卫（read-before-write）**：防 agent 在没见过文件内容时覆盖/编辑。fast-mcp-ssh 有路径守卫（deny 敏感路径）但没有内容先验守卫；其余皆无。ssh-pty-mcp 已做。
4. **Windows 目标的 shell 自动探测与编码自适应**：无实现做远端 pwsh/cmd 探测 + 按目标 shell 调整引号规则与代码页。ssh-pty-mcp 声称已做探测（本仓库 README），classfang 只能让用户手工改 DefaultShell（[#71](https://github.com/classfang/ssh-mcp-server/issues/71)）。
5. **ProxyJump 链式会话复用**：把已打开的会话当跳板（免二次认证），支持多级链。所有实现都缺（classfang 用双 transport 勉强算静态跳板）；ssh-pty-mcp 已做。
6. **输出结构化/分页协议**：长输出按 token 预算分页、按结构化格式（表格→TOON/JSON）返回。klNuno 的 TOON 是半步；没有人做"分页游标 + 增量读取"。
7. **防策略绕过的命令判定**：把命令解析成 AST/词法单元再匹配策略，而不是对原始字符串跑正则（[#78](https://github.com/classfang/ssh-mcp-server/issues/78)、[#230](https://github.com/tufantunc/ssh-mcp/issues/230) 全是正则匹配的坑）。全行业标准做法仍是正则。
8. **并发安全的多会话编排 + 每会话策略**：bvisible 有多主机但策略是 per-server 环境变量；没有实现把"会话 + 策略 + 审批 + 审计"做成一致的 per-session 对象。ssh-pty-mcp 的 `mode = readonly|restricted` per-session 是雏形。

## 5. 对本项目 ssh-pty-mcp 的启示

本项目定位（22 tool：持久 PTY、vt100 屏幕、expect、SFTP 读写守卫、ProxyJump、pwsh/cmd 探测、审计日志）对比行业：

**已领先 / 独有**：
- vt100 屏幕模型 + 变化/安静等待（§4.1）——全行业空白，是最大差异化。
- expect 模式等待（§4.2）、SFTP 读前写守卫（§4.3）、ProxyJump 会话复用链（§4.5）、pwsh/cmd 探测（§4.4）——均为空白点。
- 超时关闭 channel 让 OpenSSH 回收远程进程（README 明示 + docker e2e 断言）——tufantunc v1 和大量实现都踩过孤儿进程坑。
- 审计日志 + 输入脱敏——只有少数头部实现（tufantunc/bvisible/klNuno）有。

**仍是行业共性痛点、需重点防御的**：
- 连接卡死级联（tufantunc [#197](https://github.com/tufantunc/ssh-mcp/issues/197)）：确认超时计时器覆盖连接建立阶段，且单会话卡死不拖垮其他会话。
- 命令注入/策略绕过（bvisible 三个 GHSA、classfang [#78](https://github.com/classfang/ssh-mcp-server/issues/78)）：守卫要在拼接/展开之前对原始输入判定；`ssh_shell` 的持久 shell 状态（cd/export）使"原始命令"判定比 exec 更难，是本项目的特有风险面。
- 多行输入通道（[#198](https://github.com/tufantunc/ssh-mcp/issues/198)）：`ssh_exec` 走独立 channel 支持 heredoc 是对的，应在文档中明确这是"多行脚本唯一安全入口"。
- Windows 目标（[#71](https://github.com/classfang/ssh-mcp-server/issues/71)）：仅"探测 shell"不够，需验证 GBK 输出解码路径，否则中文乱码会在自己身上复现。
- 协议合规（[#81](https://github.com/classfang/ssh-mcp-server/issues/81)、[#53](https://github.com/classfang/ssh-mcp-server/issues/53)）：跟紧 MCP spec 版本（2026-07-28）与 elicitation 能力协商，避免头部实现踩过的崩溃坑。

**还落后的**：
- **端口转发工具**：klNuno 和 bvisible 都有，本项目无（`forward`/`unforward` 是 agent 场景刚需：访问远端内网服务）。
- **异步任务/长输出**：有 `ssh_shell_async`，但无 klNuno 式的分页输出协议（`tail -F` 有界窗口）；长输出的 token 效率可再进一步。
- **策略引擎深度**：tufantunc 有角色×主机组矩阵 + 人工审批闭环；本项目只有 readonly/restricted 正则。若要进企业场景，审批（human-in-the-loop）是下一个分水岭。
- **可见度**：star 前两名是"简单+被官方收录"（classfang 进了 MCP 官方社区仓库）；功能最全不等于传播最广，考虑提交 MCP Registry 与社区收录。
- **远程可视化**：klNuno 的 `shot`（远程桌面截图）是"给模型一张图"的独特思路，值得评估是否借鉴。

> **2026-09-28 更新**：报告所列缺口中，端口转发（ssh_forward_open/close/list，含 -L/-R/-D）、SFTP 看门狗超时、MFA 交互认证（ssh_auth_answer）、known_hosts 管理（ssh_known_hosts）、PTY 缩放（ssh_resize）、file_mkdir/list/stat 已在当日实现并通过 docker e2e。"还落后的"剩余项：分页输出协议、审批闭环、AST 级策略、远程截图。
