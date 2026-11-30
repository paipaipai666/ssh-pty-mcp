# 大文件上传失败（超时 / connection lost）行业解法调研

> 调研日期：2026-11-30。方法：Exa/Bing 全网搜索 + 读 `pkg/sftp v1.13.11` 源码与 GitHub issue + rclone / tus / AWS S3 / MCP 官方文档 + 同类 SSH MCP 实现 README。结论均附可验证链接。
> **本文只做调研，不动代码。**

## 0. 结论先行

1. **`connection lost` 不是本项目的措辞**，是 `pkg/sftp` 的 `ErrSSHFxConnectionLost`：SSH 传输通道死掉时，它给所有在途 SFTP 请求广播这条错误（`request-errors.go:16`、`conn.go:124/192`）。本项目只是把它包进 `upload to <path> failed after N of M bytes: ... (nothing was published...)`。所以这条报错 = **TCP/SSH 连接真的断了**，不是 SFTP 语义错误。
2. **失败分成两层**，混在一起就找不到解法：传输层连接断（大文件天然更容易撞上：暴露窗口长、累计丢包概率高、中间设备与服务器限制都会暴露），和 **MCP 调用层超时**（客户端 60s/240s，跟本项目的 20s idle 看门狗毫无关系）。
3. **传输层的标准答案是"可续传 + 分片校验 + 退避重试"**。tus（HTTP）、S3 multipart（对象存储）、rsync（文件同步）是三个成熟范本；"半成品安全 = temp + rename"本项目已经有了，**缺的是"已传字节不丢"**。
4. **MCP 层的标准答案是"不把长任务放进一次调用"**：job id + status 轮询（任何客户端都能用）；progress 通知只能"告知"、不能续命；Tasks 扩展客户端支持仍窄。同类实现 `@nl4ever/sshmcp` 就是这么做的。
5. **本项目已有可直接复用的资产**：`ssh_shell` 超时 → task 升级 + `ssh_task_status`，以及 `ssh_upload` 的 temp+rename+verify。最小改动路径是把这两者接起来，而不是重写传输。

## 1. 先拆信号：三种"失败"不同源

| 你看到的 | 实际来源 | 含义 | 该动哪一层 |
|---|---|---|---|
| `failed after N of M bytes: ... connection lost` | `pkg/sftp` `ErrSSHFxConnectionLost` | SSH 通道死亡，所有在途请求一起失败。与文件大小无关，但大文件给它的暴露窗口更长 | 传输层（续传/重试/降级） |
| `failed to send packet header/payload: EOF` | `pkg/sftp` 包层 | 服务器不接受这个包大小，或链路已断。官方注释和 rclone 文档都指向**调小 maxPacket** | SFTP 参数 |
| `E_STALLED`（本项目） | `transfer.go` 的 20s 进度看门狗 | 连续 20s 没有字节流动，主动 reset SFTP client | 本项目 |
| `E_SHORT_WRITE` / `E_UNVERIFIED`（本项目） | `tools.go` | 尾部没发全 / 校验不过，明确"什么都没发布" | 本项目 |
| `E_TIMEOUT_LOCAL` 或客户端 `request timed out` | MCP 客户端 | 调用方掐断了这次 tool call | MCP 层（异步化/分片） |

**一个容易忽略的因果**：本项目的进度计数器 `progressReader` 包在**本地 `os.File`** 上，统计的是"从磁盘读了多少字节"，不是"服务器确认了多少字节"。并发写在途最多 `64 × 32 KiB = 2 MiB`，所以网络已死时，计数器要靠这 2 MiB 的在途窗口填满才会停 → **看门狗通常来不及先报 `E_STALLED`，反而是连接先断、先报 `connection lost`**。这解释了现象，也说明"进度"应该按服务器确认的字节记。

`pkg/sftp` 自己也承认没法及时发现断链：维护者在 [#502](https://github.com/pkg/sftp/issues/502) 里实测，手动断网后要 **17 分钟**才返回 `connection lost`，结论是"看门狗得应用层自己写"（本项目写了，这是对的）。

## 2. MCP 调用层：怎么让长传输不被客户端掐死

### 2.1 各客户端的定时器（实测/文档汇总）

| 层 | 限值 |
|---|---|
| TypeScript SDK v2 客户端 | 默认 **60,000 ms**/请求，可 per-call 覆盖 |
| claude.ai / Claude Desktop | **240 s**/tool call |
| Claude Code | `MCP_TOOL_TIMEOUT` 或 per-server `timeout`；HTTP 首字节 ≥60s；idle 默认 **5 min**；**progress 不延长 wall-clock** |
| Codex | `tool_timeout_sec` 默认 **60** |
| Gemini CLI | 默认 **600,000 ms** |

来源：[mcptest.io 长任务综述](https://mcptest.io/learn/mcp-long-running-tools)（2026-11-11 复核，引各客户端文档）。**结论：默认按"1 分钟"设计，超过就得异步或分片。**

### 2.2 三种手段及其真实效果

- **progress 通知**：规范要求 `progress` 单调递增、可带 `total`/`message`（[MCP Progress](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/progress)）。本项目 SDK（`go-sdk v1.8.0`）里现成：`req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{...})`。**但它只能告知，Claude Code 明确说 progress 不延长硬超时。**
- **Tasks 扩展**：2025-11-25 进核心协议，2026-07-28 拆成 `io.modelcontextprotocol/tasks` 扩展，用 `tasks/get` 轮询替代阻塞式 `tasks/result`；客户端支持仍窄（Claude web/Code、MCPJam、Glean）。
- **job id + status tool**：不依赖任何扩展，**每个客户端都能用**，是社区公认的可移植兜底方案。

### 2.3 同类 SSH MCP 的实际选择

| 实现 | 做法 |
|---|---|
| [@nl4ever/sshmcp](https://github.com/NikolaNddTesla/ssh-mcp-server) | `upload_file(async_transfer=true)` → 返回 `tf_1`，`transfer_status` 轮询给出 `638.2 MB / 1.2 GB (53.2%) — 12.4 MB/s, ETA 46s`；目录上传走 **tar.gz 打包 → 传 → 远端解压** |
| [hypnosis/ssh-mcp-server](https://github.com/hypnosis/ssh-mcp-server/blob/main/docs/transfer.md) | `scp` 复用 ControlMaster 连接；SHA-256 默认校验；temp+rename；`timeout` **默认无上限** |
| [blackaxgit/ssh-mcp](https://github.com/blackaxgit/ssh-mcp) | 单次 SFTP 传输**硬上限 100 MiB**，超限直接拒绝并提示"用 rsync 或 scp" |

三种态度对应三档成本：**异步化 / 不设限 / 干脆拒绝**。本项目已经为 `ssh_shell` 实现了"超时 → 转 task + `ssh_task_status`"，把它接到传输上是最自然的一步。

## 3. 传输层：断点续传是标准答案

### 3.1 tus（可续传上传的参考实现）

- `HEAD` 拿 `Upload-Offset` → `PATCH` 从该 offset 续传（[tus 1.0.x 规范](https://tus.io/protocols/resumable-upload)）。
- **片级校验**：`Upload-Checksum` 不匹配返回 `460 Checksum Mismatch`，且**该片丢弃、offset 不推进**——分片是原子的。
- 未完成上传可过期（`Upload-Expires`）。
- 映射到本项目：**part 文件的 size 就是 offset**，每片 hash 校验，失败保留 part 而不是 `Remove`。

### 3.2 S3 multipart（对象存储的量化约束）

- 每片 **5 MiB – 5 GiB**，最多 **10,000 片**；对象超过 **100 MB** 就该走 multipart（[S3 分片限制](https://docs.aws.amazon.com/AmazonS3/latest/userguide/qfacts.html)、[multipart 概述](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html)）。
- 失败**只重传失败的那片**，其余已完成的分片不重来。
- 映射到本项目：分片大小与片数上限要作为参数校验写死，避免"片太小 → RTT 开销占主导"或"片太大 → 单片重传代价高"。

### 3.3 SFTP 自身完全够用

- SFTP 的 `WRITE` 自带显式 offset；`pkg/sftp` 有 `File.WriteAt` / `ReadFromWithConcurrency`。
- [Sysax 的长传输调优文](https://www.sysax.com/topics/timeouts-keepalives-dropped-sessions/tuning-for-long-transfers/)把兜底总结成三件套：**resume（SFTP 可按 offset 打开）+ retry with backoff + 半成品安全（temp + rename）**。
- rsync 用 `--partial --append-verify` 续传；**scp 不可续传**（OpenSSH 9+ 的 scp 内部也是走 SFTP 协议，但没有 offset 语义）。
- rclone 的 `--sftp-multithread-upload` 用多连接分段提升高延迟吞吐，但文档明确警告"很多服务器只接受顺序写"，会报 `truncate failed` / `invalid offset`——**多连接不是免费的**。

### 3.4 本项目现状 vs 目标

| 能力 | 现状 | 差距 |
|---|---|---|
| 半成品安全 | ✅ 同目录 temp + posix-rename | — |
| 完整性校验 | ✅ size 默认 / sha256 可选（含 readback 兜底） | 没有片级校验，续传后无法证明前缀正确 |
| 断点续传 | ❌ 失败即 `sc.Remove(tmp)` | 已传的 N 字节全部作废 |
| 自动重试 | ❌ 完全交给调用方 | 没有退避、没有降级 |
| 进度语义 | ⚠️ 本地读字节数 | 不是服务器确认字节（见 §1） |

## 4. SFTP 参数：按"最弱服务器"调，不是按最优链路

- `maxPacket` 默认 **32768**；`MaxPacketChecked` 拒绝 >32k，`MaxPacketUnchecked` 才允许更大；官方注释：**"出现 `failed to send packet header: EOF` 时把它调小"**。
- `maxConcurrentRequests` 默认 **64**；可用 `MaxConcurrentRequestsPerFile(n)` 或 `ReadFromWithConcurrency(r, n)` 显式控制。
- [rclone SFTP 文档](https://rclone.org/sftp/)给的实战口径：默认 32 KiB，OpenSSH 能吃 256 KiB 总包（`chunk_size` 给到 255k 效果好）；**出现 `failed to send packet payload: EOF`、大量 `connection lost`、`corrupted on transfer` 就调小 chunk_size**；`--sftp-concurrency` 默认 64。
- 服务器怪癖清单（都真实存在）：只接受顺序写的 SFTP 网关；同一 handle 复用（`pkg/sftp` 用 `ForceSingleFile` 兜）；限制同时打开文件数（`UseFstat`）；`MaxSessions` 用尽。
- **本项目当前是"激进默认"**：`UseConcurrentWrites(true)` + 64 并发 + 32 KiB 包。对健康服务器是吞吐最优，对弱服务器/弱链路就是"一次撞死"。业界做法是**失败后降级重试**（并发 64 → 16 → 8），而不是一上来就保守。

## 5. 网络与服务器侧：定时器对齐

[Sysax 的对齐原则](https://www.sysax.com/topics/timeouts-keepalives-dropped-sessions/tuning-for-long-transfers/)值得直接抄：

1. keepalive 间隔 < 路径上最短的中间设备 idle 定时器（未知就按 2 分钟）；
2. 服务器最慢的回复 < 客户端响应超时；
3. 最长命令间隔 < 服务器 idle 限制；
4. 死连接检测时间（间隔 × 次数）< 重试预算。

标准配置：客户端 `ServerAliveInterval 60` + `ServerAliveCountMax 3`；服务端 `ClientAliveInterval 60` + `ClientAliveCountMax 3`。**"小文件能传、大文件必挂"最经典的两个物理原因**是 MTU/PMTU 黑洞（大包被丢、握手靠小包成功）和 NAT/防火墙表项过期（传输时长超过表项寿命）。

### 5.1 一条值得优先验证的候选原因（本项目的 keepalive 可能"误杀"）

`connect.go` 的 keepalive 是 **15s 间隔 / 10s deadline / 3 次未响应判死**（约 25–55s），**传输期间不暂停**。弱网（上行打满、缓冲区膨胀，RTT 涨到 10s+）时，keepalive 请求本身要排在大量待发数据后面，可能连续超时 → `client.Close()` → 在途上传立刻收到 `connection lost`。

这与 §1 的现象吻合：看门狗要等在途 2 MiB 窗口填满才计数，keepalive 却按固定 45s 左右判死。**验证方法**：断开前看 `ssh_diagnose` 的 keepalive 往返、或抓包看 RTT 是否飙升；若成立，修法是"传输期间由传输自己的进度看门狗负责判活，keepalive 不在此时判死"。

## 6. 本项目可以怎么改（三档 + 兜底，按成本排序）

| 档 | 做什么 | 解决哪类失败 | 成本/风险 |
|---|---|---|---|
| **A. 语义与配置** | 传输期间不判 keepalive 死；失败**保留** `.spm-part-*` 并在错误里带 offset；进度改按服务器确认字节 | keepalive 误杀、`connection lost` 后无处续 | < 1 天，低风险 |
| **B. 断点续传（核心）** | part 文件 + offset 续传 + 片级 sha256 + 最多 3 次指数退避；失败降级并发（64→16→8）；成功才 rename | 弱网、长传输、服务器瞬时异常 | 2–3 天，需新增测试（stall 后 resume、片校验失败重传） |
| **C. MCP 层异步** | 超过阈值（如 30s 或 >16 MiB）转 task，复用 `ssh_task_status` 报 bytes/offset/速度；可选发 progress 通知 | 客户端 60s/240s 超时 | 2–3 天；与 `ssh_shell` 的 task 机制共用一套状态机 |
| **D. 兜底** | 单次上限（如 100 MiB）+ 超限提示用 `ssh_exec` 跑 `rsync`/`tar` | 极端大文件 | 半天；像 [blackaxgit/ssh-mcp](https://github.com/blackaxgit/ssh-mcp) 那样明确拒绝，比"跑到一半断"好 |

**建议**：A + B 必做（B 是真正的解法），C 按目标客户端决定（Claude Code/Desktop 用户必做），D 只作为"明确失败"的兜底而不是默认路径。

**顺手该修的一个数字**：`transferTotal()` = `60s + size/16KiB/s`，但被 `transferCap = 1h` 截断 —— 也就是**文件超过约 55 MiB 之后，"按大小推算的上限"就恒等于 1 小时**。链路只要慢于 16 KiB/s，100 MiB 的文件必然在 1 小时处被判 `E_STALLED`（"exceeded its ceiling"）。这与 README 里"Bounded by progress, not by file size"的说法矛盾，多半就是用户说的"超时"之一。

## 7. 数字速查

| 数字 | 出处 |
|---|---|
| 20 s 无字节 = stalled；上限 1 h；大小斜率 16 KiB/s | 本项目 `transfer.go` |
| 55 MiB ≈ 1h 上限开始生效的临界文件大小 | 本项目 `transferTotal()` 推算：`(3600-60) × 16 KiB` |
| 32 KiB 包 / 64 并发 / 在途 2 MiB | `pkg/sftp` 默认值；`UseConcurrentWrites(true)` |
| 25–55 s | 本项目 keepalive 判死窗口（15s × 3，单次 10s deadline） |
| 17 分钟 | `pkg/sftp` 在断网后自己发现 `connection lost` 的时间（[#502](https://github.com/pkg/sftp/issues/502)） |
| 60 / 240 / 600 s | MCP 客户端超时（TS SDK / Claude Desktop / Gemini CLI） |
| 5 MiB–5 GiB、10,000 片、>100 MB 用分片 | S3 multipart |
| 32 KiB（可到 255 KiB） | SFTP 包大小（rclone 口径） |
| 2 分钟 | 未知中间设备时建议的 keepalive 间隔 |

## 8. 实施记录（A + B，2026-11-30）

按本文 §6 的 A、B 两档落地，C（MCP 层异步化）与 D（上限兜底）未做。

| 改动 | 落点 | 对应问题 |
|---|---|---|
| 传输期间 keepalive 不判死 | `session.go` `BeginTransfer/EndTransfer`、`connect.go` 的 miss 分支 | §1 的"看门狗来不及报，连接先断"；§5.1 的误杀 |
| 上限按大小增长（1 KiB/s 斜率，7 天封顶） | `transfer.go` `transferTotal` | §6 末尾"55 MiB 就撞 1 小时"的悬崖 |
| 暂存改确定性路径 `.<name>.spm-part` + `.json` 标记（源 size/mtime/head 的 sha256） | `transfer.go` `stagingSibling`/`transferMeta` | 断点续传需要"下次还找得到"，且不能把别的文件的字节拼进来 |
| 失败保留暂存、错误里带已确认字节数 | `tools.go` `uploadStaged` | "断了就全丢" |
| 自建 32 KiB 流水线，进度 = 服务器确认字节，返回**连续确认前缀** | `transfer.go` `writeStaged` | 进度语义；`ReadFrom` 无法给出可续传的安全偏移 |
| 续传前按标记校验来源 + 截断到前缀；成功后清理暂存与标记 | `resumeOffset` / `uploadStaged` | 续传正确性 |
| 单次调用内 3 次尝试、指数退避（0.5s/1s）、并发 64→16→4、换新 SFTP client | `tools.go` sshUpload 重试循环、`retryWorkers`/`retryBackoff` | 弱网下的瞬时断链 |

刻意偏离原方案的两处，理由写在代码旁边：

- **没有做"片级 sha256"**。续传的前缀是"我们自己的写请求被连续确认"的前缀（不连续的部分已被截断丢弃），来源又用标记锁定，所以前缀本身不存在需要逐片自证的歧义；端到端完整性仍由 `verify=sha256` 兜底。逐片摘要只有在"传输把某片改坏却仍然确认"时才有额外价值，而那种服务器连整文件校验都挡不住。
- **并发降级是 ÷4（64→16→4）**，不是 64→16→8；再往下（4）对弱服务器更安全，且 3 次尝试本来就不会走得更远。

测试（`go/integrity_test.go`，全部跑在真实 SSH + 真实 SFTP 协议栈之上）：

- `TestUploadFailureKeepsDestinationIntactAndStagesResume` — 失败保留已确认前缀，名字可预测，错误里带字节数与 resume 提示
- `TestUploadResumesFromStagedBytes` — 重试只发尾巴（按服务端实际收字节数断言），发布内容与源一致
- `TestUploadDoesNotSpliceAnotherFilesStagedBytes` — 同长度、同前缀的另一个文件不会拼接旧暂存
- `TestUploadRetriesOnceAndResumesWithinOneCall` — 一次断链被单次调用内消化（attempts=2, resumed_from=32768）
- `TestRetryWorkersNarrowsThePipeline` / `TestRetryBackoffDoubles` — 降级与退避策略
- `TestTransferCeilingScalesWithSize` — 上限随大小增长，且仍有界
- `TestKeepaliveDefersToAnActiveTransfer` — 传输中 keepalive 不判死；传输结束后黑洞照常报 `E_BLACKHOLE`

## 9. 参考链接

- pkg/sftp · Upload file hangs（断网 17 分钟才发现）— <https://github.com/pkg/sftp/issues/502>
- pkg/sftp · client.go 源码（MaxPacket / MaxConcurrentRequestsPerFile / ReadFromWithConcurrency）— <https://github.com/pkg/sftp/blob/master/client.go>
- rclone · SFTP 后端文档（chunk_size、concurrency、multithread upload、`connection lost` 的处置）— <https://rclone.org/sftp/>
- tus · Resumable upload protocol 1.0.x — <https://tus.io/protocols/resumable-upload>
- AWS S3 · Multipart upload 限制 — <https://docs.aws.amazon.com/AmazonS3/latest/userguide/qfacts.html>
- Sysax · Tuning Both Ends for Long Transfers（定时器对齐 + resume/retry/temp 三件套）— <https://www.sysax.com/topics/timeouts-keepalives-dropped-sessions/tuning-for-long-transfers/>
- mcptest.io · Long-running MCP tools: timeouts, progress, cancellation and tasks — <https://mcptest.io/learn/mcp-long-running-tools>
- MCP 规范 · Progress — <https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/progress>
- @nl4ever/sshmcp（异步传输 + `transfer_status` 轮询 + 目录 tar.gz）— <https://github.com/NikolaNddTesla/ssh-mcp-server>
- hypnosis/ssh-mcp-server · transfer 设计说明（scp + ControlMaster + sha256 + temp/rename）— <https://github.com/hypnosis/ssh-mcp-server/blob/main/docs/transfer.md>
- blackaxgit/ssh-mcp（单次传输 100 MiB 硬上限）— <https://github.com/blackaxgit/ssh-mcp>
