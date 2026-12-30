# ADR-0005：无特权控制面与 SQLite 单一配置真源

- 状态：已接受
- 日期：2026-12-30
- 取代：[ADR-0004](0004-独立部署与期望状态对账架构.md) 中关于 root 管理业务配置、`config.toml` / `subs.json` 多配置源、修改默认配置需重启 Server 以及 `shutdown_intent` 受控重启的决策。

## 背景

ADR-0004 在修订中把 `config.toml` 与 `subs.json` 迁入 root 只读 `/etc/proxytool/servers/<server>/`，并为“改配置后无中断重启”引入了绑定代次的一次性 `shutdown_intent`。这混淆了**部署级特权**与**业务配置权限**：`proxytool-client` 组本就拥有 Proxy 增删改查和节点凭证导出权，把业务配置交给 root 既未实质收紧对管理员组的边界，又让日常调参和订阅管理依赖 `sudo` 与整机重启。

## 决策

### 1. 权限边界与部署无关的 Server

- **最小权限同时覆盖运行态与操作态**：除系统级安装/卸载、创建专用 UID 和 TUN 特权网络配置外，日常业务操作均无需 `sudo`。
- **Server 完全无特权、部署方式无关**：同一 `proxytool-server` 二进制在普通用户进程、`systemd --user` 或 `systemd system + 专用 UID` 下均以相同 RPC 协议与业务模型运行，不依赖 root 或 Linux capability。
- `main` / `backup` 继续推荐采用系统级专用 UID 隔离故障域并配合 TUN `exclude_uid`；Server 专用用户不得加入 `proxytool-client` 组，避免互相控制或读取对方数据。
- TUN 仍作为独立特权服务，仅持有 `CAP_NET_ADMIN`，不向 Server、CLI 或 sing-box 进程传递特权。

### 2. SQLite 作为唯一业务配置真源

彻底取消 `config.toml`、`subs.json` 及运行期 TOML/JSON 兼容层，所有业务配置与状态统一存入 Server 独占的 `state.db`（schema v5）：

| 数据 | 存储位置 | 管理方式 |
|---|---|---|
| 部署身份、Socket、数据目录、允许的 git 订阅主机 | systemd 参数 / 环境变量 | 部署管理员 |
| Server 默认策略（含 `listen_addr`） | SQLite `settings`（单行） | RPC `settings.{get,set,reset}` |
| 订阅定义（显式唯一名） | SQLite `subscriptions` | RPC `sub.{add,list,remove,update}` |
| 节点与订阅多对多来源关系 | SQLite `nodes` + `node_sources` | Server |
| Proxy 期望状态（含可选 `listen_addr` 覆盖） | SQLite `proxies` | RPC `proxy.*` |
| 运行态 | SQLite `running` | Server |
| SSH 私钥 | `<HOME>/.ssh/`（Server UID 独占 `0700`/`0600`） | 部署管理 / Server UID |
| TUN 配置 | `/etc/proxytool/tun.json` | root 部署管理 |

- **`listen_addr` 归入 SQLite `settings`，默认 `127.0.0.1`**；Proxy 可在策略中显式覆盖 `listen_addr`。校验合法 IP；允许配置非回环地址，但 CLI 在 stderr 明确警告无认证开放代理的网络暴露风险，不自动修改防火墙。
- **`SettingsPatch` 整体校验、原子提交**：任一字段非法（如超时为 0、倍率 < 1、非法 IP/URL/CIDR/国家码）时整体拒绝，绝无部分写入。
- **按影响范围精准生效，不重启 Server**：
  - 修改默认选择策略 / `listen_addr` / `include` / `include_enabled` / `countries`：仅对账受影响（继承该字段）的 Proxy；无关字段变更不得中断任何现役 Proxy。
  - 修改看护参数：立即唤醒/通知受影响 Proxy 的看护任务重新计算等待间隔。
  - 修改 Proxy `verify_url`：仅重新验收对应 Proxy。

### 3. 测量口径变更与代次失效

复用单写者 `write_mu` + 单调代次机制，不引入 probe profile 或历史测量表：

| 配置变化 | 处理 |
|---|---|
| `probe_url` / `probe_timeout` | 在同一写入临界区内提交设置、推进 `min_valid_epoch`，将全部节点（含现役）测量字段重置为未知/未测（`alive=false, delay_ms=-1, speed_kbps=NULL, exit_ip=NULL, cc=NULL, probed=false, last_test_at=NULL`） |
| `ip_api_url` | 提交设置、推进 `min_valid_ip_epoch`，将全部节点（含现役）的 `exit_ip` 与 `cc` 置空为未知 |
| `probe_concurrency` / `probe_batch_size` / `probe_max_batches` | 不使测量失效 |

- 在途旧代次测量（`< min_valid_epoch`）或旧出口查询（`< min_valid_ip_epoch`）被拒绝写回，不能覆盖新口径结果。
- 测量失效表示**未知**，而非确认死亡，也不等于立即停止现役 Proxy；现役 Proxy 按自身验收（可就地重新拉取出口 IP/国家码）与策略合规性决定继续运行或切换。

### 4. 订阅删除语义与安全边界

- **`sub remove <name>`**：
  - 在数据库事务内删除订阅定义，推进订阅代次并删除 `node_sources` 中该订阅的来源关系；
  - 仅属于该订阅的节点从 `nodes` 删除（即使正被某 Proxy 使用，也不永久保留已失去授权来源的节点）；
  - 同时属于其他订阅的节点保留其他来源关系，若其 `nodes.sub` 指向已删订阅则切到剩余来源；
  - 显式引用该订阅的 Proxy 保留期望定义（绝不自动退回“全部订阅”），在响应中报告引用失效并触发重新对账；无合规替代节点时停止对应 Proxy；
  - 事务提交后再回收对应 `git-cache/<key>` 目录（清理失败不回滚删除）；
  - 在途订阅刷新任务在写入前核对订阅仍存在且 `(name, url, sub_epoch)` 未变更，禁止将已删除或已修改订阅的数据重新写入。
- **订阅安全（完整 RPC 管理权限 ≠ 任意 Server UID 代码执行权限）**：
  - 协议白名单仅允许 `http://`、`https://`、`git+ssh://`，拒绝 `file://`、`ext::`、`git+http://`、`git+https://` 等；
  - HTTP(S) 自定义重定向策略：每一跳重定向目标仍须为 `http://` 或 `https://`；
  - `git+ssh://`：校验主机名（可选/部署级 `PROXYTOOL_ALLOWED_GIT_HOSTS` 白名单，systemd 默认限定）、禁止以 `-` 开头的 repo/ref/path、校验订阅内文件路径禁止 `..` 穿越与前导 `/`、传递 `-c protocol.allow=never -c protocol.ssh.allow=always -c core.hooksPath=/dev/null -c core.fsmonitor=false`、`GIT_ALLOW_PROTOCOL=ssh`、`GIT_TERMINAL_PROMPT=0`、`GIT_SSH_COMMAND`（强制 `BatchMode=yes`、`StrictHostKeyChecking=yes`、`IdentitiesOnly=yes`），并在 `git fetch` 的 repo 参数前强制加 `--`。
  - 复用个人 GitHub 私钥（`clone_key`）仍保留原账号权限，**不是最小权限凭据**，仅作为现有部署已知风险保留记录。

### 5. 取消 `shutdown_intent`

业务配置改为 RPC 动态生效后，不再需要为改配置做无中断重启。因此彻底删除 `shutdown_intent`、`server_generation` 及 `proxytool server {prepare-restart,cancel-restart,restart}`：

- 正常停止 / 正常重启 Server：停止全部 Proxy（重启后异步恢复持久 Proxy）。
- Server 异常崩溃（`SIGKILL` / OOM 等）：新 Server 验证身份、配置摘要与实际监听状态后接管持久 Proxy，并回收临时 Proxy。
- 临时 Proxy：任何情况下均不跨 Server 生命周期恢复。

### 6. 迁移范围

仅提供当前 `main` / `backup` 实际数据（旧 `config.toml`、`subs.json`、`state.db`）的一次性迁移脚本导入 SQLite v5；不保留运行期 TOML/JSON 兼容层，也不维护通用多版本迁移框架。

## Considered Options

- **继续保留 root 只读 `/etc/proxytool/servers/<server>/`**：对 `proxytool-client` 组收益有限，却让日常改配置依赖 `sudo` 与重启。
- **逐键写入 `meta` 的 KV 配置表**：容易出现关联字段（如 `include_enabled`/`include`）中间非法态，因此采用单行 `settings` 表 + `SettingsPatch` 整体校验原子提交。
- **删除订阅时保留现役节点**：会让已撤销授权来源的节点继续服务，因此改为通过 `node_sources` 精确删除失去全部来源的节点并对账停机。
- **仅对非现役节点做测量失效**：会让共享节点库混杂两种口径，因此改为推进代次并使全部节点（含现役）测量结果置为未知。
- **保留 `shutdown_intent`**：增加状态机与竞争面，而业务配置已不再需要重启，因此移除；未来若有零中断二进制升级需求再单独设计。

## Consequences

- 除安装、卸载与 TUN 管理外，所有日常业务操作均经 CLI → Unix Socket RPC 完成，无需 `sudo`。
- `config.toml`、`subs.json`、`toml` 依赖、`resolve_subs_path` 与 `shutdown_intent` 彻底退出代码库。
- 二进制升级重启会短暂中断 Proxy；在 `proxytool-tun` 运行期间，命中规则的流量会短暂失败关闭直至持久 Proxy 恢复。
- SQLite 二进制文件不便直接 `git diff`；通过 `settings get --json` / `sub list --json` / `proxy list --json` 查看与导出。
