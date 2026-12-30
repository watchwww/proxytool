# proxytool

多协议订阅、节点测量与多部署独立代理控制工具（Rust 2024 Workspace，配置适配 sing-box）。

架构与决策见 [ADR-0005：无特权控制面与 SQLite 单一配置真源](docs/adr/0005-无特权控制面与SQLite单一配置真源.md)、[ADR-0006：运行目录权限、沙箱地址族与 TUN 验收边界](docs/adr/0006-运行目录权限沙箱地址族与TUN验收边界.md)、[ADR-0004：独立部署与期望状态对账架构](docs/adr/0004-独立部署与期望状态对账架构.md) 与 [GLOSSARY.md](GLOSSARY.md)。

## 产物与 Workspace 结构

- `crates/protocol`（`proxytool-protocol`）：RPC 协议（`RPC_VERSION = 2`）、四态响应（`rejected` / `applied` / `pending` / `failed`）、共享模型与路径命名约定
- `crates/core`（`proxytool-core`）：SQLite v5 schema 与 store（单一业务配置与状态真源）、策略与订阅 URL 安全校验、sing-box 单 Proxy 配置生成与摘要、进程身份观测、Proxy Ready 握手与策略选择
- `crates/server`（`proxytool-server`）：无特权、与部署方式无关的控制面（`main` / `backup` 等），负责期望状态对账、独立 sing-box 进程托管、看护、节点测量与 Unix Socket RPC
- `crates/cli`（`proxytool`）：瘦客户端，仅依赖 `protocol`，按 `--server` 拼接 `/run/proxytool/<server>/server.sock`，不读数据库、不启动 Server

## 构建与测试

```bash
cargo build --release        # 构建 target/release/{proxytool-server,proxytool}
cargo test --workspace       # 运行 Rust 单元测试
bash scripts/test-tun.sh     # 验证 TUN 配置生成规则
python3 scripts/test-tun-routing.py   # 用回环入站和真实 sing-box 验证分流规则
python3 scripts/test-agy-probe.py     # 验证 agy 登录探针
```

## 常用命令

日常业务操作无需 sudo，所有 CLI 命令通过 `--server <部署名>`（默认 `main`）经 Unix Socket 访问对应 Server：

```bash
# Server 默认配置（SQLite 单一真源，整体校验、原子提交、按需对账）
proxytool --server main settings get
proxytool --server main settings set --probe-timeout 10 --countries JP,US
proxytool --server main settings set --listen-addr 127.0.0.1     # 默认回环；非回环会给出暴露风险警告
proxytool --server main settings set --json '{"watch_interval_secs":45}'
proxytool --server main settings reset probe_timeout listen_addr # 留空重置全部

# 订阅源管理（仅允许 http://、https://、git+ssh://）
proxytool --server main sub list
proxytool --server main sub add main https://example.com/sub.txt
proxytool --server main sub update
proxytool --server main sub remove main                          # 删除订阅及其独占节点并重新对账

# 持久 Proxy 生命周期
proxytool --server main proxy create default --port 10808
proxytool --server main proxy create lan --port 10809 --listen-addr 0.0.0.0
proxytool --server main proxy enable default
proxytool --server main proxy disable default
proxytool --server main proxy restart default
proxytool --server main proxy update default --countries JP,US --filter inherit
proxytool --server main proxy update default --countries ""      # 显式空列表，不限制
proxytool --server main proxy delete default
proxytool --server main proxy list --json

# 临时 Proxy（不跨 Server 重启恢复）
proxytool --server main run --port 10809
proxytool --server main stop --port 10809

# 一键流程：创建或更新持久 Proxy 并置为启用，后台执行订阅/测速/探测
proxytool --server main auto --port 10808 --follow

# 状态、节点与测量任务
proxytool --server main status
proxytool --server main list --alive-only --sort delay
proxytool --server main export --alive-only --output alive.txt
proxytool --server main switch --port 10808 --which next
proxytool --server main myip
proxytool --server main test --mode tcping --concurrency 200 --timeout 3
proxytool --server main probe --batch-size 40 --max-batches 60 --concurrency 10
proxytool --server main prune --invalid --dedup-endpoint
proxytool --server main job status <job_id>
proxytool --server main job follow <job_id>
```

对期望状态变更 RPC，CLI 对 `pending` 和 `failed` 均会明确提示「期望状态已提交」；`rejected` 表示校验失败且未写入期望状态。

## 部署、卸载与迁移

所有部署模板与脚本统一位于 `deploy/`：

- `deploy/systemd/`：`proxytool-server@.service`（`Type=notify`、无 capability、`PROXYTOOL_ALLOWED_GIT_HOSTS`、`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`）、`proxytool-tun.service`、`tun.json`、`tun-agy.txt`
- `deploy/scripts/install-server.sh`：安装/升级 `proxytool-server@<server>`（创建专用 UID `proxytool-<server>`，写入 `/etc/tmpfiles.d/proxytool-<server>.conf` 将 `/run/proxytool/<server>` 设为 `2750 <user>:proxytool-client` 以自动继承 Socket 属组，同步 TUN `exclude_uid`）
- `deploy/scripts/uninstall-server.sh`：停止/移除部署（含 `tmpfiles.d` 配置与运行目录，加 `--purge` 删除数据与专用 UID 并同步 TUN `exclude_uid`）
- `deploy/scripts/install-tun.sh`：安装/卸载独立 `proxytool-tun` 服务（仅授予 `CAP_NET_ADMIN`，从宿主机部署并集自动发现 `exclude_uid`）
- `deploy/scripts/wait-proxy-ready.py`：TUN 启动前本地 SOCKS5 握手等待（不访问外网；unit 经 `/usr/bin/setpriv --inh-caps=-all --ambient-caps=-all` 剥离 `CAP_NET_ADMIN`）
- `deploy/scripts/migrate-systemd.sh`：将旧双部署（系统级 10808 / 用户级 11808）一次性迁移为 `main` / `backup`，并通过 RPC 将旧 `config.toml`/`subs.json` 导入 SQLite v5（支持 `--dry-run`、失败自动回滚、`--rollback [--backup-dir <dir>]`）

```bash
# 安装 Server 示例
sudo deploy/scripts/install-server.sh --server main \
  --binary target/release/proxytool-server \
  --cli target/release/proxytool \
  --sing-box /path/to/sing-box \
  --client-user <user> --enable

# 预览 / 安装 TUN（默认不自动 enable）
deploy/scripts/install-tun.sh --dry-run
sudo deploy/scripts/install-tun.sh --exclude-file deploy/systemd/tun-agy.txt

# 迁移预览 / 正式迁移 / 回滚
sudo deploy/scripts/migrate-systemd.sh --dry-run
sudo deploy/scripts/migrate-systemd.sh
sudo deploy/scripts/migrate-systemd.sh --rollback --backup-dir /var/backups/proxytool-<ts>
```

> 说明：11808（`backup`）迁移默认复用登录用户 SSH 私钥副本到 `/var/lib/proxytool/backup/.ssh/clone_key`（`0600`），保留原账号权限，并非最小权限 Deploy key；备份目录为 root `0700` 独占。公开仓库建议优先验证匿名 GitHub API / `raw.githubusercontent.com` 或单仓库只读 Deploy Key 以淘汰个人私钥。

## agy 代理与登录诊断

仓库保留独立诊断工具（不依赖旧版 CLI）：

```bash
scripts/agy-proxy.sh            # 本次会话走代理，默认端口 11808（可用 PROXYTOOL_PORT 覆盖）
scripts/agy-probe.py --port 10808
```

## 运行约束与 TUN 共存边界

| 运行方式 | TUN 共存 |
|---|---|
| 系统级专用 UID Server（`proxytool-server@<name>`） | 支持（UID 自动写入 `exclude_uid`） |
| 普通用户直接运行 Server，TUN 关闭 | 支持 |
| 普通用户直接运行 Server，TUN 开启 | 不保证支持（不将普通用户 UID 加入 `exclude_uid`），需显式配置绕行 |

- `proxytool-server` 与 `proxytool` 需同版本构建部署，不做跨版本 RPC 兼容。
- SQLite（`/var/lib/proxytool/<server>/data/state.db`，schema v5）是唯一业务配置与状态真源；不再使用 `config.toml`、`subs.json` 或 `shutdown_intent`。
- `proxytool-server` 与 `proxytool` 入口均设置 `umask(0077)`；无 `PROXYTOOL_SOCKET_GROUP` 时 Socket 为 `0600`，私有目录/文件（数据目录、`state.db`、锁、日志、sing-box 与临时 Probe 配置、`git-cache`、`export --output`）强制 `0700`/`0600` 并拒绝符号链接。
- Server 专用 UID 禁止加入 `proxytool-client`（或 `PROXYTOOL_SOCKET_GROUP`），安装阶段与 Server 启动阶段均会强制校验并拒绝。
- `settings.listen_addr` 默认 `127.0.0.1`；允许通过 `settings set --listen-addr` 或 `proxy create/update --listen-addr` 改为非回环 IP，CLI 会提示无认证开放代理风险，且不自动修改防火墙。
- `git+ssh://` 订阅受 `PROXYTOOL_ALLOWED_GIT_HOSTS` 限制（unit 默认 `github.com`，留空禁用）；HTTP(S) 重定向每跳均校验协议。
- 修改 `probe_url` / `probe_timeout` 会推进测量代次并使全部节点测量字段置为未知（非死亡）；修改 `ip_api_url` 仅清空出口 IP/国家码。
- 部署名长度须为 `1..=31`（确保系统用户名 `proxytool-<name>` ≤ 32 字符）；业务端口须满足 `1 <= port <= 55535`（预留派生探测端口 `port + 10000`）。
- 正常 `systemctl stop` / `restart` 会停止全部 Proxy（启动后恢复持久 Proxy）；Server 异常崩溃（`SIGKILL`/OOM）时保留持久 Proxy 供新 Server 验证身份、配置摘要与监听状态后接管。
- TUN 自身退出或未启动可能恢复系统直连；当前不实现防火墙级 Kill Switch。
