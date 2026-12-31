# proxytool handoff

更新于 **2026-12-30**（已完成 A/B1/B2/B3/C/D 基线、**ADR-0005** 无特权控制面 + SQLite v5 单一配置真源重构 E0–E4，以及 **F3-S** 安全收敛工作包）。

## 已完成项

- **F3-S 安全收敛（S01–S07）**：
  - **S01 / S02（Socket 竞态与敏感文件权限）**：`proxytool-server` 与 `proxytool` 入口在启动多线程运行时前调用 `libc::umask(0o077)`；无 `PROXYTOOL_SOCKET_GROUP` 时 Socket 显式设为 `0600`；有组模式通过 `/etc/tmpfiles.d/proxytool-<server>.conf` 预建 setgid `2750 proxytool-<server>:proxytool-client` 运行目录由内核自动继承 Socket 属组，避免非特权 Server 跨组 `chown` 报 `EPERM`；新增 `ensure_private_dir` / `tighten_private_file` / `tighten_private_tree` / `open_private_file`（`O_NOFOLLOW` + `0600`/`0700` + fd 级收紧），覆盖 `data_dir`、`logs/`、`singbox/`、`git-cache/`、`state.db`（含 `-wal`/`-shm`）、`server.lock`、sing-box 与临时 Probe 配置/日志、`joblog` 以及 CLI `export --output`；`migrate-systemd.sh` 将 `backup/.ssh/known_hosts` 权限收紧为 `0600`。
  - **S03（Server 与访问组隔离）**：Server 启动期经 NSS（`getgrnam_r` / `getpwuid_r` / `getgroups`）校验主组、有效组、补充组与成员列表不得包含 `PROXYTOOL_SOCKET_GROUP`（系统级 `proxytool-*` 用户同时禁止 `proxytool-client`）；`install-server.sh` 拒绝 `proxytool-*` 作为 `--client-user`、校验 Server 用户未混入 `proxytool-client`，并增加跨部署互访拒绝验证。
  - **S04（消除 root 执行用户二进制）**：`install-server.sh`、`install-tun.sh`、`migrate-systemd.sh` 均不再以 root 执行源二进制 `--version`/`version`/`check`；改为先复制到 root 只写 staging 路径（检查无文件 capability 与父目录属主/不可写），再经 `runuser` 在目标非特权 UID 下校验并原子替换；`migrate-systemd.sh` 调用 CLI 访问 RPC 统一校验安装副本后降权为 `LOGIN_USER`；`lib.sh` 顺带统一 `tun_config_port` 上限为 `55535`。
  - **S05 / S06（TUN 就绪检查降权与 systemd 沙箱）**：`proxytool-tun.service` 通过 `/usr/bin/setpriv --inh-caps=-all --ambient-caps=-all` 在执行 `wait-proxy-ready` 前剥离 `CAP_NET_ADMIN`；两个 unit 均补充 `UMask=0077`、`ProtectHostname=true`、`ProtectClock=true`、`RestrictNamespaces=true`、`RestrictRealtime=true`、`LockPersonality=true`、`SystemCallArchitectures=native`、`RestrictAddressFamilies=`（Server 另加 `PrivateDevices=true` 并允许 `AF_NETLINK` 供 `sing-box` 初始化网络栈）。
  - **S07（匿名 GitHub raw/API 实测）**：通过 `gh search repos "v2ray proxy" --sort updated` 选定最近更新公开仓库 `roosterkid/openproxylist`，实测 `https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt` 写入 `main` 订阅并刷新成功（解析 `raw=150`、去重后 `149` 个节点）；`https://api.github.com/repos/roosterkid/openproxylist/contents/V2RAY_RAW.txt` 携带 `Accept: application/vnd.github.raw+json` 返回 HTTP 200（不带该头返回 JSON 元数据）。注：当前 `sub.rs` HTTP 客户端未设置 `Accept: application/vnd.github.raw+json`，直接使用 API URL 前需改用 `raw.githubusercontent.com` 或按需补请求头。
- **本机真机验收（Ubuntu 24.04.5 LTS / systemd / `sing-box v1.14.12`）与修复的 4 项缺陷**：
  1. `install-server.sh` 在 `PROXYTOOL_SKIP_TUN_SYNC=1` 下误校验 `/etc/proxytool/tun-exclude.txt`（已改为仅在非跳过模式下预检）。
  2. `migrate-systemd.sh` 回滚解压 `user-units.tar` 新建缺失的 `default.target.wants` 导致属主变成 `root:root`（已改为回溯目录树 `chown -h "$LOGIN_UID:$LOGIN_GID"`）。
  3. 非特权 `proxytool-server` 对 Socket 跨组 `chown` 报 `EPERM`（已改为 `/etc/tmpfiles.d/proxytool-<server>.conf` 预建 setgid `2750` 目录，Server 仅在 `meta.gid() != info.gid` 时尝试 `chown`；`uninstall-server.sh` 同步清理与回滚 `tmpfiles.d` 配置）。
  4. `proxytool-server@.service` 的 `RestrictAddressFamilies` 漏放 `AF_NETLINK`，导致 `sing-box` 报 `create netlink socket: address family not supported by protocol`（已补充 `AF_NETLINK`）。
  - **验收结论（不可宣告最终验收通过；仅允许进入目标宿主机受控迁移阶段）**：

| 验收层次 | 当前判断 |
| --- | --- |
| 构建与自动化回归 | 通过（`cargo test --workspace`、`cargo build --release --locked` 及 5 项脚本回归全过） |
| 系统服务、权限隔离、迁移回滚 | 据隔离实测通过（F401–F409 除 `F408-git-ssh` 外 10/10 `PASS`；`S01-S02`/`S03`/`S04` `PASS`；另已补测 `0755` 父目录下无组模式 `0600` Socket 拒绝 `nobody` 实际 RPC `EACCES`，以及 `systemd-tmpfiles --create` 删除重建与 `0777` 收紧回 `2750`） |
| 默认 TUN 与实际网络分流 | **未通过**（`S05` 默认双栈 + `auto_redirect: true` 在本机定制内核失败；降权与能力授予本身已独立验证） |
| Git+SSH 订阅完整链路 | **未验证**（`F408-git-ssh` 与 `S06` 该子项均为 `NOT_TESTED`） |
| 目标宿主机生产可用性 | **未验证**（含 WARP / Proton VPN 共存与整机重启时序） |

  - **`S05` 拆分结论（降权验证与默认网络功能验证相互独立，不加自动降级）**：
    - 降权与能力授予：`PASS`（`wait-proxy-ready` 运行期 `CapInh`/`CapPrm`/`CapEff`/`CapAmb` 全零；临时 IPv4-only + `auto_redirect: false` 下 `sing-box-tun` 仅持有 `CAP_NET_ADMIN=0000000000001000` 并生成 `proxytool0` 与 `exclude_uid` 策略路由）。
    - 默认双栈 + `auto_redirect: true`：`FAIL` / **未通过**（本机 `6.18.65 #1-DevBox` 内核不支持 `ip -6 rule` 且缺少 `nft_fib_inet`/`nft_queue`；该结果仅解释当前 VM 失败原因，**不能**证明默认配置在目标内核上正确）。
  - **`S06` 拆分结论（不得将部分成功视为整体通过）**：
    - 沙箱属性生效：`PASS`
    - 业务代理运行（`main`/`backup` 真实 `sing-box`、`exclude_uid`、本地 SOCKS5 握手）：`PASS`
    - 临时 Probe：`PASS`
    - `Git+SSH` 完整订阅刷新：`NOT_TESTED`（仅观察到连接 `192.168.0.6:22` 被远端关闭，未证明认证及完整拉取不受沙箱限制）
  - **测试夹具、临时报告目录与 `pxtest` 部署已清理**（保留 `/usr/local/bin/sing-box`）。
- **ADR-0005（E0–E4）与 ADR-0006**：
  - 文档与术语：新增 [docs/adr/0005-无特权控制面与SQLite单一配置真源.md](docs/adr/0005-无特权控制面与SQLite单一配置真源.md) 与 [docs/adr/0006-运行目录权限沙箱地址族与TUN验收边界.md](docs/adr/0006-运行目录权限沙箱地址族与TUN验收边界.md)，更新 `docs/adr/0004-*.md` 替代说明、`GLOSSARY.md`、`README.md`。
  - 移除旧机制：删除 `crates/core/src/config.rs`、workspace `toml` 依赖、`config.toml`/`subs.json` 运行期加载、`--print-default-config`、`shutdown_intent`/`server_generation`、`server prepare-restart/cancel-restart/restart` CLI 与 RPC；`is_bogus_endpoint` 迁入 `crates/core/src/dedup.rs`。
  - SQLite v5 单一配置真源：新增单行 `settings` 表（`listen_addr` 默认 `127.0.0.1`）、`subscriptions` 表、`node_sources` 多对多来源表与 `proxies.listen_addr` 可空覆盖列；迁移自动回填 `node_sources` 并清理废弃 meta 键。
  - 动态配置与测量口径失效：新增 `settings.get` / `settings.set` / `settings.reset` 与 `SettingsPatch` 整体校验原子提交；`probe_url`/`probe_timeout` 变更推进 `min_valid_measure_epoch` 与 `min_valid_ip_epoch` 并将全部节点置为未知；`ip_api_url` 变更仅推进 `min_valid_ip_epoch` 并清空出口信息；无关并发/批量参数变更不触发 Proxy 重启。
  - 订阅管理与安全边界：新增 `sub.add` / `sub.remove` / `sub.list`（SQLite）；删除订阅时清理其独占节点（含现役节点）、保留共享节点、保留显式 `policy.subscriptions` 引用并报告 `invalidated_proxies`、经 `sub_epochs` 阻断在途刷新回写，事务提交后尽力清理未引用 `git-cache`；强化 `http`/`https`/`git+ssh` 白名单、逐跳 HTTP 重定向检查、`PROXYTOOL_ALLOWED_GIT_HOSTS` 与 hardened Git/SSH 参数（`--`、`protocol.allow=never`、`core.hooksPath=/dev/null`、`StrictHostKeyChecking=yes` 等）。
  - CLI 与部署脚本：CLI 支持 `settings get/set/reset`、`sub add/remove/list/update`、`--listen-addr` 覆盖与非回环暴露警告；`proxytool-server@.service` 增加 `PROXYTOOL_ALLOWED_GIT_HOSTS=github.com` 与 `--version` 自检；`install-server.sh`/`uninstall-server.sh`/`lib.sh` 移除 `/etc/proxytool/servers/`；`migrate-systemd.sh` 改为保留原备份并通过 RPC 将旧 `config.toml`/`subs.json` 一次性导入 SQLite v5（校验 `user_version == 5`、节点摘要、`settings` 行及 `subscriptions` 数量）。
- **保留的前期 A/B1/B2/C/D 修复**：`probe.rs` 异步读锁、`JobGuard` panic 清理、`apply_measurement` 原子代次写入、`commit_and_bump`、`auto` 槽满兜底、`ipinfo` 临时 Probe、`TargetRefused` 策略判定、内存候选冷却表、策略违规停止与接管监听握手、orphan Ready 屏障、Linux 僵尸进程过滤、`sd_notify` `@` 抽象套接字长度、跨语言部署名（`1..=31`）与端口上限（`1..=55535`）等均已保留。

## 下一阶段：目标宿主机受控迁移清单（P0-01 至 P0-07）

停止继续扩展架构设计，直接按以下放行条件推进目标宿主机受控迁移（目标 Fedora 宿主机须特别验证 WARP、Proton VPN 与 `sing-box` 路由共存）：

| 编号 | 工作内容 | 放行条件 |
| --- | --- | --- |
| P0-01 | 目标宿主机只读预检 | 内核特性（`ip -6 rule`、nftables 模块）、路由、端口及旧服务状态明确 |
| P0-02 | 确定订阅访问方式 | 必须以目标 Server UID 在实际 systemd 沙箱及实际订阅更新路径下按顺序实测：无凭据 Raw HTTP → GitHub API（需核对是否补 `Accept: application/vnd.github.raw+json`）→ 单仓库只读 Deploy Key；前两者可用则彻底删除脚本中的私钥复制逻辑。**完成前不放行 `P0-03`** |
| P0-03 | 执行正式迁移，暂不启用 TUN | 仅在 `P0-02` 定案后放行；双部署、RPC、订阅、权限隔离（含非授权 UID 实际尝试 RPC 被拒绝）正常，且不默认复制个人 SSH 私钥 |
| P0-04 | 按 ADR-0005 重测节点 | 执行 `proxytool --server main probe` 与 `proxytool --server backup probe`，确认 `main`/`backup` 均具备实际代理能力 |
| P0-05 | 启用默认 TUN | 默认双栈 + `auto_redirect: true` 正常启动；TCP/UDP 实际分流正确；`exclude_uid` 对业务代理进程有效且无环路；WARP、Proton VPN 在实际运行组合下正常工作；TUN 停止/重启/异常退出后无残留路由及 nftables 规则；TUN 启动失败不影响独立业务代理服务 |
| P0-06 | 宿主机重启及生命周期验证 | 整机重启后 `tmpfiles.d` 在服务启动前正确创建 `/run/proxytool/<server>`（属主/属组/`2750` 一致），服务恢复正常，无权限、路由及进程残留问题 |
| P0-07 | 清理旧实现与迁移残留 | 区分旧运行实现与回滚资产：旧服务切换时已退出运行链路，但回滚所需快照保留至最终验收完成；确认不存在重复运行入口及不必要凭据 |
