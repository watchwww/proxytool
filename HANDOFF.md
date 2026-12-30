# proxytool handoff

更新于 **2026-12-30**（已完成 A/B1/B2/B3/C/D 基线与 **ADR-0005** 无特权控制面 + SQLite v5 单一配置真源重构，E0–E4 代码与文档已就绪）。

## 已完成项

- **ADR-0005（E0–E4）**：
  - 文档与术语：新增 [docs/adr/0005-无特权控制面与SQLite单一配置真源.md](docs/adr/0005-无特权控制面与SQLite单一配置真源.md)，更新 `docs/adr/0004-*.md` 替代说明、`GLOSSARY.md`、`README.md`。
  - 移除旧机制：删除 `crates/core/src/config.rs`、workspace `toml` 依赖、`config.toml`/`subs.json` 运行期加载、`--print-default-config`、`shutdown_intent`/`server_generation`、`server prepare-restart/cancel-restart/restart` CLI 与 RPC；`is_bogus_endpoint` 迁入 `crates/core/src/dedup.rs`。
  - SQLite v5 单一配置真源：新增单行 `settings` 表（`listen_addr` 默认 `127.0.0.1`）、`subscriptions` 表、`node_sources` 多对多来源表与 `proxies.listen_addr` 可空覆盖列；迁移自动回填 `node_sources` 并清理废弃 meta 键。
  - 动态配置与测量口径失效：新增 `settings.get` / `settings.set` / `settings.reset` 与 `SettingsPatch` 整体校验原子提交；`probe_url`/`probe_timeout` 变更推进 `min_valid_measure_epoch` 与 `min_valid_ip_epoch` 并将全部节点置为未知；`ip_api_url` 变更仅推进 `min_valid_ip_epoch` 并清空出口信息；无关并发/批量参数变更不触发 Proxy 重启。
  - 订阅管理与安全边界：新增 `sub.add` / `sub.remove` / `sub.list`（SQLite）；删除订阅时清理其独占节点（含现役节点）、保留共享节点、保留显式 `policy.subscriptions` 引用并报告 `invalidated_proxies`、经 `sub_epochs` 阻断在途刷新回写，事务提交后尽力清理未引用 `git-cache`；强化 `http`/`https`/`git+ssh` 白名单、逐跳 HTTP 重定向检查、`PROXYTOOL_ALLOWED_GIT_HOSTS` 与 hardened Git/SSH 参数（`--`、`protocol.allow=never`、`core.hooksPath=/dev/null`、`StrictHostKeyChecking=yes` 等）。
  - CLI 与部署脚本：CLI 支持 `settings get/set/reset`、`sub add/remove/list/update`、`--listen-addr` 覆盖与非回环暴露警告；`proxytool-server@.service` 增加 `PROXYTOOL_ALLOWED_GIT_HOSTS=github.com` 与 `--version` 自检；`install-server.sh`/`uninstall-server.sh`/`lib.sh` 移除 `/etc/proxytool/servers/`；`migrate-systemd.sh` 改为保留原备份并通过 RPC 将旧 `config.toml`/`subs.json` 一次性导入 SQLite v5（校验 `user_version == 5`、节点摘要、`settings` 行及 `subscriptions` 数量）。
- **保留的前期 A/B1/B2/C/D 修复**：`probe.rs` 异步读锁、`JobGuard` panic 清理、`apply_measurement` 原子代次写入、`commit_and_bump`、`auto` 槽满兜底、`ipinfo` 临时 Probe、`TargetRefused` 策略判定、内存候选冷却表、策略违规停止与接管监听握手、orphan Ready 屏障、Linux 僵尸进程过滤、`sd_notify` `@` 抽象套接字长度、跨语言部署名（`1..=31`）与端口上限（`1..=55535`）等均已保留。

## 待宿主机（Fedora / sudo）完成验收

助手无 sudo 权限，以下验收项需在目标宿主机由用户执行：

1. 使用 `sudo deploy/scripts/migrate-systemd.sh --dry-run` 预览并完成 `main` / `backup` 迁移（确认 `/var/lib/proxytool/{main,backup}/data/state.db` 为 schema v5，不再创建 `/etc/proxytool/servers/`，且原 `clone_key` 非最小权限风险已知）。
2. 验证 E01/E08：普通 `proxytool-client` 成员无需 sudo 完成 `settings set` / `sub add` / `proxy update`；`proxytool-main` 无法连接 `/run/proxytool/backup/server.sock`（反之亦然）；普通用户无法读取 `/var/lib/proxytool/<server>/data/`。
3. 验证 E10：正常 `sudo systemctl stop proxytool-server@main` 无残留 sing-box 进程；对 `proxytool-server@main` 发送 `SIGKILL` 后重启能验证并接管持久 Proxy、回收临时 Proxy。
4. 验证 E12：`proxytool-tun.service` 仅持有 `CAP_NET_ADMIN`、`exclude_uid` 包含全部 Server UID 与 `proxytool-tun` UID，以及 `main` 上游故障时命中规则流量失败关闭。
5. 迁移完整性仅证明历史节点数据未丢失，不能证明旧测量符合 ADR-0005 新口径；验收后请执行 `proxytool --server main probe` 与 `proxytool --server backup probe` 重新验证节点（无需新增数据库字段）。
6. 隔离 Fedora VM/测试机可使用 `sudo scripts/verify-f4-root.sh --i-am-isolated-test-host ...` 一键执行 F401–F409 并收集报告目录。
