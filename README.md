# proxytool

高性能多协议订阅 / 测速 / 多出口代理 CLI（Rust，配置适配 sing-box 全协议）。

**架构（B：C/S 单写者）**：`proxytool serve` **默认后台**常驻单写者 server（内存态为真源、单线程串行落盘、托管全部 sing-box 与看护），CLI 是瘦客户端——写命令与读命令（list/status/export/sub list/job 日志）均经 Unix socket RPC 提交（普通模式下 server 未运行时可自动后台拉起；systemd 托管模式下禁止自动拉起），`myip` 的网络请求保留本地执行。空载 server 实测 CPU≈0、RSS≈9MB，保持常驻不自动退出。

## 功能

- 订阅抓取与解析：支持明文按行、整体 base64、单行 base64；支持 vless / vmess（旧 base64 JSON 与新 URI）/ trojan / ss（多种 SIP002 变体）/ hysteria2 / tuic / socks 等
- 解析后自动去重：`uri` 去重 + `协议-host:port` 去重（UDP 系与 TCP 系可共存同端口，不合并；保留首次，大小写归一；空地址/0 端口不合并），跨订阅再去重一次
- 三种测速：`tcping`（全量快筛）、`realping`（逐节点经临时 sing-box 代理访问目标）、`hybrid`（tcping 全量取 top 再真实复测）
- 真实探测和看护共用响应体采样。读取前 64 KiB，计入建连时间，满样本至少 12 KiB/s；更短的非空页面要完整读完且总耗时不超过 5 秒。403、429、空响应和慢速样本不参与评分：403/429 出口可用时按保活处理（不标死也不计看护失败），空响应和慢速样本按质量不足降级。
- 启动、切换与看护共用上述健康判据；启动/切换/探测超时用 `probe_timeout`，看护周期超时用 `watch_timeout_secs`
- 一键全流程 `auto`：更新订阅 -> 测速 -> 剪枝 -> 流式探测（**有可用立刻上线，速度更快超 10% 立刻替换**）-> 常驻看护；job 始终在 server 内后台执行，Ctrl+C 只退出 CLI 回显不影响执行
- 常驻看护（server 内任务）：周期经代理实测目标网址，连续失败达阈值时先验证候选再切换，进程死亡优先用原节点重启
- 本机公网 IP 对照（`myip`）与代理出口 IP 对比
- 单/多出口代理：生成 sing-box 配置并启动（始终分离运行、启动即带看护，无前台等待模式），支持 `distinct-cc`、`random` 策略、`--filter` 精选节点
- 节点健康：订阅解析时过滤内网/保留地址与端口 0 的畸形节点；切换/看护实测基准网址，假活节点（出口也不通）当场删除；`prune --invalid` 清理存量畸形节点
- 存储：SQLite（`state.db`，WAL），节点表端点部分唯一索引；运行态唯一真源为 `running` 表（**server 运行期间唯一写者是 server，请勿直改 state.db**）

## 配置

`~/.config/proxytool/config.toml`（首次运行自动生成）：

```toml
# 出口 IP 查询网址
ip_api_url = "https://api.ip.sb/geoip"
# 代理测试基准网址（探测/测速/切换验证/看护 统一使用）
# 必须是"需代理才能访问、且响应有体积"的地址：既判节点能否用，也靠响应体积算 KB/s
# 勿用 generate_204 之类 0 字节的"稳定可达"地址——速度 0 会被判"仅保活"，排序沉底且无法选优
# 目标站点若会屏蔽机房/代理出口（如 chatgpt.com），打不开它不等于节点不可用——这类节点只降权不删
probe_url = "https://example.com/"
# 本地代理入站监听地址：127.0.0.1 仅本机，0.0.0.0 允许内网其他机器访问
# 注意：0.0.0.0 无认证，局域网内等同于开放代理，仅限可信网络使用
listen_addr = "0.0.0.0"
# 测速参数
test_concurrency = 32
timeout_secs = 5
page_size = 1000

# 常驻看护：多久探测一次经代理访问目标网址
watch_interval_secs = 30
# 单次看护探测超时
watch_timeout_secs = 10
# 连续失败几次才切换
watch_fail_threshold = 2
# 切换冷却（秒），防抖动
watch_cooldown_secs = 60
# 流式替换阈值：新节点速度超出现役该倍率才替换
replace_speed_ratio = 1.10

# 单端口故障恢复：逐批扫描无候选时保持 10 秒短间隔推进，实际错误才按倍数退避至 5 分钟
auto_recover = true
recover_retry_secs = 10
recover_max_retry_secs = 300

# 自动刷新已配置的订阅，后台定期刷新与故障触发共用冷却时间
auto_update = true
update_interval_hours = 6
update_on_exhausted = true
update_cooldown_secs = 300

# 默认代理全部流量，开启并填写列表后仅代理命中的目标
include_enabled = false
include = []

# 出口国家过滤：非空时启动/切换/看护恢复只选择出口国家码命中的节点
# ISO 两字母国家码（不区分大小写），如 ["JP"]；空 = 不限
countries = []
```

改完配置需重启 server 生效：普通模式用 `proxytool serve --stop`（下次写命令会自动拉起）；systemd 托管模式用 `sudo systemctl restart proxytool-server.service proxytool.service`。server 运行期间以内存为唯一真源，config.toml 不再被反复读取，因此不会出现新旧配置混用。

## 故障恢复

单端口 `run` 先快速尝试 `--retries` 个候选。失败后，看护在临时回环端口并发验证候选：优先复测历史可用节点，未测节点跨订阅轮转，按 `probe_batch_size` 每批推进并把探测结果（含失败）回写 `last_test_at`，避免反复探测同一批；按实测吞吐和延迟综合评分选优。即使启用国家过滤，每轮也最多探测 `probe_batch_size` 个候选，未知国家可参与探测。没有候选时保持短间隔继续扫描下一批，实际错误才指数退避；缓存为空或本轮没有可用节点时也尝试刷新 `subs.json`。获取失败会保留旧节点，正在服务的节点也会保留。设置 `auto_update = false` 可关闭定时和故障触发的自动刷新。

看护连续发现目标质量不足时保留现役代理并寻找替代节点。只有出口失效等明确证据才会标死。没有正常候选时，启动可暂用保活节点，使用 `status` 确认目标质量。对运行中的端口执行 `proxytool auto --port 10808 --follow` 会从缓存中重新探测一批，按 `replace_speed_ratio` 决定是否替换。可指定 `--max-batches` 增加批数或 `--skip-probe` 跳过选优。

按 Ctrl+C 只会退出日志跟踪，`proxytool stop --port 10808` 可终止该端口的后台恢复。进程切换仍会短暂重绑业务端口，已有连接可能断开。多端口同时启动仍按整组执行。

普通模式下的用户级 systemd 可使用 `systemd/proxytool.service.d/recovery.conf`，启动命令失败后间隔 15 秒重试；systemd 托管模式见下节。隔离测试使用 `cargo build && python3 tests/recovery.py`，需要本机有 sing-box、curl 和 Python 3。

## systemd 托管模式（阶段二）

把 server 迁移到**系统级专用 UID `proxytool`**（无任何 capability），使整个代理控制平面（Rust reqwest 订阅、git/ssh、业务/探测 sing-box）都不进入 TUN，为阶段三 TUN 的 `exclude_uid` 提供稳定 UID 契约。普通模式（非 systemd 托管）保持原有行为不变。

```bash
# 1) 准备（不停止旧服务）：保留 git+ssh 订阅（HTTP 常态被拦），默认复用登录用户已有 SSH 私钥
#    （与原用户级部署相同的 clone 方式），提取可信 known_hosts 并预检全部订阅 SSH 认证
sudo scripts/migrate-systemd.sh --prepare

# 2) 正式迁移（要求 state=prepared 且全部订阅认证通过；拒绝重复迁移）
sudo scripts/migrate-systemd.sh [--config-dir <dir> --data-dir <dir>]

# 3) 预览 / 回滚
scripts/migrate-systemd.sh --dry-run --user was
sudo scripts/migrate-systemd.sh --rollback
```

迁移脚本约束：
- 持久化状态记录 `/var/lib/proxytool-migration/state.json`（root 0700，`flock` 互斥）：`awaiting_auth` / `awaiting_host_keys` / `prepared` / `migrating` / `migrated` / `rolled_back` / `rollback_failed`；`--dry-run` 与 `--rollback` 互斥。
- **一次性迁移**：已存在托管标记、系统单元、系统 server 正在运行或目标数据目录已有业务数据时直接拒绝，避免覆盖运行中的新库。
- **保留 git+ssh 订阅（默认复用登录用户密钥）**：本机 HTTP(S) 常态被拦截（`git ls-remote` 可能侥幸通过但实际 fetch 会挂起），因此迁移不自动切 HTTP。GitHub SSH 即使公开仓库也必须认证；默认将登录用户已有 `~/.ssh/id_ed25519` 复制到 `/var/lib/proxytool/.ssh/clone_key`（0600）并沿用同一把密钥 clone，known_hosts 从原文件提取，无需任何 GitHub 权限/Deploy key（与原用户级部署行为一致）。注意该副本保留原 GitHub 账号权限，并非严格只读。若仓库由自己管理且希望使用只读凭证，可用 `--deploy-keys` 改为每个唯一仓库生成独立 `deploy_key_<repo>_<hash>`。已迁移但误用 HTTP 订阅的部署可用 `sudo scripts/migrate-systemd.sh --repair-ssh` 从备份恢复 SSH 订阅并重启服务。
- **可信 SSH 主机身份与多仓库密钥**：只从登录用户已有 `~/.ssh/known_hosts`（按订阅主机名提取，支持 hashed 条目与自定义端口）或管理员显式指定的 `--known-hosts <file>` 获取可信公钥；缺失时在 `--prepare` 阶段失败并提示人工核对指纹，不自动信任 `ssh-keyscan`。每个唯一订阅仓库生成独立 `deploy_key_<repo>_<hash>`，自动生成的 `.ssh/config`（带 `# proxytool-managed-config` 标记）为 `Host *` 列出全部 `IdentityFile`（另设 `IdentitiesOnly yes`、`IdentityAgent none`、`BatchMode yes`、`StrictHostKeyChecking yes`、`ConnectTimeout 8`）；已有管理员自定义 config（无标记）不会被覆盖。SSH 认证预检带 `timeout 25` 总超时与 `ConnectTimeout=8`，不复制个人 `~/.ssh`。
- **迁移前认证**：正式迁移前再次对全部订阅执行非交互 `git ls-remote` 预检；任一失败则旧服务保持运行、不创建托管标记。
- **防重复拉起**：迁移一开始（停止旧服务之前）先写入 `/etc/proxytool/managed`（内容为 `proxytool`，server 托管运行时校验有效 UID 必须是标记用户），使 CLI 在迁移窗口不会自动拉起旧 server；同时确认不存在残留 detached `proxytool serve` 进程。
- **权限边界**：root 只负责系统用户/目录创建、系统二进制/unit 管理与备份；业务配置、SQLite、git-cache、SSH 文件全部通过 `runuser -u proxytool` 由目标用户写入自有目录；原数据以登录用户身份读取并通过受控管道传输。
- **数据一致性**：停止旧服务后以登录用户用 Python `sqlite3` backup + `serialize` 生成包含 WAL 的一致性副本（经内存 `integrity_check=ok`），root 备份目录 `/var/backups/proxytool-<ts>` 留档；迁移前后比对 `nodes/subs` 数量与 `subs.json` 条数，不一致即失败回滚。
- **回滚（强制屏障）**：① 停止并禁用 `proxytool-tun.service`，`systemctl show` 严格校验 inactive/非 enabled 且 `proxytool0` 消失，失败立即中止；② 停止/禁用/移除系统 proxytool unit，严格校验无残留 system server、无 `proxytool` 残留进程且无法被重新拉起，失败立即中止（不删数据/标记/不启动旧服务）；③ 在托管标记仍存在时清理未完成的迁移数据；④ 删除托管标记失败则不启动旧服务；⑤ 按 `state.json` 精确恢复旧用户单元 `enabled/active`（`systemctl show` 查询失败不算 inactive/false）并等待真实 active、校验旧 RPC。失败返回非零并保留 `rollback_from_status`，记录 `rollback_failed` 供再次 `--rollback`。
- **跨 UID 验收**：迁移末尾实际以 `setpriv` 验证：服务用户 RPC 成功；登录用户加入 `proxytool-client` 后新会话可访问 socket；非授权用户被权限拒绝；登录用户不能直接读取 `state.db` 与 `deploy_key`。
- **capability 检查**：`getcap` 纳入前置依赖，明确区分命令失败与文件仍带 capability；`proxytool-server.service` 使用 `NoNewPrivileges=true` + 空 `CapabilityBoundingSet=`，文件 capability 检查确保安装产物无异常权限。

托管模式运行约束：
- 路径：`PROXYTOOL_CONFIG_DIR=/var/lib/proxytool/config`、`PROXYTOOL_DATA_DIR=/var/lib/proxytool/data`、`PROXYTOOL_SOCKET=/run/proxytool/server.sock`（`RuntimeDirectory=proxytool`，socket `0660 proxytool:proxytool-client`），`HOME=/var/lib/proxytool`。
- 托管模式由 `/etc/proxytool/managed` 标记（内容为服务用户名）或 `PROXYTOOL_MANAGED=1` 确定；`PROXYTOOL_MANAGED=0` 可强制普通模式（隔离测试用）：CLI 不会自动 spawn 第二个 server，socket 不可用时直接报错提示 `systemctl status proxytool-server.service`；`proxytool serve` 后台模式被拒绝；存在标记时 `serve --foreground` 还校验当前有效 UID 必须是标记用户。迁移前用 `systemctl show` 校验旧单元 `LoadState/ActiveState/UnitFileState/MainPID`，查询失败或处于过渡状态直接拒绝迁移；停服后校验 subs.json 与预检快照字节一致，否则中止并回滚；`--prepare --rollback` 等互斥模式被拒绝；迁移状态 JSON 损坏时拒绝读写。
- 数据统一经 RPC：`sub list`、`list`、`status` 走 `state.get`（**剥离节点凭证**），`export` 走 `export.get` 显式返回节点凭证；`settings.get` 返回运行配置；`job.log` 只接受已登记 `job_id`，单次返回上限 1MB 且对越界 offset 安全收敛。CLI 不再直读 SQLite/subs.json/job.log。托管模式下 `--subs` 只允许规范化后仍位于 `/var/lib/proxytool/config` 的普通路径。
- `myip` 保留 CLI 本地网络请求语义（反映调用者当前网络视角，TUN 开启时为实际出口）；仅配置 `ip_api_url` 通过 RPC 读取。
- 阶段二验收通过前不启动 TUN；TUN 安装使用 `sudo scripts/install-tun.sh --proxytool-user proxytool`。

## agy 代理与登录诊断

先使用进程级代理，无需修改系统路由。在仓库根目录执行以下命令。

```bash
scripts/agy-proxy.sh                        # 本次会话及子进程，默认端口为 11808（可用 PROXYTOOL_PORT 覆盖）
scripts/agy-probe.py                     # 交互式登录，默认上游 11808
scripts/agy-probe.py --port 10808         # 指定其他上游端口
scripts/agy-probe.py --session            # 从 agy 交互主界面登录，继续跟踪该会话
```

两个脚本都使用 `agy --no-server`，避免复用启动时没有代理变量的共享服务。登录探针默认使用 `login --no-browser`，按提示在本机浏览器登录，授权码只输入 agy 终端。可选 `--browser` 让 agy 打开浏览器，或 `--status` 仅检查状态。

探针在回环地址临时监听，仅转发 HTTP CONNECT。按次写入 `target/agy-probe/*.log`，权限 0600，记录时间、目标主机与端口、上游 CONNECT 状态、双向字节数、进程退出码。可用时通过 strace 跟踪 agy 进程树的 `connect/sendto/sendmsg/sendmmsg`，捕获不读 proxy 变量的子进程直连（TCP 与 UDP）及其他连接地址；若已有其他 agy 进程在运行会记录警告。系统禁止 ptrace 时使用 `--no-trace`。其他连接可能是本地通信、DNS 或直连尝试，EINPROGRESS 只表示非阻塞建连中。日志不保存终端内容、完整 URL、请求头或正文。独立浏览器不在默认观察范围内，CONNECT 200 只能证明隧道已建立，无法说明 OAuth 请求是否成功。

## TUN 透明代理（可选）

`systemd/proxytool-tun.service` 是独立的 systemd system 服务：专用用户 `proxytool-tun`，**仅由 systemd 授予 `CAP_NET_ADMIN`**，二进制（`/usr/local/libexec/proxytool/sing-box-tun`，无文件 capability）与配置（`/etc/proxytool/tun.json`）均为 root 属主。命中代理规则的流量转到本机 `127.0.0.1:10808` 的 mixed 入站。

### 防环模型：专用 UID 排除（不使用 SO_MARK）

业务 sing-box、测速临时 sing-box、Rust reqwest 订阅请求、git/ssh 子进程都运行在 **proxytool 专用 UID** 下；TUN 配置通过 `exclude_uid` 排除该 UID，使 proxytool 整个控制平面流量绕过 TUN，而普通登录用户的应用仍被 TUN 接管。这样：

- 不需要给业务进程任何 capability；
- 不需要给业务配置注入 `default_mark`，也不需要额外 `sing-box-mark` 二进制/ACL/drop-in；
- 当前节点故障/10808 不可用时，proxytool 的测速、订阅刷新（Rust/git）仍能直连工作。

容器实测（sing-box 1.14 + auto_redirect + `exclude_uid: [1234]`）：排除 UID 的 TCP/UDP 与子进程均绕过 TUN（即使 10808 停止也成功直连）；普通 UID 被 TUN 接管；正常 UID 经 TUN → 10808（以排除 UID 运行的 upstream）→ 目标 TCP/UDP 均通。

**部署前提**：先完成上节 systemd 托管模式迁移（专用 UID `proxytool` 与独立数据目录），阶段二验收通过后再以 `sudo scripts/install-tun.sh --proxytool-user proxytool` 启用 TUN；不要用普通登录 UID 作为 `exclude_uid`（会连同普通应用一起绕过 TUN）。

### 安装与卸载

安装（需要 sudo 密码，要求 sing-box >= 1.14.0）：

```bash
sudo scripts/install-tun.sh --proxytool-user proxytool   # 解析专用 UID 写入 exclude_uid 并启动 TUN
sudo scripts/install-tun.sh --exclude-uid 1002           # 或直接指定 exclude_uid（可逗号分隔）
sudo scripts/install-tun.sh --proxytool-user proxytool --enable  # 同时 enable 开机自启
scripts/install-tun.sh --dry-run --exclude-uid 1002      # 仅预览配置并做 sing-box check
sudo scripts/install-tun.sh --uninstall                  # 停止并移除 TUN 服务与配置
```

- 安装失败自动回滚，不会留下半生效的 TUN 配置。
- 卸载先停止 TUN 恢复路由，再移除 unit 与 `/etc/proxytool/tun.json`；同时清理旧 SO_MARK 方案遗留的 `/usr/local/libexec/proxytool/sing-box-mark` 及旧二进制 capability。
- TUN 地址默认 `10.250.250.1/30`（避开常见 Docker `172.17/16` 等网段），安装前检测与本机已有接口地址冲突并报错。

### 按域名选择代理范围

当进程忽略代理变量时，可在 `/etc/proxytool/tun-exclude.txt` 中设置默认直连。先预览 agy 示例，确认后再安装。安装命令会替换现有规则文件并启动系统 TUN，已有自定义规则时先合并。

```bash
scripts/install-tun.sh --dry-run --proxytool-user proxytool --exclude-file systemd/tun-agy.txt
sudo scripts/install-tun.sh --proxytool-user proxytool --exclude-file systemd/tun-agy.txt
sudo systemctl stop proxytool-tun.service  # 停止接管
```

```text
default direct
proxy play.googleapis.com
proxy oauth2.googleapis.com
```

以上为最小示例。仓库中的 `systemd/tun-agy.txt` 还列出了本机实测的登录和更新域名。按探针结果增删。域名匹配覆盖自身及子域，直连例外优先。只有 `default direct` 时全部直连。省略该行会使用原有全局代理加排除规则，禁止混入 `proxy` 条目。

默认直连仍会让未排除的公网连接进入 TUN 嗅探，未命中规则的连接不使用上游代理。TUN 服务自身和 proxytool 控制进程的 UID 都会被排除，并启用 `auto_detect_interface`。显式连接本机代理的应用绕过 TUN 分流，若上游同时开启 `include_enabled`，还需满足上游规则。域名嗅探仅在能识别目标域名时生效，无法修复系统 DNS 解析失败。

运行 `bash scripts/test-tun.sh` 检查生成规则，`python3 scripts/test-tun-routing.py` 使用真实 sing-box 和回环 TCP 入站验证规则，另需在具备权限的环境中验收内核路由。

### 黑名单（TUN 下行排除）

默认已排除常见私网及特殊用途网段（`10/8`、`172.16/12`、`192.168/16`、`100.64/10`、`127/8`、链路本地、组播、IPv6 ULA/链路本地等），这些流量在路由层直接绕过 TUN，不影响局域网/Docker/本机服务。这不是 IANA 全部特殊地址的完整清单。

额外排除由 root 属主的 `/etc/proxytool/tun-exclude.txt` 管理（每行一条，`#` 注释；脚本校验 root 属主普通文件、非符号链接、非组/其他可写；`--exclude-file <p>` 会复制导入到该路径）。修改后重跑安装脚本生效：

- IP 或 CIDR（如 `203.0.113.10`、`198.51.100.0/24`）→ 写入 `route_exclude_address`，**完全不进 TUN**（内核路由层绕过）。
- 域名后缀（如 `corp.example`、`*.cn`，通配符 `*.` 会自动去掉）→ 写入 `route.rules`（`action: sniff` 后按 `domain_suffix` 匹配），命中走 `direct` 直连，**不经代理**。这是基于可识别 SNI/Host 的尽力匹配，不具备 CIDR 排除的确定性；HTTPS（TLS SNI）/HTTP 可识别，HTTP/3、ECH 等场景覆盖有限。
- 默认模板不启用 `*.cn`，仅提供注释示例；需要时手动追加：
  `echo '*.cn' | sudo tee -a /etc/proxytool/tun-exclude.txt` 后重跑脚本。
- 容器内已验证 HTTP Host 与 TLS SNI 嗅探命中 `direct` 规则、非匹配域名走代理（日志：`sniffed protocol: tls, domain: www.example.cn` → `domain_suffix=cn` → `route(direct)`；`www.example.com` → `proxy-to-proxytool`）。

### DNS 与路由说明

- DNS 使用 `dns_mode = disabled`：不改写系统解析器，不劫持 DNS，也不保证 DNS 查询全部经代理或解决污染。宿主机 systemd-resolved（uid 989，非排除 UID）的上游 DNS 均落在默认排除网段内（如 `192.168.1.1`、`192.168.0.1`、`100.100.100.100`、`fd7a:...`），因此本机 DNS 链路不会进入 TUN；若上游 DNS 改为公网地址则会按 TUN 路由处理，需要单独确认。
- 显式 SOCKS5（`--socks5-hostname`）由代理端解析域名；TUN 模式由应用使用系统 DNS 解析后接管连接。
- TUN 依赖 10808 端口的代理在线：业务代理停止/重启期间，已由 TUN 接管并需要代理的流量会失败（恢复后新请求自动恢复，无需重启 TUN）；停止 TUN 会恢复系统路由。
- 排障与验收：`systemctl status proxytool-tun`、`journalctl -u proxytool-tun -n 50`、`ip link show proxytool0`、`ip route show table 2022`、`sudo nft list ruleset`；检查仅 TUN 进程持有 capability：
  `for p in $(pgrep -x sing-box); do echo PID=$p $(sudo readlink /proc/$p/exe); sudo getpcaps $p; done`

## 依赖

- Rust 工具链（`cargo build`）
- `sing-box` 二进制（`probe` / `run` / `auto` / `test --mode realping|hybrid` 必需，`test --mode tcping` 不需要）：
  `https://github.com/SagerNet/sing-box/releases`，解压后放入 `PATH`（如 `~/.local/bin`），`sing-box version` 验证

## 构建

```bash
cargo build            # 调试版
cargo build --release  # 发布版（LTO）
cargo test             # 单测
```

## 配置订阅清单

默认 `~/.config/proxytool/subs.json`（可用全局 `--subs <path>` 覆盖），格式 `[{name?,url}]`，`name` 缺省按序号 `1,2...` 补齐：

```json
[{"name":"barry","url":"https://example.com/All_Configs_Sub.txt"}]
```

`url` 支持两种来源：

- HTTP(S)：直接 GET
- git（HTTP 被拦截、SSH 可用时）：`git+ssh://git@github.com/u/r.git#<ref>:<path>`，`ref` 留空表示默认分支（`#:/path`），如
  `git+ssh://git@github.com/barry-far/V2ray-Config.git#main:All_Configs_Sub.txt`

git 来源走本地缓存仓库（`git-cache`，只拉树与目标文件），需要本机 `git` 和可用的 SSH key。

注意：读清单不自动更新节点，必须显式 `sub update`（避免重复更新）。

## 数据文件

普通模式默认 `~/.local/share/proxytool/` 与 `~/.config/proxytool/`；systemd 托管模式为 `/var/lib/proxytool/data/` 与 `/var/lib/proxytool/config/`，RPC socket 为 `/run/proxytool/server.sock`。可用 `PROXYTOOL_CONFIG_DIR` / `PROXYTOOL_DATA_DIR` / `PROXYTOOL_SOCKET` 显式覆盖。

数据目录内容（托管模式整体位于 `/var/lib/proxytool/data/`）：

- `state.db`：主库（nodes/subs/running/meta）
- `server.sock`：server RPC 通道（普通模式在数据目录；托管模式在 `/run/proxytool/`，`serve --stop` 或退出时清理）
- `logs/serve.log`：server 自身日志（固定名，每次启动清空）
- `logs/job.log`：批量任务的日志，每次执行覆盖。启动和停止分别使用 `logs/run-<id>.log` 和 `logs/stop-<id>.log`
- `logs/singbox/singbox-<pid>-<seq>.json/.log`：生成的代理配置与日志（保留最新 20 组，`stop` 删配置留日志）
- `git-cache/<host>_<repo>`：git 订阅的本地缓存仓库（仅存树，文件按需拉取）

## 常用命令（端到端）

```bash
# 0. server（默认后台：写命令会自动拉起，也可显式启动）
proxytool serve              # 后台常驻（普通模式；托管模式会拒绝自动拉起）
proxytool serve --foreground # 前台调试（Ctrl+C 优雅退出：停看护/job/代理）
proxytool serve --stop       # 停止 server（含托管的所有代理与看护）

# 1. 订阅
proxytool sub list
proxytool sub update                 # 抓取全部；--name <订阅名> 只更新单个

# 2. 本机公网 IP（对照组，直连执行）
proxytool myip               # CLI 本地网络请求（TUN 开启时反映当前实际出口）

# 3. 快筛（tcping 全量）
proxytool test --mode tcping --concurrency 200 --timeout 3

# 4. 真实探测：小批量逐批，全量测完取最快（默认首页，可改 --probe-url）
proxytool probe --batch-size 15 --max-batches 60 --concurrency 5 --timeout 12
proxytool probe --filter "香港|HK" --batch-size 10 --max-batches 20  # 正则过滤 sub/协议/地址/凭证

# 5. 查看（list/status/export 经 RPC 读取，需要 server 运行）
proxytool list --alive-only          # --sort delay|speed|cc --json
proxytool status                     # server 状态 / 端口 / 看护标记

# 6. 启动代理（需 sing-box；单端口失败自动顺延 --retries，默认 3）
proxytool run --port 10808                                # 延迟最低的存活节点
proxytool run --port 18282 --filter "1.2.3.4"             # 精选节点
proxytool run --ports 10808,10809 --distinct-cc           # 多出口不同国家优先

# 7. 验证出口（与 myip 对比 IP 是否变化；入站为 mixed，同端口兼容 socks5h/http）
curl -x socks5h://127.0.0.1:10808 -m 15 -s https://api.ip.sb/geoip
curl -x http://127.0.0.1:10808 -m 15 -s https://api.ip.sb/geoip
curl -x socks5h://127.0.0.1:10808 -m 20 -s -o /dev/null -w "%{http_code} %{time_total}s\n" https://example.com/

# 8. 停止（联动停看护）
proxytool stop --port 10808
proxytool stop --all

# 9. 维护
proxytool prune --dedup-endpoint          # 端点去重整理（保留未测节点）
proxytool prune --invalid                 # 清理内网地址/端口 0 的畸形节点
proxytool prune --delay-threshold 0 --keep-top 500
proxytool export --alive-only --output alive.txt   # --format uri|json
proxytool switch --port 10808             # 热切换：改映射并重启 sing-box，自动实测基准网址；不通自动顺延（假活节点当场删除）
proxytool switch --all                    # 整体轮换全部端口（不做逐节点验证）
proxytool switch --port 10808 --no-restart # 仅改映射不重启不验证（需手动 run 生效）
proxytool switch --port 10808 --which prev # next/prev/random/index:N
proxytool ipinfo --concurrency 16         # 直连补查（仅参考；真实出口 IP 以 probe 为准）

# 10. 一键全流程（更新订阅 -> 测速 -> 去除失效 -> 流式探测 -> 上线 -> 常驻看护）
proxytool auto --port 18282               # 默认提交即返回（job 在 server 内后台跑）；--follow 实时回显
proxytool auto --follow --port 18282
proxytool auto --name barry --filter "香港|HK" --port 18282   # 只更新单个订阅并过滤节点
proxytool auto --skip-update --skip-test --port 18282        # 库里已有节点时跳过前面步骤
# 探测流式上线：有可用节点立刻起代理；后续测出快 10% 的节点立刻替换（replace_speed_ratio 可调）
# probe 全落空时回退 tcping 候选兜底顺延；常驻看护失活自动更换（watch_* 参数见 config.toml）
# 保活型节点（仅通保活、打不开首页）只降权沉底，绝不自动删除；run 单端口失败自动试下一个
# 注意：server 运行期间 state.db 的唯一写者是 server，请勿外部直改库
```

## 架构（B：C/S 单写者）

```
CLI（瘦客户端）                          server（serve 常驻，唯一写者）
  list/status/export/sub list/           ├─ db-writer 线程（rusqlite 串行）
  job.log/follow ──RPC(server.sock)───►  ├─ supervisor：launch/failover/replace（sing-box 子进程，process_group(0)）
  sub update/test/probe/auto/run/        ├─ watch 任务：周期实测，失活即换（按 meta 恢复）
  stop/switch/ipinfo ──RPC────────────►  └─ job 注册表：kind/log/结果（job.log RPC 增量读取）
  myip：配置经 RPC，网络请求本地执行
```

- 写命令（sub update/test/prune/probe/auto/run/stop/switch/ipinfo）→ job 提交 → CLI 跟踪对应任务日志 直到完成；CLI 被 Ctrl+C 掐掉只断回显，job 继续
- 批量任务之间互斥。启动和停止使用端口锁及独立日志，可与其他端口的任务并行。
- 读命令（list/status/export/sub list/任务日志）统一经 RPC 从 server 读取（server 是唯一数据所有者）；`myip` 仅配置经 RPC，网络请求仍在 CLI 本地执行
- server 崩溃/被杀：sing-box 因 `process_group(0)` 存活，下次启动 re-adopt（`running` 表按 pid 校验），看护按 `meta watch:<port>` 恢复。detached 模式下恢复靠下次写命令懒拉起、无进程监督；需要无人值守时应让 systemd 以 `Type=simple` 单元监督 `serve --foreground` 作为唯一所有者（`KillMode=process` 保证重启清理不误杀被 re-adopt 的 sing-box），不要与 detached 自动拉起混用
- 运维注意：优雅重启 server 单元（`systemctl --user restart proxytool-server`）会走 SIGTERM→teardown 杀 sing-box 并删运行行，新 server 无可收养，代理会一直停到同步 `restart proxytool.service`（触发单元）重新拉起为止；SIGKILL 崩溃路径不受影响、自动 re-adopt

## 节点字段（精简存储）

`[sub（订阅名）/ proto（协议）/ addr / port / cred（完整凭证 URI）] + [exit_ip（经该节点出口 IP）/ cc / delay_ms / speed_kbps / alive / last_test_at]`，不存别名。`filter` 正则匹配 `sub/协议/地址/凭证`。

## 说明

- `test --mode tcping` 只代表端口可连，不代表代理可用；以 `probe`（真实走代理探测）为准
- 免费订阅节点存活短、轮换快，`probe` 找不到可用时扩大 `--max-batches` 或先 `sub update` 刷新
- `status` 显示 `看护=server` 表示该端口有常驻看护；`switch` 的人为切换会与看护并存，看护只管"失活即换"，不干预人工选择
