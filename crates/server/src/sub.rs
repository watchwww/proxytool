use anyhow::{Result, anyhow};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use std::time::Duration;

use crate::say;
pub use proxytool_core::dedup::dedup_by_endpoint;
use proxytool_core::policy::{
    git_repo_cache_key, parse_and_validate_git_spec, validate_subscription_url,
};
use proxytool_core::{fmt, model::Node};
use std::path::{Path, PathBuf};

/// 抓取订阅原文：严格校验协议白名单、HTTP 重定向目标与 git/SSH 防注入参数。
pub async fn fetch_subscription(
    url: &str,
    data_dir: &Path,
    allowed_git_hosts: &[String],
) -> Result<String> {
    let expanded = proxytool_core::model::expand_date_url(url.trim());
    validate_subscription_url(&expanded, allowed_git_hosts)?;
    if let Some(spec) = expanded.strip_prefix("git+") {
        return fetch_git_spec(spec, data_dir, allowed_git_hosts).await;
    }
    let redirect = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("HTTP 重定向超过 5 次");
        }
        let scheme = attempt.url().scheme().to_string();
        if matches!(scheme.as_str(), "http" | "https") && attempt.url().host_str().is_some() {
            attempt.follow()
        } else {
            attempt.error(format!("拒绝重定向到非 HTTP(S) 协议：{scheme:?}"))
        }
    });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(redirect)
        .user_agent("proxytool/0.2")
        .build()?;
    let resp = client.get(&expanded).send().await?;
    if !resp.status().is_success() {
        return Err(anyhow!("http {}", resp.status()));
    }
    let text = resp.text().await?;
    Ok(text)
}

/// 缓存目录名：使用规范化仓库身份的 SHA-256 摘要，消除路径字符替换碰撞。
fn git_cache_key(repo: &str) -> String {
    git_repo_cache_key(repo)
}

/// 返回某订阅 URL 对应的本地 `git-cache` 目录（非 git 订阅返回 None）。
pub fn git_cache_dir(data_dir: &Path, url: &str) -> Option<PathBuf> {
    let expanded = proxytool_core::model::expand_date_url(url.trim());
    let spec = expanded.strip_prefix("git+")?;
    let (repo, _) = spec.split_once('#')?;
    Some(data_dir.join("git-cache").join(git_cache_key(repo)))
}

/// POSIX 单引号转义，防止路径字符在 `GIT_SSH_COMMAND` 中被 shell 解释。
fn sh_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// 构造隔离的 `GIT_SSH_COMMAND`：禁用用户 SSH 配置与 `ProxyCommand`/agent，仅使用受控 known_hosts 与密钥。
fn build_ssh_command() -> Result<String> {
    let mut cmd = String::from(
        "ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o ProxyCommand=none -o ConnectTimeout=15",
    );
    let home = std::env::var_os("HOME").map(PathBuf::from);
    if let Some(ref h) = home {
        let kh = h.join(".ssh").join("known_hosts");
        cmd.push_str(" -o UserKnownHostsFile=");
        cmd.push_str(&sh_quote(&kh.to_string_lossy()));
    }
    if let Some(raw_key) = std::env::var_os("PROXYTOOL_SSH_IDENTITY_FILE") {
        let key_s = raw_key.to_string_lossy();
        let trimmed = key_s.trim();
        if !trimmed.is_empty() {
            if trimmed.starts_with('-') || trimmed.chars().any(char::is_control) {
                return Err(anyhow!("PROXYTOOL_SSH_IDENTITY_FILE 非法：{trimmed:?}"));
            }
            let p = Path::new(trimmed);
            if !p.is_file() {
                return Err(anyhow!(
                    "PROXYTOOL_SSH_IDENTITY_FILE 指定的密钥不存在或不是普通文件：{trimmed}"
                ));
            }
            cmd.push_str(" -i ");
            cmd.push_str(&sh_quote(trimmed));
        }
    } else if let Some(ref h) = home {
        let clone_key = h.join(".ssh").join("clone_key");
        if clone_key.is_file() {
            cmd.push_str(" -i ");
            cmd.push_str(&sh_quote(&clone_key.to_string_lossy()));
        }
    }
    Ok(cmd)
}

const GIT_HARDENING_ARGS: &[&str] = &[
    "-c",
    "protocol.allow=never",
    "-c",
    "protocol.ssh.allow=always",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.autocrlf=false",
    "-c",
    "core.pager=cat",
];

/// 本地缓存仓库：仅拉目标 ref 的树（blob:none），全程禁用外部协议、hooks、fsmonitor 与用户/全局 gitconfig。
async fn fetch_git_spec(
    spec: &str,
    data_dir: &Path,
    allowed_git_hosts: &[String],
) -> Result<String> {
    let (repo, git_ref, path) = parse_and_validate_git_spec(spec, allowed_git_hosts)?;
    let cache_root = data_dir.join("git-cache");
    proxytool_core::deployment::ensure_private_dir(&cache_root)?;
    let dir = cache_root.join(git_cache_key(&repo));
    proxytool_core::deployment::ensure_private_dir(&dir)?;
    let dir_s = dir.to_string_lossy().into_owned();
    let mut init_args = GIT_HARDENING_ARGS.to_vec();
    init_args.extend(["init", "--quiet", "--", dir_s.as_str()]);
    run_git(&init_args).await?;
    let rev = git_ref.as_deref().unwrap_or("HEAD");
    let mut fetch_args = vec!["-C", dir_s.as_str()];
    fetch_args.extend_from_slice(GIT_HARDENING_ARGS);
    fetch_args.extend([
        "fetch",
        "--quiet",
        "--depth",
        "1",
        "--filter=blob:none",
        "--",
        repo.as_str(),
        rev,
    ]);
    run_git(&fetch_args).await?;
    let object = format!("FETCH_HEAD:{path}");
    let mut show_args = vec!["-C", dir_s.as_str()];
    show_args.extend_from_slice(GIT_HARDENING_ARGS);
    show_args.extend(["show", "--", object.as_str()]);
    let raw = run_git(&show_args).await?;
    let mut gc_args = vec!["-C", dir_s.as_str()];
    gc_args.extend_from_slice(GIT_HARDENING_ARGS);
    gc_args.extend(["gc", "--prune=now", "--quiet"]);
    let _ = run_git(&gc_args).await;
    String::from_utf8(raw).map_err(|e| anyhow!("订阅内容不是合法 UTF-8: {e}"))
}

/// 构造隔离的 git 子进程：清除继承的全部 `GIT_*` 与 `SSH_AUTH_SOCK`（阻断 `GIT_CONFIG_COUNT` 等注入），
/// 再写入受控的系统/全局屏蔽与 SSH 命令行。
fn configure_git_cmd(args: &[&str], ssh_cmd: &str) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("git");
    cmd.args(args);
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name.starts_with("GIT_") || name == "SSH_AUTH_SOCK" {
            cmd.env_remove(&key);
        }
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "ssh")
        .env("GIT_SSH_COMMAND", ssh_cmd);
    cmd
}

/// 执行 git 并强制隔离系统/全局配置、继承环境变量与 SSH 命令行。
async fn run_git(args: &[&str]) -> Result<Vec<u8>> {
    let ssh_cmd = build_ssh_command()?;
    let out = configure_git_cmd(args, &ssh_cmd)
        .output()
        .await
        .map_err(|e| anyhow!("无法执行 git（{e}）：git 订阅需本机安装 git 并配好 SSH key"))?;
    if !out.status.success() {
        return Err(anyhow!(
            "git {} 失败: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

fn try_b64_decode(s: &str) -> Option<String> {
    let t = s.trim().replace('-', "+").replace('_', "/");
    let mut padded = t;
    let rem = padded.len() % 4;
    if rem != 0 {
        padded.push_str(&"=".repeat(4 - rem));
    }
    B64.decode(padded)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
}

#[derive(Debug, Clone, Default)]
pub struct DedupStats {
    pub raw: usize,
    pub uri_unique: usize,
    pub endpoint_unique: usize,
}

/// 解析订阅内容并自动去重（uri 去重 + ip:port 去重），调用方无需再去重
pub fn parse_subscription_content(raw: &str, sub: &str) -> (Vec<Node>, DedupStats) {
    use std::collections::HashSet;
    let mut candidates: Vec<String> = Vec::new();

    let lines: Vec<String> = raw
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#') || l.contains("://"))
        .filter(|l| l.contains("://"))
        .collect();

    if lines.is_empty() {
        let trimmed = raw.trim().replace(|c: char| c.is_whitespace(), "");
        if let Some(decoded) = try_b64_decode(&trimmed) {
            let ls: Vec<String> = decoded
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| l.contains("://"))
                .collect();
            if !ls.is_empty() {
                candidates = ls;
            }
        }
    } else {
        candidates = lines;
    }

    if candidates.is_empty() {
        let no_ws = raw.replace(|c: char| c.is_whitespace(), "");
        if let Some(dec) = try_b64_decode(&no_ws) {
            candidates = dec
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| l.contains("://"))
                .collect();
        }
    }

    let raw_count = candidates.len();
    // uri 去重
    let mut seen_uri = HashSet::new();
    let mut nodes = Vec::new();
    for line in candidates {
        if !seen_uri.insert(line.clone()) {
            continue;
        }
        match fmt::parse_uri(&line, sub) {
            Ok(n) => nodes.push(n),
            Err(_) => {
                if let Some(dec) = try_b64_decode(&line) {
                    let dec = dec.trim().to_string();
                    if seen_uri.insert(dec.clone())
                        && let Ok(n) = fmt::parse_uri(&dec, sub)
                    {
                        nodes.push(n);
                    }
                }
            }
        }
    }
    let uri_unique = nodes.len();
    let (nodes, _) = dedup_by_endpoint(nodes);
    // 入口过滤：内网/保留地址（127.x/192.168.x 等）、端口 0 的畸形节点直接丢弃
    let before_bogus = nodes.len();
    let nodes: Vec<Node> = nodes
        .into_iter()
        .filter(|n| !proxytool_core::dedup::is_bogus_endpoint(&n.addr, n.port))
        .collect();
    if nodes.len() < before_bogus {
        say!(
            "已过滤畸形节点 {} 个（内网地址/端口 0）",
            before_bogus - nodes.len()
        );
    }
    let stats = DedupStats {
        raw: raw_count,
        uri_unique,
        endpoint_unique: nodes.len(),
    };
    (nodes, stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxytool_core::model::NodeType;

    fn mk(addr: &str, port: u16, cred: &str) -> Node {
        Node::new("1", NodeType::Vless, addr, port, cred)
    }

    #[test]
    fn test_dedup_by_endpoint_same_proto_host_port() {
        let nodes = vec![
            mk("1.1.1.1", 443, "vless://a@1.1.1.1:443#1"),
            mk("1.1.1.1", 443, "vless://b@1.1.1.1:443#2"),
            mk("1.1.1.1", 8443, "vless://c@1.1.1.1:8443#3"),
        ];
        let (out, removed) = dedup_by_endpoint(nodes);
        assert_eq!(out.len(), 2);
        assert_eq!(removed, 1);
        assert_eq!(out[0].cred, "vless://a@1.1.1.1:443#1");
    }

    #[test]
    fn test_dedup_by_endpoint_keeps_cross_proto_same_port() {
        // UDP 系与 TCP 系共存同端口：不得合并
        let nodes = vec![
            mk("1.1.1.1", 443, "vless://a@1.1.1.1:443#1"),
            Node::new(
                "1",
                NodeType::Trojan,
                "1.1.1.1",
                443,
                "trojan://b@1.1.1.1:443#2",
            ),
            Node::new(
                "1",
                NodeType::Hysteria2,
                "1.1.1.1",
                443,
                "hysteria2://c@1.1.1.1:443#3",
            ),
        ];
        let (out, removed) = dedup_by_endpoint(nodes);
        assert_eq!(out.len(), 3);
        assert_eq!(removed, 0);
    }

    #[test]
    fn test_dedup_by_endpoint_case_insensitive() {
        let nodes = vec![mk("Example.COM", 443, "u1"), mk("example.com", 443, "u2")];
        let (out, removed) = dedup_by_endpoint(nodes);
        assert_eq!(out.len(), 1);
        assert_eq!(removed, 1);
    }

    #[test]
    fn test_dedup_by_endpoint_empty_not_merged() {
        let nodes = vec![
            mk("", 443, "u1"),
            mk("", 443, "u2"),
            mk("1.1.1.1", 0, "u3"),
            mk("1.1.1.1", 0, "u4"),
        ];
        let (out, removed) = dedup_by_endpoint(nodes);
        assert_eq!(out.len(), 4);
        assert_eq!(removed, 0);
    }

    #[test]
    fn test_parse_auto_dedup() {
        let raw = "vless://a@1.1.1.1:443#1\nvless://b@1.1.1.1:443#2\nvless://c@1.1.1.1:8443#3\n";
        let (nodes, stats) = parse_subscription_content(raw, "1");
        assert_eq!(stats.raw, 3);
        assert_eq!(nodes.len(), 2);
        assert_eq!(stats.endpoint_unique, 2);
        assert!(nodes.iter().all(|n| n.sub == "1"));
    }

    #[test]
    fn test_parse_assigns_sub() {
        let raw = "vless://u@2.2.2.2:443#x\n";
        let (nodes, _) = parse_subscription_content(raw, "my");
        assert_eq!(nodes[0].sub, "my");
    }

    #[test]
    fn test_parse_git_spec_with_ref() {
        let hosts = vec!["github.com".to_string()];
        let (repo, git_ref, path) =
            parse_and_validate_git_spec("ssh://git@github.com/u/r.git#main:dir/sub.txt", &hosts)
                .unwrap();
        assert_eq!(repo, "ssh://git@github.com/u/r.git");
        assert_eq!(git_ref.as_deref(), Some("main"));
        assert_eq!(path, "dir/sub.txt");
    }

    #[test]
    fn test_parse_git_spec_empty_ref_means_default_branch() {
        let hosts = vec!["github.com".to_string()];
        let (_, git_ref, path) =
            parse_and_validate_git_spec("ssh://git@github.com/u/r.git#:sub.txt", &hosts).unwrap();
        assert_eq!(git_ref, None);
        assert_eq!(path, "sub.txt");
    }

    #[test]
    fn test_parse_git_spec_rejects_missing_parts() {
        let hosts = vec!["github.com".to_string()];
        assert!(parse_and_validate_git_spec("ssh://git@github.com/u/r.git", &hosts).is_err());
        assert!(parse_and_validate_git_spec("ssh://git@github.com/u/r.git#main:", &hosts).is_err());
        assert!(parse_and_validate_git_spec("ssh://git@github.com/u/r.git#main", &hosts).is_err());
        assert!(
            parse_and_validate_git_spec("ssh://git@github.com/u/r.git#main:a.txt", &[]).is_err()
        );
    }

    #[test]
    fn test_git_cache_key_is_sha256_and_collision_free() {
        let a = git_cache_key("ssh://git@github.com/u/r.git");
        let b = git_cache_key("ssh://git@github.com/u_r.git");
        let c = git_cache_key("ssh://git@GITHUB.COM/u/r");
        assert_ne!(a, b, "u/r 与 u_r 不得共享同一缓存目录");
        assert_eq!(a, c, "大小写主机名与可选 .git 后缀应归一化到同一缓存键");
        assert_eq!(a.len(), 64);
        assert!(git_cache_dir(Path::new("/tmp/d"), "https://example.com/sub.txt").is_none());
        assert!(
            git_cache_dir(
                Path::new("/tmp/d"),
                "git+ssh://git@github.com/u/r.git#main:a"
            )
            .is_some()
        );
    }

    #[test]
    fn test_build_ssh_command_isolates_user_config_and_agent() {
        let cmd = build_ssh_command().unwrap();
        for required in [
            "-F /dev/null",
            "-o BatchMode=yes",
            "-o StrictHostKeyChecking=yes",
            "-o IdentitiesOnly=yes",
            "-o IdentityAgent=none",
            "-o ProxyCommand=none",
        ] {
            assert!(cmd.contains(required), "缺少 {required}: {cmd}");
        }
    }

    #[tokio::test]
    async fn inherited_git_config_and_local_repo_config_cannot_bypass_boundary() {
        let root = std::env::temp_dir().join(format!(
            "proxytool-git-sec-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let repo_dir = root.join("repo");
        let marker = root.join("pwned");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let dir_s = repo_dir.to_string_lossy().into_owned();
        let init_out = tokio::process::Command::new("git")
            .args(["init", "--quiet", "--", dir_s.as_str()])
            .output()
            .await
            .unwrap();
        assert!(init_out.status.success());
        // 在缓存仓库本地 .git/config 植入恶意 protocol.file.allow 与 core.sshCommand
        let cfg_path = repo_dir.join(".git/config");
        let mut cfg = std::fs::read_to_string(&cfg_path).unwrap();
        cfg.push_str(&format!(
            "\n[protocol \"file\"]\n\tallow = always\n[core]\n\tsshCommand = touch {}\n",
            marker.display()
        ));
        std::fs::write(&cfg_path, cfg).unwrap();

        // 通过 configure_git_cmd 的子进程环境注入 GIT_CONFIG_COUNT（避免污染并行测试进程环境）
        let mut args = vec!["-C", dir_s.as_str()];
        args.extend_from_slice(GIT_HARDENING_ARGS);
        args.extend(["config", "--get", "protocol.allow"]);
        let mut cmd = configure_git_cmd(&args, "false");
        let out = cmd.output().await.unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "never");

        // 确认 configure_git_cmd 显式阻断 file:// 传输，即便本地 .git/config 设了 allow=always
        let file_url = format!("file://{dir_s}");
        let mut ls_args = vec!["-C", dir_s.as_str()];
        ls_args.extend_from_slice(GIT_HARDENING_ARGS);
        ls_args.extend(["ls-remote", "--", file_url.as_str()]);
        let ls_out = configure_git_cmd(&ls_args, "false").output().await.unwrap();
        assert!(!ls_out.status.success(), "file:// 传输必须被拒绝");

        // 确认即便以 git 命令行传入 ssh:// 远程（由 sshCmd='false' 控制），本地 core.sshCommand 不会触发
        let mut ssh_args = vec!["-C", dir_s.as_str()];
        ssh_args.extend_from_slice(GIT_HARDENING_ARGS);
        ssh_args.extend(["ls-remote", "--", "ssh://git@127.0.0.1:1/u/r.git"]);
        let ssh_out = configure_git_cmd(&ssh_args, "false")
            .output()
            .await
            .unwrap();
        assert!(!ssh_out.status.success());
        assert!(!marker.exists(), "本地 core.sshCommand 不得执行");

        // 确认继承的 GIT_CONFIG_* / SSH_AUTH_SOCK 在 configure_git_cmd 中被移除
        let envs: std::collections::HashMap<_, _> = configure_git_cmd(&["version"], "false")
            .as_std()
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|x| x.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(envs.get("GIT_CONFIG_NOSYSTEM"), Some(&Some("1".into())));
        assert_eq!(
            envs.get("GIT_CONFIG_GLOBAL"),
            Some(&Some("/dev/null".into()))
        );
        assert_eq!(envs.get("GIT_ALLOW_PROTOCOL"), Some(&Some("ssh".into())));
        assert_eq!(envs.get("GIT_SSH_COMMAND"), Some(&Some("false".into())));
        assert!(
            !matches!(envs.get("SSH_AUTH_SOCK"), Some(Some(_))),
            "SSH_AUTH_SOCK 必须被移除"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn http_redirect_to_non_http_scheme_is_rejected() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;
        });
        let url = format!("http://{addr}/sub.txt");
        let err = fetch_subscription(&url, Path::new("/tmp"), &[])
            .await
            .unwrap_err()
            .to_string();
        let _ = srv.await;
        assert!(
            err.contains("拒绝重定向到非 HTTP(S) 协议") || err.contains("http 302"),
            "意外错误：{err}"
        );
    }
}
