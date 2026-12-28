use anyhow::{Result, anyhow};
use serde_json::Value;
use std::io::Write as IoWrite;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::rpc::{Req, Resp};
use crate::store;

async fn connect_ok() -> bool {
    UnixStream::connect(store::socket_path()).await.is_ok()
}

async fn try_call(cmd: &str, args: serde_json::Value) -> Result<Resp> {
    let stream = UnixStream::connect(store::socket_path())
        .await
        .map_err(|e| anyhow!("连接 server 失败: {e}"))?;
    let req = Req {
        v: 1,
        cmd: cmd.to_string(),
        args,
    };
    let mut line = serde_json::to_string(&req)?;
    line.push('\n');
    let (rd, mut wr) = stream.into_split();
    wr.write_all(line.as_bytes()).await?;
    wr.flush().await?;
    let mut reader = BufReader::new(rd);
    let mut buf = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        reader.read_line(&mut buf),
    )
    .await
    .map_err(|_| anyhow!("server 响应超时"))?
    .map_err(|e| anyhow!("读 server 响应失败: {e}"))?;
    serde_json::from_str::<Resp>(buf.trim()).map_err(|e| anyhow!("响应解析失败: {e}"))
}

/// 写命令入口：连不上 server 才自动后台拉起后重试一次
/// （响应超时说明 server 活着但忙，拉起新实例也无用，直接报错）
pub async fn call(cmd: &str, args: serde_json::Value) -> Result<Resp> {
    match try_call(cmd, args.clone()).await {
        Ok(r) => Ok(r),
        Err(e) => {
            if connect_ok().await {
                return Err(e);
            }
            ensure_server().await.map_err(|e2| {
                if store::managed_mode() {
                    anyhow!("{e2}（原始错误: {e}）")
                } else {
                    anyhow!("server 不可用且自动拉起失败: {e2}（原始错误: {e}）")
                }
            })?;
            try_call(cmd, args).await
        }
    }
}

/// 直连（不自动拉起）：server.stop 等管理命令用
pub async fn call_direct(cmd: &str, args: serde_json::Value) -> Result<Resp> {
    try_call(cmd, args).await
}

async fn ensure_server() -> Result<()> {
    if connect_ok().await {
        return Ok(());
    }
    let wait = server_wait_from_env(std::env::var(WAIT_SERVER_ENV).ok().as_deref());
    // systemd 托管模式（proxytool-server.service）：只等待，绝不自动拉起第二个 server
    if store::managed_mode() {
        if let Some(wait) = wait {
            let steps = (wait.as_millis() / 100).max(1);
            for _ in 0..steps {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                if connect_ok().await {
                    return Ok(());
                }
            }
        }
        return Err(anyhow!(
            "proxytool-server.service 不可用（systemd 托管模式不自动拉起）。请检查：systemctl status proxytool-server.service"
        ));
    }
    // 触发单元经环境变量要求本进程只等不拉，避免与 systemd 实例抢 socket 双所有者
    if let Some(wait) = wait {
        let steps = (wait.as_millis() / 100).max(1);
        for _ in 0..steps {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if connect_ok().await {
                return Ok(());
            }
        }
        return Err(anyhow!(
            "等待外部 server 就绪超时（{}s，环境变量 {WAIT_SERVER_ENV}）：请确认 proxytool-server.service 已启动",
            wait.as_secs()
        ));
    }
    // 与 serve 默认路径共用同一分叉逻辑（后台、独立进程组）
    crate::server::spawn_detached()?;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if connect_ok().await {
            return Ok(());
        }
    }
    Err(anyhow!("server 启动超时"))
}

/// 外部 server 等待窗口的环境变量名（秒）：systemd 触发单元设置，手动调用不设即走自动拉起
const WAIT_SERVER_ENV: &str = "PROXYTOOL_WAIT_SERVER_SECS";

/// 解析等待窗口：缺失/非法/非正数都视为未设置（回落自动拉起行为）
fn server_wait_from_env(raw: Option<&str>) -> Option<std::time::Duration> {
    let secs: u64 = raw?.trim().parse().ok()?;
    (secs > 0).then(|| std::time::Duration::from_secs(secs))
}

/// 通过 RPC 增量读取 job 日志并打印到 stdout；返回日志是否已到末尾（not more）
async fn drain_remote_log(job_id: u64, offset: &mut u64) -> Result<bool> {
    loop {
        let resp = try_call(
            "job.log",
            serde_json::json!({"job_id": job_id, "offset": *offset, "limit": 65536}),
        )
        .await?;
        if !resp.ok {
            return Err(anyhow!(
                resp.error.unwrap_or_else(|| "job 日志查询失败".into())
            ));
        }
        let data = resp.data.unwrap_or_default();
        let content = data.get("content").and_then(Value::as_str).unwrap_or("");
        let next = data
            .get("next_offset")
            .and_then(Value::as_u64)
            .unwrap_or(*offset);
        let more = data.get("more").and_then(Value::as_bool).unwrap_or(false);
        if !content.is_empty() {
            print!("{content}");
            std::io::stdout().flush().ok();
        }
        *offset = next;
        if !more {
            return Ok(true);
        }
    }
}

/// 提交 job：follow=true 时实时回显 job 日志直至完成（Ctrl+C 只退出回显，job 继续）
pub async fn run_job(kind: &str, args: serde_json::Value, follow: bool) -> Result<()> {
    let resp = call(kind, args).await?;
    if !resp.ok {
        return Err(anyhow!(
            resp.error.unwrap_or_else(|| "job 提交被拒绝".into())
        ));
    }
    let data = resp.data.ok_or_else(|| anyhow!("job 提交无数据"))?;
    let job_id = data
        .get("job_id")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("job_id 缺失"))?;
    let log: String = data
        .get("log")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if !follow {
        println!("已提交 job {kind}#{job_id} 日志={log}（后台执行，tail -f 跟踪）");
        return Ok(());
    }
    let mut off: u64 = 0;
    loop {
        if let Err(e) = drain_remote_log(job_id, &mut off).await {
            return Err(anyhow!("读取 job 日志失败（job {job_id}）: {e}"));
        }
        let status = match try_call("job.status", serde_json::json!({"job_id": job_id})).await {
            Ok(r) if r.ok => r.data.unwrap_or_default(),
            Ok(r) => {
                return Err(anyhow!(r.error.unwrap_or_else(|| "job 查询失败".into())));
            }
            Err(e) => {
                return Err(anyhow!("server 失联，job 可能仍在运行（日志 {log}）: {e}"));
            }
        };
        let running = status
            .get("running")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if !running {
            // 收尾再读一次，确保任务结束前最后一段日志不丢
            drain_remote_log(job_id, &mut off).await?;
            let ok = status.get("ok").and_then(Value::as_bool).unwrap_or(false);
            let err = status
                .get("error")
                .and_then(|v| v.as_str())
                .map(String::from);
            return match (ok, err) {
                (true, _) => Ok(()),
                (false, Some(e)) => Err(anyhow!(e)),
                (false, None) => Err(anyhow!("job 失败")),
            };
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

#[cfg(test)]
mod wait_env_tests {
    use super::*;

    #[test]
    fn test_server_wait_from_env() {
        assert_eq!(server_wait_from_env(None), None);
        assert_eq!(
            server_wait_from_env(Some("30")),
            Some(std::time::Duration::from_secs(30))
        );
        assert_eq!(server_wait_from_env(Some("0")), None);
        assert_eq!(server_wait_from_env(Some("abc")), None);
        assert_eq!(server_wait_from_env(Some("-5")), None);
        assert_eq!(server_wait_from_env(Some("")), None);
    }
}
