#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use proxytool_protocol::paths::cli_socket_path;
use proxytool_protocol::rpc::{HelloParams, HelloResp, OpStatus, RPC_VERSION, Req, Resp};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CALL_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct Client {
    socket: PathBuf,
}

impl Client {
    /// 按部署名构造客户端；只按约定拼 Socket，不读数据库、不自动拉起 Server。
    pub fn for_server(server: &str) -> Result<Self> {
        let socket = cli_socket_path(server).map_err(|e| anyhow!(e))?;
        Ok(Self { socket })
    }

    #[cfg(test)]
    pub fn with_socket(socket: PathBuf) -> Self {
        Self { socket }
    }

    #[cfg(test)]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    async fn connect(&self) -> Result<UnixStream> {
        tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&self.socket))
            .await
            .map_err(|_| anyhow!("连接 Server 超时：{}", self.socket.display()))?
            .map_err(|e| {
                anyhow!(
                    "连接 Server 失败（{}）：{e}；请确认该部署的 proxytool-server 正在运行",
                    self.socket.display()
                )
            })
    }

    async fn read_resp<R: tokio::io::AsyncRead + Unpin>(
        lines: &mut tokio::io::Lines<BufReader<R>>,
    ) -> Result<Resp> {
        let line = tokio::time::timeout(CALL_TIMEOUT, lines.next_line())
            .await
            .map_err(|_| anyhow!("等待 Server 响应超时"))??
            .ok_or_else(|| anyhow!("Server 关闭连接，未返回响应"))?;
        let resp: Resp = serde_json::from_str(line.trim())
            .map_err(|e| anyhow!("响应解析失败：{e}（原始响应：{}）", line.trim()))?;
        Ok(resp)
    }

    /// 建立连接后先握手校验版本，再发送实际命令；握手失败不发送实际命令。
    pub async fn call(&self, cmd: &str, args: Value) -> Result<Resp> {
        let stream = self.connect().await?;
        let (rd, mut wr) = stream.into_split();
        let mut lines = BufReader::new(rd).lines();

        let hello = Req {
            v: RPC_VERSION,
            cmd: "hello".into(),
            args: serde_json::to_value(HelloParams {
                protocol_version: RPC_VERSION,
            })?,
        };
        let mut line = serde_json::to_string(&hello)?;
        line.push('\n');
        wr.write_all(line.as_bytes()).await?;
        wr.flush().await?;
        let resp = Self::read_resp(&mut lines).await?;
        if resp.status != OpStatus::Applied {
            bail!(
                "RPC 版本握手被拒绝：{}",
                resp.error.unwrap_or_else(|| "未知错误".into())
            );
        }
        if resp.v != RPC_VERSION {
            bail!(
                "RPC 协议版本不兼容：客户端 v{}，服务端响应 v{}",
                RPC_VERSION,
                resp.v
            );
        }
        let hello_resp: HelloResp =
            serde_json::from_value(resp.data.ok_or_else(|| anyhow!("握手响应缺少数据"))?)
                .map_err(|e| anyhow!("握手响应解析失败：{e}"))?;
        if hello_resp.protocol_version != RPC_VERSION {
            bail!(
                "RPC 协议版本不兼容：客户端 v{}，服务端 v{}",
                RPC_VERSION,
                hello_resp.protocol_version
            );
        }

        let req = Req {
            v: RPC_VERSION,
            cmd: cmd.to_string(),
            args,
        };
        let mut line = serde_json::to_string(&req)?;
        line.push('\n');
        wr.write_all(line.as_bytes()).await?;
        wr.flush().await?;
        Self::read_resp(&mut lines).await
    }
}

fn pretty_or_empty(data: &Option<Value>) -> String {
    match data {
        Some(Value::Null) | None => "完成".to_string(),
        Some(v) => serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string()),
    }
}

/// 统一四态展示：Pending/Failed 必须明确包含“期望状态已提交”。
pub fn render_resp(resp: &Resp) -> (bool, String) {
    match resp.status {
        OpStatus::Applied => (true, pretty_or_empty(&resp.data)),
        OpStatus::Rejected => (
            false,
            format!(
                "请求被拒绝（期望状态未提交）：{}",
                resp.error.as_deref().unwrap_or("未知原因")
            ),
        ),
        OpStatus::Pending => {
            let msg = resp.error.as_deref().unwrap_or("对账进行中");
            (
                true,
                format!(
                    "期望状态已提交，对账进行中：{msg}\n{}",
                    pretty_or_empty(&resp.data)
                ),
            )
        }
        OpStatus::Failed => {
            let msg = resp.error.as_deref().unwrap_or("本次对账失败");
            (
                false,
                format!(
                    "期望状态已提交，但本次对账失败：{msg}\n{}",
                    pretty_or_empty(&resp.data)
                ),
            )
        }
    }
}

/// 跟踪后台 job 日志直至完成；失败 job 返回 Err。
pub async fn follow_job(client: &Client, job_id: u64) -> Result<()> {
    use std::io::Write as _;
    let mut offset = 0u64;
    loop {
        let log = client
            .call(
                "job.log",
                serde_json::json!({"job_id": job_id, "offset": offset, "limit": 65536}),
            )
            .await?;
        if log.status != OpStatus::Applied {
            bail!(
                "读取 job {job_id} 日志失败：{}",
                log.error.as_deref().unwrap_or("未知错误")
            );
        }
        let data = log.data.unwrap_or_default();
        let content = data.get("content").and_then(Value::as_str).unwrap_or("");
        if !content.is_empty() {
            print!("{content}");
            let _ = std::io::stdout().flush();
        }
        offset = data
            .get("next_offset")
            .and_then(Value::as_u64)
            .unwrap_or(offset);
        let status = client
            .call("job.status", serde_json::json!({"job_id": job_id}))
            .await?;
        if status.status != OpStatus::Applied {
            bail!(
                "查询 job {job_id} 状态失败：{}",
                status.error.as_deref().unwrap_or("未知错误")
            );
        }
        let st = status.data.unwrap_or_default();
        if !st.get("running").and_then(Value::as_bool).unwrap_or(false) {
            // 收尾读取最后一段，避免任务结束瞬间的最后日志丢失
            let log = client
                .call(
                    "job.log",
                    serde_json::json!({"job_id": job_id, "offset": offset, "limit": 65536}),
                )
                .await?;
            if log.status == OpStatus::Applied
                && let Some(content) = log
                    .data
                    .as_ref()
                    .and_then(|d| d.get("content"))
                    .and_then(Value::as_str)
                && !content.is_empty()
            {
                print!("{content}");
                let _ = std::io::stdout().flush();
            }
            let ok = st.get("ok").and_then(Value::as_bool).unwrap_or(false);
            if ok {
                return Ok(());
            }
            return Err(anyhow!(
                "{}",
                st.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("job 执行失败")
            ));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    fn temp_socket(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "proxytool-cli-{tag}-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[tokio::test]
    async fn handshake_then_command_roundtrip() {
        let path = temp_socket("ok");
        let listener = UnixListener::bind(&path).unwrap();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (rd, mut wr) = stream.into_split();
            let mut lines = BufReader::new(rd).lines();
            let hello: Req =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(hello.cmd, "hello");
            assert_eq!(hello.v, RPC_VERSION);
            let resp = serde_json::to_string(&Resp::ok(
                serde_json::to_value(HelloResp {
                    protocol_version: RPC_VERSION,
                    server_version: "0.2.0".into(),
                    deployment: "main".into(),
                })
                .unwrap(),
            ))
            .unwrap();
            wr.write_all(resp.as_bytes()).await.unwrap();
            wr.write_all(b"\n").await.unwrap();
            let req: Req =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(req.cmd, "status.get");
            assert_eq!(req.v, RPC_VERSION);
            let resp = serde_json::to_string(&Resp::ok(serde_json::json!({"ok": true}))).unwrap();
            wr.write_all(resp.as_bytes()).await.unwrap();
            wr.write_all(b"\n").await.unwrap();
        });
        let client = Client::with_socket(path.clone());
        let resp = client.call("status.get", Value::Null).await.unwrap();
        assert_eq!(resp.status, OpStatus::Applied);
        srv.await.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn handshake_rejection_stops_before_command() {
        let path = temp_socket("reject");
        let listener = UnixListener::bind(&path).unwrap();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (rd, mut wr) = stream.into_split();
            let mut lines = BufReader::new(rd).lines();
            let _ = lines.next_line().await.unwrap();
            let resp = serde_json::to_string(&Resp::rejected("协议版本不兼容")).unwrap();
            wr.write_all(resp.as_bytes()).await.unwrap();
            wr.write_all(b"\n").await.unwrap();
            let next = tokio::time::timeout(Duration::from_millis(200), lines.next_line()).await;
            assert!(
                matches!(next, Ok(Ok(None))),
                "握手被拒后客户端不应再发送命令"
            );
        });
        let client = Client::with_socket(path.clone());
        let err = client
            .call("proxy.enable", serde_json::json!({"name":"default"}))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("握手被拒绝"));
        srv.await.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pending_and_failed_always_show_committed_notice() {
        let pending = Resp::pending(Some(serde_json::json!({"x":1})), "对账进行中");
        let (ok, text) = render_resp(&pending);
        assert!(ok);
        assert!(text.contains("期望状态已提交"));
        let failed = Resp::failed(Some(serde_json::json!({"x":1})), "端口冲突");
        let (ok, text) = render_resp(&failed);
        assert!(!ok);
        assert!(text.contains("期望状态已提交"));
        let rejected = Resp::rejected("参数非法");
        let (ok, text) = render_resp(&rejected);
        assert!(!ok);
        assert!(text.contains("未提交"));
    }
}
