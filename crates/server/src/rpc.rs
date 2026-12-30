use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use proxytool_protocol::rpc::{
    HelloParams, HelloResp, JobIdArgs, JobLogArgs, ProbeParams, PruneParams, RPC_VERSION, Req,
    Resp, SubUpdateParams, TestParams,
};

use crate::cmd;
use crate::ctx::Ctx;
use crate::{flow, probe};

fn parse<T: DeserializeOwned>(args: &Value) -> Result<T, Resp> {
    serde_json::from_value(args.clone()).map_err(|e| Resp::rejected(format!("参数解析失败：{e}")))
}

fn to_json<T: serde::Serialize>(value: &T) -> Resp {
    match serde_json::to_value(value) {
        Ok(v) => Resp::ok(v),
        Err(e) => Resp::rejected(format!("序列化失败：{e}")),
    }
}

/// 单连接处理：一行一个请求，一行一个响应；解析失败按 Rejected 返回，不中断连接。
pub async fn handle_conn(ctx: Arc<Ctx>, stream: UnixStream) {
    let (rd, mut wr) = stream.into_split();
    let mut lines = BufReader::new(rd).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let resp = match serde_json::from_str::<Req>(&line) {
            Ok(req) => dispatch(&ctx, &req).await,
            Err(e) => Resp::rejected(format!("请求解析失败：{e}")),
        };
        let mut out = serde_json::to_string(&resp).unwrap_or_else(|_| {
            r#"{"v":2,"status":"rejected","error":"响应序列化失败"}"#.to_string()
        });
        out.push('\n');
        if wr.write_all(out.as_bytes()).await.is_err() || wr.flush().await.is_err() {
            break;
        }
    }
}

async fn dispatch(ctx: &Arc<Ctx>, req: &Req) -> Resp {
    if req.cmd == "hello" {
        let p: HelloParams = match parse(&req.args) {
            Ok(p) => p,
            Err(r) => return r,
        };
        if req.v != RPC_VERSION || p.protocol_version != RPC_VERSION {
            return Resp::rejected(format!(
                "RPC 协议版本不兼容：客户端 v{}（握手 v{}），服务端 v{}；请使用与 Server 同版本构建的 CLI",
                req.v, p.protocol_version, RPC_VERSION
            ));
        }
        return to_json(&HelloResp {
            protocol_version: RPC_VERSION,
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            deployment: ctx.deployment.clone(),
        });
    }
    if req.v != RPC_VERSION {
        return Resp::rejected(format!(
            "RPC 协议版本不兼容：客户端 v{}，服务端 v{}；已拒绝，未执行任何状态变更",
            req.v, RPC_VERSION
        ));
    }
    let args = &req.args;
    match req.cmd.as_str() {
        "proxy.create" => match parse(args) {
            Ok(p) => cmd::proxy_create(ctx, p).await,
            Err(r) => r,
        },
        "proxy.enable" => match parse(args) {
            Ok(p) => cmd::proxy_enable(ctx, p).await,
            Err(r) => r,
        },
        "proxy.disable" => match parse(args) {
            Ok(p) => cmd::proxy_disable(ctx, p).await,
            Err(r) => r,
        },
        "proxy.delete" => match parse(args) {
            Ok(p) => cmd::proxy_delete(ctx, p).await,
            Err(r) => r,
        },
        "proxy.update" => match parse(args) {
            Ok(p) => cmd::proxy_update(ctx, p).await,
            Err(r) => r,
        },
        "proxy.restart" => match parse(args) {
            Ok(p) => cmd::proxy_restart(ctx, p).await,
            Err(r) => r,
        },
        "proxy.list" => cmd::proxy_list(ctx).await,
        "run" => match parse(args) {
            Ok(p) => cmd::run(ctx, p).await,
            Err(r) => r,
        },
        "stop" => match parse(args) {
            Ok(p) => cmd::stop(ctx, p).await,
            Err(r) => r,
        },
        "auto" => match parse(args) {
            Ok(p) => cmd::auto(ctx, p).await,
            Err(r) => r,
        },
        "switch" => match parse(args) {
            Ok(p) => cmd::switch(ctx, p).await,
            Err(r) => r,
        },
        "status.get" => cmd::status_get(ctx).await,
        "state.get" => match serde_json::to_value(cmd::state_view(ctx).await) {
            Ok(v) => Resp::ok(v),
            Err(e) => Resp::rejected(format!("状态序列化失败：{e}")),
        },
        "settings.get" => to_json(&ctx.settings().await),
        "settings.set" => match parse(args) {
            Ok(p) => cmd::settings_set(ctx, p).await,
            Err(r) => r,
        },
        "settings.reset" => match parse(args) {
            Ok(p) => cmd::settings_reset(ctx, p).await,
            Err(r) => r,
        },
        "export.get" => to_json(&ctx.snapshot().await.nodes),
        "sub.list" => cmd::sub_list(ctx).await,
        "sub.add" => match parse(args) {
            Ok(p) => cmd::sub_add(ctx, p).await,
            Err(r) => r,
        },
        "sub.remove" => match parse(args) {
            Ok(p) => cmd::sub_remove(ctx, p).await,
            Err(r) => r,
        },
        "sub.update" => {
            let p: SubUpdateParams = match parse(args) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let c = ctx.clone();
            let name = p.name;
            cmd::job_submit(ctx, "sub.update", async move {
                flow::sub_update(&c, name).await
            })
            .await
        }
        "test" => {
            let p: TestParams = match parse(args) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let c = ctx.clone();
            cmd::job_submit(ctx, "test", async move {
                flow::test(
                    &c,
                    &p.mode,
                    p.concurrency,
                    p.timeout,
                    p.with_ipinfo,
                    p.filter,
                    p.top,
                )
                .await
            })
            .await
        }
        "prune" => {
            let p: PruneParams = match parse(args) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let c = ctx.clone();
            cmd::job_submit(ctx, "prune", async move {
                flow::prune(
                    &c,
                    p.delay_threshold,
                    p.keep_top,
                    p.dedup_endpoint,
                    p.invalid,
                    p.drop_dead,
                )
                .await
            })
            .await
        }
        "probe" => {
            let p: ProbeParams = match parse(args) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let c = ctx.clone();
            cmd::job_submit(ctx, "probe", async move { probe::probe(&c, &p).await }).await
        }
        "ipinfo" => {
            let p: proxytool_protocol::rpc::IpinfoParams = match parse(args) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let c = ctx.clone();
            cmd::job_submit(ctx, "ipinfo", async move {
                flow::ipinfo(&c, p.concurrency).await
            })
            .await
        }
        "job.log" => {
            let a: JobLogArgs = match parse(args) {
                Ok(a) => a,
                Err(r) => return r,
            };
            cmd::read_job_log(ctx, a.job_id, a.offset, a.limit).await
        }
        "job.status" => {
            let a: JobIdArgs = match parse(args) {
                Ok(a) => a,
                Err(r) => return r,
            };
            cmd::job_status(ctx, a.job_id).await
        }
        other => Resp::rejected(format!("未知命令：{other}（协议 v{RPC_VERSION}）")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxytool_core::deployment::Paths;
    use proxytool_core::model::ProxyPolicy;
    use proxytool_core::policy::new_proxy_record;
    use proxytool_protocol::rpc::OpStatus;

    fn test_ctx(tag: &str) -> Arc<Ctx> {
        let root = std::env::temp_dir().join(format!(
            "proxytool-rpc-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let paths = Paths::under_root(&root, "main").unwrap();
        Ctx::open(paths).unwrap()
    }

    #[tokio::test]
    async fn version_mismatch_rejects_before_any_state_change() {
        let ctx = test_ctx("version");
        let req = Req {
            v: RPC_VERSION + 1,
            cmd: "proxy.create".into(),
            args: serde_json::json!({"name":"jp","port":12345}),
        };
        let resp = dispatch(&ctx, &req).await;
        assert_eq!(resp.status, OpStatus::Rejected);
        assert!(resp.error.unwrap_or_default().contains("版本不兼容"));
        assert!(ctx.snapshot().await.proxies.is_empty());

        let bad_hello = Req {
            v: RPC_VERSION + 1,
            cmd: "hello".into(),
            args: serde_json::json!({"protocol_version": RPC_VERSION + 1}),
        };
        let resp = dispatch(&ctx, &bad_hello).await;
        assert_eq!(resp.status, OpStatus::Rejected);
        let good = Req {
            v: RPC_VERSION,
            cmd: "hello".into(),
            args: serde_json::json!({"protocol_version": RPC_VERSION}),
        };
        let resp = dispatch(&ctx, &good).await;
        assert_eq!(resp.status, OpStatus::Applied);
    }

    #[tokio::test]
    async fn stop_on_persistent_proxy_rejected_with_disable_hint() {
        let ctx = test_ctx("stop");
        let rec = new_proxy_record(
            proxytool_core::policy::new_proxy_id(),
            "default".to_string(),
            10808,
            true,
            None,
            ProxyPolicy::default(),
            chrono::Utc::now(),
        )
        .unwrap();
        ctx.upsert_proxy(&rec).await.unwrap();
        let req = Req {
            v: RPC_VERSION,
            cmd: "stop".into(),
            args: serde_json::json!({"port":10808}),
        };
        let resp = dispatch(&ctx, &req).await;
        assert_eq!(resp.status, OpStatus::Rejected);
        let err = resp.error.unwrap_or_default();
        assert!(err.contains("proxy disable"), "提示应指向 disable：{err}");
    }
}
