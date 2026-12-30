use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Result, anyhow, bail};
use chrono::Utc;
use serde_json::{Value, json};

use proxytool_core::model::{
    ProxyKind, ProxyPolicy, ProxyRecord, ProxyView, RunningProxy, SettingsPatch,
};
use proxytool_core::policy::{
    SettingsDiff, apply_patch, ensure_port_available, new_proxy_id, new_proxy_record,
    validate_policy, validate_port, validate_proxy_name,
};
use proxytool_core::ready::socks5_greeting_addr;
use proxytool_core::select::{pick_next_node, validate_strategy, validate_switch_selector};
use proxytool_protocol::rpc::{
    AutoParams, ProxyCreateParams, ProxyNameParams, ProxyUpdateParams, RunParams,
    SettingsResetParams, StopParams, SubAddParams, SubRemoveParams, SwitchParams,
};

use crate::ctx::{Ctx, EphemeralProxy, RECONCILE_WAIT};
use crate::launch::{self, RowProbe};
use crate::reconcile::{self, ReconcileError, Target};
use crate::say;
use crate::{flow, probe, recovery, sub, tester, watch};

const SWITCH_MAX_TRIES: usize = 5;

fn rejected_err(e: impl std::fmt::Display) -> proxytool_protocol::Resp {
    proxytool_protocol::Resp::rejected(e.to_string())
}

/// 在 `slot.change` 锁内原子执行期望状态提交并自增代次，消除提交后、升代次前的并发窗口。
async fn commit_and_bump<F, Fut>(ctx: &Ctx, proxy_id: &str, commit: F) -> Result<u64>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let slot = ctx.slot(proxy_id).await;
    let _change = slot.change.lock().await;
    commit().await?;
    Ok(slot.generation.fetch_add(1, Ordering::SeqCst) + 1)
}

/// 仅自增代次（不修改期望状态，如 restart）；调用方通常持有 mutation_mu。
async fn bump_generation(ctx: &Ctx, proxy_id: &str) -> u64 {
    let slot = ctx.slot(proxy_id).await;
    let _change = slot.change.lock().await;
    slot.generation.fetch_add(1, Ordering::SeqCst) + 1
}

fn proxy_data(rec: &ProxyRecord) -> Value {
    json!({
        "proxy_id": rec.proxy_id,
        "name": rec.name,
        "port": rec.port,
        "enabled": rec.enabled,
        "node_id": rec.node_id,
        "policy": rec.policy,
    })
}

fn ephem_data(proxy_id: &str, port: u16, policy: &ProxyPolicy, node_id: &Option<String>) -> Value {
    json!({
        "proxy_id": proxy_id,
        "name": proxy_id,
        "port": port,
        "kind": "ephemeral",
        "enabled": true,
        "node_id": node_id,
        "policy": policy,
    })
}

async fn ensure_watch_if_enabled(ctx: &Arc<Ctx>, proxy_id: &str) {
    if let Some(t) = reconcile::load_target(ctx, proxy_id).await
        && t.enabled()
    {
        watch::start_watch(ctx, proxy_id).await;
    }
}

async fn finish_reconcile(
    ctx: &Arc<Ctx>,
    proxy_id: &str,
    generation: u64,
    force: bool,
    data: Value,
) -> proxytool_protocol::Resp {
    finish_reconcile_with_policy(
        ctx,
        proxy_id,
        generation,
        force,
        reconcile::UnknownPolicy::TolerateActive,
        data,
    )
    .await
}

/// 后台执行对账并等待 RECONCILE_WAIT：超时不取消任务，返回 Pending 表示后台继续收敛。
async fn finish_reconcile_with_policy(
    ctx: &Arc<Ctx>,
    proxy_id: &str,
    generation: u64,
    force: bool,
    unknown_policy: reconcile::UnknownPolicy,
    data: Value,
) -> proxytool_protocol::Resp {
    let c = ctx.clone();
    let pid = proxy_id.to_string();
    let mut handle = tokio::spawn(async move {
        reconcile::reconcile_proxy_with_policy(&c, &pid, generation, force, unknown_policy).await
    });
    match tokio::time::timeout(RECONCILE_WAIT, &mut handle).await {
        Err(_) => {
            drop(handle);
            ensure_watch_if_enabled(ctx, proxy_id).await;
            proxytool_protocol::Resp::pending(Some(data), "对账进行中，期望状态已提交")
        }
        Ok(joined) => match joined {
            Ok(Ok(())) => proxytool_protocol::Resp::applied(Some(data)),
            Ok(Err(e)) => {
                ensure_watch_if_enabled(ctx, proxy_id).await;
                proxytool_protocol::Resp::failed(Some(data), e.to_string())
            }
            Err(e) => {
                ensure_watch_if_enabled(ctx, proxy_id).await;
                proxytool_protocol::Resp::failed(Some(data), format!("对账任务异常：{e}"))
            }
        },
    }
}

async fn find_by_name(ctx: &Ctx, name: &str) -> Option<ProxyRecord> {
    ctx.state
        .read()
        .await
        .proxies
        .iter()
        .find(|p| p.name == name)
        .cloned()
}

async fn existing_reservations(ctx: &Ctx) -> Vec<(String, u16)> {
    let proxies: Vec<(String, u16)> = ctx
        .state
        .read()
        .await
        .proxies
        .iter()
        .map(|p| (format!("Proxy {}", p.name), p.port))
        .collect();
    let ex: Vec<(String, u16)> = ctx
        .ephemeral_list()
        .await
        .into_iter()
        .map(|e| (format!("临时 Proxy {}", e.proxy_id), e.port))
        .collect();
    proxies.into_iter().chain(ex).collect()
}

pub async fn proxy_create(ctx: &Arc<Ctx>, p: ProxyCreateParams) -> proxytool_protocol::Resp {
    let _m = ctx.mutation_mu.lock().await;
    if let Err(e) = validate_proxy_name(&p.name) {
        return rejected_err(format!("{e:#}"));
    }
    if let Err(e) = validate_port(p.port) {
        return rejected_err(format!("{e:#}"));
    }
    if let Err(e) = validate_policy(&p.policy) {
        return rejected_err(format!("{e:#}"));
    }
    if find_by_name(ctx, &p.name).await.is_some() {
        return rejected_err(format!("Proxy 名 {} 已存在", p.name));
    }
    let existing = existing_reservations(ctx).await;
    if let Err(e) = ensure_port_available(p.port, &existing) {
        return rejected_err(format!("{e:#}"));
    }
    let rec = match new_proxy_record(
        new_proxy_id(),
        p.name,
        p.port,
        p.enabled,
        None,
        p.policy,
        Utc::now(),
    ) {
        Ok(r) => r,
        Err(e) => return rejected_err(format!("{e:#}")),
    };
    let generation = match commit_and_bump(ctx, &rec.proxy_id, || ctx.upsert_proxy(&rec)).await {
        Ok(g) => g,
        Err(e) => return rejected_err(format!("提交期望状态失败，未写入：{e:#}")),
    };
    let data = proxy_data(&rec);
    drop(_m);
    if !rec.enabled {
        return proxytool_protocol::Resp::applied(Some(data));
    }
    finish_reconcile(ctx, &rec.proxy_id, generation, false, data).await
}

pub async fn proxy_enable(ctx: &Arc<Ctx>, p: ProxyNameParams) -> proxytool_protocol::Resp {
    let _m = ctx.mutation_mu.lock().await;
    let Some(mut rec) = find_by_name(ctx, &p.name).await else {
        return rejected_err(format!("Proxy {} 不存在", p.name));
    };
    let generation = match commit_and_bump(ctx, &rec.proxy_id, || {
        ctx.set_proxy_enabled(&rec.proxy_id, true)
    })
    .await
    {
        Ok(g) => g,
        Err(e) => return rejected_err(format!("提交期望状态失败，未写入：{e:#}")),
    };
    rec.enabled = true;
    rec.updated_at = Utc::now();
    let data = proxy_data(&rec);
    drop(_m);
    finish_reconcile(ctx, &rec.proxy_id, generation, false, data).await
}

pub async fn proxy_disable(ctx: &Arc<Ctx>, p: ProxyNameParams) -> proxytool_protocol::Resp {
    let _m = ctx.mutation_mu.lock().await;
    let Some(mut rec) = find_by_name(ctx, &p.name).await else {
        return rejected_err(format!("Proxy {} 不存在", p.name));
    };
    let generation = match commit_and_bump(ctx, &rec.proxy_id, || {
        ctx.set_proxy_enabled(&rec.proxy_id, false)
    })
    .await
    {
        Ok(g) => g,
        Err(e) => return rejected_err(format!("提交期望状态失败，未写入：{e:#}")),
    };
    rec.enabled = false;
    rec.updated_at = Utc::now();
    let data = proxy_data(&rec);
    drop(_m);
    finish_reconcile(ctx, &rec.proxy_id, generation, false, data).await
}

pub async fn proxy_delete(ctx: &Arc<Ctx>, p: ProxyNameParams) -> proxytool_protocol::Resp {
    let _m = ctx.mutation_mu.lock().await;
    let Some(rec) = find_by_name(ctx, &p.name).await else {
        return rejected_err(format!("Proxy {} 不存在", p.name));
    };
    let generation =
        match commit_and_bump(ctx, &rec.proxy_id, || ctx.delete_proxy(&rec.proxy_id)).await {
            Ok(g) => g,
            Err(e) => return rejected_err(format!("提交期望状态失败，未写入：{e:#}")),
        };
    ctx.clear_proxy_cooldowns(&rec.proxy_id).await;
    let mut data = proxy_data(&rec);
    if let Some(obj) = data.as_object_mut() {
        obj.insert("deleted".into(), json!(true));
    }
    drop(_m);
    finish_reconcile(ctx, &rec.proxy_id, generation, false, data).await
}

pub async fn proxy_update(ctx: &Arc<Ctx>, p: ProxyUpdateParams) -> proxytool_protocol::Resp {
    let _m = ctx.mutation_mu.lock().await;
    let Some(mut rec) = find_by_name(ctx, &p.name).await else {
        return rejected_err(format!("Proxy {} 不存在", p.name));
    };
    let old_countries = rec.policy.countries.clone();
    apply_patch(&mut rec.policy, &p.patch);
    if let Err(e) = validate_policy(&rec.policy) {
        return rejected_err(format!("{e:#}"));
    }
    let unknown_policy = if old_countries != rec.policy.countries {
        reconcile::UnknownPolicy::DenyUnverified
    } else {
        reconcile::UnknownPolicy::TolerateActive
    };
    rec.updated_at = Utc::now();
    let generation = match commit_and_bump(ctx, &rec.proxy_id, || ctx.upsert_proxy(&rec)).await {
        Ok(g) => g,
        Err(e) => return rejected_err(format!("提交期望状态失败，未写入：{e:#}")),
    };
    let data = proxy_data(&rec);
    drop(_m);
    finish_reconcile_with_policy(ctx, &rec.proxy_id, generation, false, unknown_policy, data).await
}

pub async fn proxy_restart(ctx: &Arc<Ctx>, p: ProxyNameParams) -> proxytool_protocol::Resp {
    let _m = ctx.mutation_mu.lock().await;
    let Some(rec) = find_by_name(ctx, &p.name).await else {
        return rejected_err(format!("Proxy {} 不存在", p.name));
    };
    if !rec.enabled {
        return rejected_err(format!(
            "Proxy {} 处于 disabled，无法 restart；请先 proxy enable {}",
            rec.name, rec.name
        ));
    }
    let generation = bump_generation(ctx, &rec.proxy_id).await;
    let data = proxy_data(&rec);
    drop(_m);
    finish_reconcile(ctx, &rec.proxy_id, generation, true, data).await
}

async fn observed_and_ready(
    ctx: &Ctx,
    running: Option<&RunningProxy>,
    listen_addr: &str,
) -> (String, bool) {
    let Some(row) = running else {
        return ("none".to_string(), false);
    };
    match launch::inspect_row(row, &ctx.deployment) {
        RowProbe::Dead => ("dead".to_string(), false),
        RowProbe::Unconfirmed(_) => ("unconfirmed".to_string(), false),
        RowProbe::Confirmed(_) => (
            "confirmed".to_string(),
            socks5_greeting_addr(listen_addr, row.port, 300).await,
        ),
    }
}

async fn build_views(ctx: &Ctx) -> Vec<ProxyView> {
    let st = ctx.snapshot().await;
    let settings = ctx.settings().await;
    let eph = ctx.ephemeral_list().await;
    let mut out = Vec::new();
    for p in &st.proxies {
        let running = st
            .running
            .iter()
            .find(|r| r.proxy_id == p.proxy_id)
            .cloned();
        let effective_policy = p.policy.resolve(&settings);
        let (observed, proxy_ready) =
            observed_and_ready(ctx, running.as_ref(), &effective_policy.listen_addr).await;
        out.push(ProxyView {
            proxy_id: p.proxy_id.clone(),
            name: p.name.clone(),
            port: p.port,
            kind: ProxyKind::Persistent,
            enabled: p.enabled,
            node_id: p.node_id.clone(),
            policy: p.policy.clone(),
            effective_policy,
            running,
            observed,
            proxy_ready,
            watch: ctx.watch_status_of(&p.proxy_id).await,
        });
    }
    for e in &eph {
        let running = st
            .running
            .iter()
            .find(|r| r.proxy_id == e.proxy_id)
            .cloned();
        let effective_policy = e.policy.resolve(&settings);
        let (observed, proxy_ready) =
            observed_and_ready(ctx, running.as_ref(), &effective_policy.listen_addr).await;
        out.push(ProxyView {
            proxy_id: e.proxy_id.clone(),
            name: e.proxy_id.clone(),
            port: e.port,
            kind: ProxyKind::Ephemeral,
            enabled: true,
            node_id: e.node_id.clone(),
            policy: e.policy.clone(),
            effective_policy,
            running,
            observed,
            proxy_ready,
            watch: ctx.watch_status_of(&e.proxy_id).await,
        });
    }
    out
}

pub async fn proxy_list(ctx: &Ctx) -> proxytool_protocol::Resp {
    match serde_json::to_value(build_views(ctx).await) {
        Ok(v) => proxytool_protocol::Resp::ok(v),
        Err(e) => proxytool_protocol::Resp::rejected(format!("序列化失败：{e}")),
    }
}

pub async fn status_get(ctx: &Ctx) -> proxytool_protocol::Resp {
    let st = ctx.snapshot().await;
    let views = build_views(ctx).await;
    let alive = st.nodes.iter().filter(|n| n.alive).count();
    let data = json!({
        "deployment": ctx.deployment,
        "server_pid": std::process::id(),
        "server_version": env!("CARGO_PKG_VERSION"),
        "nodes_total": st.nodes.len(),
        "nodes_alive": alive,
        "proxies": views,
    });
    proxytool_protocol::Resp::ok(data)
}

pub async fn run(ctx: &Arc<Ctx>, p: RunParams) -> proxytool_protocol::Resp {
    let _m = ctx.mutation_mu.lock().await;
    if let Err(e) = validate_port(p.port) {
        return rejected_err(format!("{e:#}"));
    }
    if let Err(e) = validate_strategy(&p.strategy) {
        return rejected_err(format!("{e:#}"));
    }
    if let Some(f) = &p.filter
        && let Err(e) = regex::Regex::new(f)
    {
        return rejected_err(format!("filter 正则非法：{e}"));
    }
    if let Some(u) = &p.verify_url
        && u.trim().is_empty()
    {
        return rejected_err("verify_url 不能为空");
    }
    let proxy_id = format!("ephemeral-{}", p.port);
    if ctx.ephemeral_get(&proxy_id).await.is_some() {
        return rejected_err(format!(
            "临时 Proxy {proxy_id} 已存在，请先 stop --port {} 或使用其他端口",
            p.port
        ));
    }
    let existing = existing_reservations(ctx).await;
    if let Err(e) = ensure_port_available(p.port, &existing) {
        return rejected_err(format!("{e:#}"));
    }
    let policy = ProxyPolicy {
        filter: p.filter.clone(),
        strategy: Some(p.strategy.clone()),
        verify_url: p.verify_url.clone(),
        ..ProxyPolicy::default()
    };
    if let Err(e) = validate_policy(&policy) {
        return rejected_err(format!("{e:#}"));
    }
    let generation = commit_and_bump(ctx, &proxy_id, || async {
        ctx.ephemeral_add(EphemeralProxy {
            proxy_id: proxy_id.clone(),
            port: p.port,
            policy: policy.clone(),
            node_id: None,
        })
        .await;
        Ok(())
    })
    .await
    .expect("内存登记临时 Proxy 不会失败");
    let data = ephem_data(&proxy_id, p.port, &policy, &None);
    drop(_m);
    finish_reconcile(ctx, &proxy_id, generation, false, data).await
}

pub async fn stop(ctx: &Arc<Ctx>, p: StopParams) -> proxytool_protocol::Resp {
    let _m = ctx.mutation_mu.lock().await;
    let eph = ctx.ephemeral_list().await;
    let st = ctx.snapshot().await;
    let target = if let Some(port) = p.port {
        if let Some(e) = eph.iter().find(|e| e.port == port) {
            e.clone()
        } else if let Some(pr) = st.proxies.iter().find(|x| x.port == port) {
            return rejected_err(format!(
                "端口 {port} 是持久 Proxy {}，请使用 proxytool proxy disable {}",
                pr.name, pr.name
            ));
        } else if let Some(row) = st.running.iter().find(|r| r.port == port) {
            if row.kind == ProxyKind::Persistent {
                let name = st
                    .proxies
                    .iter()
                    .find(|x| x.proxy_id == row.proxy_id)
                    .map_or(row.proxy_id.as_str(), |x| x.name.as_str());
                return rejected_err(format!(
                    "端口 {port} 是持久 Proxy {name}，请使用 proxytool proxy disable {name}"
                ));
            }
            return rejected_err(format!(
                "临时端口 {port} 已无期望状态，仅有运行态残留，请排查"
            ));
        } else {
            return rejected_err(format!("端口 {port} 没有对应的临时 Proxy"));
        }
    } else if eph.len() == 1 {
        eph[0].clone()
    } else if eph.len() > 1 {
        return rejected_err("存在多个临时 Proxy，请使用 --port 指定");
    } else if !st.proxies.is_empty() {
        let names: Vec<&str> = st
            .proxies
            .iter()
            .filter(|x| x.enabled)
            .map(|x| x.name.as_str())
            .collect();
        let hint = if names.is_empty() {
            "proxytool proxy disable <name>".to_string()
        } else {
            format!("proxytool proxy disable {}", names.join(" / "))
        };
        return rejected_err(format!("stop 只停止临时 Proxy；持久 Proxy 请使用 {hint}"));
    } else {
        return rejected_err("无临时 Proxy 可停止");
    };

    let proxy_id = target.proxy_id.clone();
    let port = target.port;
    let data = ephem_data(&proxy_id, port, &target.policy, &target.node_id);
    let generation = commit_and_bump(ctx, &proxy_id, || async {
        ctx.ephemeral_remove(&proxy_id).await;
        Ok(())
    })
    .await
    .expect("内存移除临时 Proxy 不会失败");
    ctx.clear_proxy_cooldowns(&proxy_id).await;
    drop(_m);
    finish_reconcile(ctx, &proxy_id, generation, false, data).await
}

pub async fn auto(ctx: &Arc<Ctx>, p: AutoParams) -> proxytool_protocol::Resp {
    let name = p.name.clone().unwrap_or_else(|| "default".to_string());
    let _m = ctx.mutation_mu.lock().await;
    if let Err(e) = validate_proxy_name(&name) {
        return rejected_err(format!("{e:#}"));
    }
    if let Err(e) = validate_port(p.port) {
        return rejected_err(format!("{e:#}"));
    }
    if let Some(f) = &p.filter
        && let Err(e) = regex::Regex::new(f)
    {
        return rejected_err(format!("filter 正则非法：{e}"));
    }
    let verify_override = p.verify_url.clone();
    if let Some(u) = &verify_override
        && let Err(e) = proxytool_core::policy::validate_http_url("verify_url", u)
    {
        return rejected_err(format!("{e:#}"));
    }
    if !p.skip_update && !ctx.has_subscriptions().await {
        return rejected_err(
            "尚未配置任何订阅（请先执行 proxytool sub add，或使用 --skip-update）",
        );
    }

    let existing = find_by_name(ctx, &name).await;
    let rec = if let Some(mut rec) = existing {
        if rec.port != p.port {
            return rejected_err(format!(
                "持久 Proxy {name} 已存在且端口为 {}，端口不可修改；请使用 --port {} 或删除重建",
                rec.port, rec.port
            ));
        }
        let existing_ports: Vec<(String, u16)> = ctx
            .state
            .read()
            .await
            .proxies
            .iter()
            .filter(|x| x.proxy_id != rec.proxy_id)
            .map(|x| (format!("Proxy {}", x.name), x.port))
            .chain(
                ctx.ephemeral_list()
                    .await
                    .into_iter()
                    .map(|e| (format!("临时 Proxy {}", e.proxy_id), e.port)),
            )
            .collect();
        if let Err(e) = ensure_port_available(rec.port, &existing_ports) {
            return rejected_err(format!("{e:#}"));
        }
        if let Some(f) = p.filter.clone() {
            rec.policy.filter = Some(f);
        }
        if let Some(u) = verify_override {
            rec.policy.verify_url = Some(u);
        }
        if let Some(c) = p.probe_concurrency {
            rec.policy.probe_concurrency = Some(c);
        }
        if let Some(b) = p.batch_size {
            rec.policy.probe_batch_size = Some(b);
        }
        if let Err(e) = validate_policy(&rec.policy) {
            return rejected_err(format!("{e:#}"));
        }
        rec.enabled = true;
        rec.updated_at = Utc::now();
        rec
    } else {
        let existing_ports = existing_reservations(ctx).await;
        if let Err(e) = ensure_port_available(p.port, &existing_ports) {
            return rejected_err(format!("{e:#}"));
        }
        let policy = ProxyPolicy {
            filter: p.filter.clone(),
            verify_url: verify_override,
            probe_concurrency: p.probe_concurrency,
            probe_batch_size: p.batch_size,
            ..ProxyPolicy::default()
        };
        if let Err(e) = validate_policy(&policy) {
            return rejected_err(format!("{e:#}"));
        }
        match new_proxy_record(
            new_proxy_id(),
            name.clone(),
            p.port,
            true,
            None,
            policy,
            Utc::now(),
        ) {
            Ok(r) => r,
            Err(e) => return rejected_err(format!("{e:#}")),
        }
    };
    let generation = match commit_and_bump(ctx, &rec.proxy_id, || ctx.upsert_proxy(&rec)).await {
        Ok(g) => g,
        Err(e) => return rejected_err(format!("提交期望状态失败，未写入：{e:#}")),
    };
    let summary = proxy_data(&rec);
    drop(_m);

    let proxy_id = rec.proxy_id.clone();
    let job_params = p;
    let job_id_ctx = proxy_id.clone();
    let c = ctx.clone();
    let fut = async move {
        let result = auto_flow(c.clone(), job_id_ctx.clone(), generation, job_params).await;
        if result.is_err() && generation_current(&c, &job_id_ctx, generation).await {
            watch::start_watch(&c, &job_id_ctx).await;
        }
        result
    };
    match crate::ctx::spawn_job(ctx.clone(), "auto", fut).await {
        Ok((job_id, log)) => {
            let mut data = summary;
            if let Some(obj) = data.as_object_mut() {
                obj.insert("job_id".into(), json!(job_id));
                obj.insert("log".into(), json!(log));
            }
            proxytool_protocol::Resp::pending(Some(data), "期望状态已提交，后台流程执行中")
        }
        Err(e) => {
            // 期望状态已提交为 enabled：即使批量 job 槽被占用，也必须启动兜底对账与看护收敛。
            let c = ctx.clone();
            let pid = proxy_id.clone();
            tokio::spawn(async move {
                if let Err(err) = reconcile::reconcile_proxy(&c, &pid, generation, false).await {
                    say!("auto 兜底对账失败（Proxy {pid}）：{err}");
                    ensure_watch_if_enabled(&c, &pid).await;
                }
            });
            proxytool_protocol::Resp::failed(
                Some(summary),
                format!("期望状态已提交，但后台流程启动失败，已登记兜底对账：{e:#}"),
            )
        }
    }
}

async fn generation_current(ctx: &Ctx, proxy_id: &str, generation: u64) -> bool {
    !ctx.is_shutting_down() && ctx.slot(proxy_id).await.generation() == generation
}

async fn auto_flow(ctx: Arc<Ctx>, proxy_id: String, generation: u64, p: AutoParams) -> Result<()> {
    if !generation_current(&ctx, &proxy_id, generation).await {
        say!("期望状态已更新，停止旧 auto 流程");
        return Ok(());
    }
    let settings = ctx.settings().await;
    if !p.skip_update {
        say!("== 更新订阅 ==");
        if let Err(e) = flow::sub_update(&ctx, None).await {
            if ctx.state.read().await.nodes.is_empty() && !settings.auto_recover {
                return Err(e);
            }
            say!("订阅更新失败，继续使用缓存：{e:#}");
        }
    }
    if !generation_current(&ctx, &proxy_id, generation).await {
        say!("期望状态已更新，停止旧 auto 流程");
        return Ok(());
    }
    if ctx.state.read().await.nodes.is_empty() {
        bail!("没有可用节点，请检查订阅");
    }
    let Some(record) = ctx
        .state
        .read()
        .await
        .proxies
        .iter()
        .find(|x| x.proxy_id == proxy_id)
        .cloned()
    else {
        say!("Proxy {proxy_id} 已被删除，停止 auto 流程");
        return Ok(());
    };
    if !record.enabled {
        say!("Proxy {proxy_id} 已禁用，停止 auto 流程");
        return Ok(());
    }
    let effective = record.policy.resolve(&ctx.settings().await);
    if !p.skip_test {
        say!("== 测速 tcping ==");
        flow::test(
            &ctx,
            "tcping",
            p.test_concurrency,
            p.test_timeout,
            false,
            effective.filter.clone(),
            1000,
        )
        .await?;
    }
    if !generation_current(&ctx, &proxy_id, generation).await {
        say!("期望状态已更新，停止旧 auto 流程");
        return Ok(());
    }
    if !p.skip_prune
        && let Some(k) = p.keep_top
    {
        say!("== 裁剪到前 {k} 名 ==");
        flow::prune(&ctx, 0, Some(k), false, false, false).await?;
    }
    if !generation_current(&ctx, &proxy_id, generation).await {
        say!("期望状态已更新，停止旧 auto 流程");
        return Ok(());
    }
    if p.skip_probe {
        say!("== 对账启动 Proxy ==");
        reconcile::reconcile_proxy(&ctx, &proxy_id, generation, false)
            .await
            .map_err(|e| anyhow!("{e}"))?;
    } else {
        say!("== 流式真实探测 ==");
        if let Err(e) = probe::streaming_probe_and_serve(&ctx, &proxy_id, generation, &p).await {
            say!("流式探测未上线任何节点（{e:#}），按共享健康兜底对账");
            if let Err(e2) = reconcile::reconcile_proxy(&ctx, &proxy_id, generation, false).await {
                return Err(anyhow!("流式探测失败：{e:#}；兜底启动失败：{e2}"));
            }
        }
    }
    if !generation_current(&ctx, &proxy_id, generation).await {
        say!("期望状态已更新，停止旧 auto 流程");
        return Ok(());
    }
    if ctx.running_of(&proxy_id).await.is_none() {
        reconcile::reconcile_proxy(&ctx, &proxy_id, generation, false)
            .await
            .map_err(|e| anyhow!("{e}"))?;
    }
    if ctx.running_of(&proxy_id).await.is_none() {
        bail!("Proxy 未能在 auto 流程结束后就绪");
    }
    say!("auto 流程完成，进入常驻看护");
    Ok(())
}

async fn set_node_if_current(
    ctx: &Arc<Ctx>,
    proxy_id: &str,
    generation: u64,
    node_id: Option<&str>,
) -> Result<bool> {
    let slot = ctx.slot(proxy_id).await;
    let _change = slot.change.lock().await;
    if slot.generation() != generation {
        return Ok(false);
    }
    let Some(t) = reconcile::load_target(ctx, proxy_id).await else {
        return Ok(false);
    };
    if !t.enabled() {
        return Ok(false);
    }
    match t {
        Target::Persistent(p) => ctx.set_proxy_node(&p.proxy_id, node_id).await?,
        Target::Ephemeral(e) => {
            if ctx.ephemeral_get(&e.proxy_id).await.is_none() {
                return Ok(false);
            }
            ctx.ephemeral_update_node(&e.proxy_id, node_id.map(ToString::to_string))
                .await;
        }
    }
    Ok(true)
}

async fn restore_previous(ctx: &Arc<Ctx>, proxy_id: &str, generation: u64, previous: &str) {
    match set_node_if_current(ctx, proxy_id, generation, Some(previous)).await {
        Ok(true) => {
            if let Err(e) = reconcile::reconcile_proxy(ctx, proxy_id, generation, false).await {
                say!("回退原节点 {previous} 对账失败：{e}");
            }
        }
        Ok(false) => {}
        Err(e) => say!("回退原节点 {previous} 写入失败：{e:#}"),
    }
}

pub async fn switch(ctx: &Arc<Ctx>, p: SwitchParams) -> proxytool_protocol::Resp {
    if let Err(e) = validate_switch_selector(&p.which) {
        return rejected_err(format!("{e:#}"));
    }
    let (proxy_id, previous, generation, effective, strict_verify, mut alive) = {
        let _m = ctx.mutation_mu.lock().await;
        let st = ctx.snapshot().await;
        let row = if let Some(port) = p.port {
            match st.running.iter().find(|r| r.port == port) {
                Some(r) => r.clone(),
                None => return rejected_err(format!("端口 {port} 不在运行中")),
            }
        } else {
            match st.running.len() {
                0 => return rejected_err("无运行中 Proxy，请先 proxy enable 或 run"),
                1 => st.running[0].clone(),
                _ => return rejected_err("存在多个运行中 Proxy，请使用 --port 指定"),
            }
        };
        let Some(target) = reconcile::load_target(ctx, &row.proxy_id).await else {
            return rejected_err(format!("运行态 Proxy {} 无对应期望状态", row.proxy_id));
        };
        if !target.enabled() {
            return rejected_err(format!("Proxy {} 未启用", row.proxy_id));
        }
        let settings = ctx.settings().await;
        let effective = target.policy().resolve(&settings);
        let strict_verify = target.policy().verify_url.is_some();
        let previous = target
            .node_id()
            .or_else(|| Some(row.node_id.clone()))
            .unwrap_or_default();
        if previous.is_empty() {
            return rejected_err(format!("Proxy {} 缺少当前节点，无法切换", row.proxy_id));
        }
        let empty = std::collections::HashSet::new();
        let alive = recovery::ordered_candidates(&st.nodes, &effective, &empty, None);
        if alive.is_empty() {
            return rejected_err("策略过滤后无存活节点");
        }
        // 在确认存在可用候选后再递增代次，避免无候选拒绝却打断现有对账任务。
        let generation = bump_generation(ctx, &row.proxy_id).await;
        (
            row.proxy_id,
            previous,
            generation,
            effective,
            strict_verify,
            alive,
        )
    };

    let settings = ctx.settings().await;
    if p.no_restart {
        let next = pick_next_node(&p.which, &alive, &previous);
        match set_node_if_current(ctx, &proxy_id, generation, Some(&next.id)).await {
            Ok(true) => {
                return proxytool_protocol::Resp::ok(json!({
                    "proxy_id": proxy_id,
                    "node_id": next.id,
                    "sub": next.sub,
                    "addr": next.addr,
                    "port": next.port,
                    "no_restart": true,
                }));
            }
            Ok(false) => return rejected_err("Proxy 期望状态已更新，切换中止"),
            Err(e) => return rejected_err(format!("写入节点映射失败：{e:#}")),
        }
    }

    let local = ctx.local_public_ip().await;
    let ttl = recovery::cooldown_ttl(&settings);
    let mut last_error: Option<String> = None;
    for attempt in 1..=SWITCH_MAX_TRIES {
        if !generation_current(ctx, &proxy_id, generation).await {
            return rejected_err("Proxy 期望状态已更新，切换中止");
        }
        if alive.is_empty() {
            break;
        }
        let next = pick_next_node(&p.which, &alive, &previous);
        alive.retain(|n| n.id != next.id);
        if next.id == previous {
            continue;
        }
        say!(
            "[{attempt}/{SWITCH_MAX_TRIES}] 验收候选并切换 Proxy {proxy_id} -> [{}] {}:{}",
            next.sub,
            next.addr,
            next.port
        );
        // 先在临时 Probe 实例上验收，避免试错中断现役服务或写入未验证期望节点。
        let outcome = tester::verify_candidate_isolated(
            &next,
            &effective.verify_url,
            &settings.ip_api_url,
            local.as_deref(),
            effective.verify_timeout_secs.max(1),
            &ctx.paths.singbox_dir(),
        )
        .await;
        if !recovery::acceptance_passed(outcome.health, strict_verify) {
            say!(
                "候选 {} 未通过 Proxy 验收（{:?}），写入内存冷却排除",
                next.id,
                outcome.health
            );
            ctx.mark_candidate_cooldown(&proxy_id, &next.id, ttl).await;
            last_error = Some(format!(
                "候选 {} 未通过 Proxy 验收（{:?}）",
                next.id, outcome.health
            ));
            continue;
        }
        if !generation_current(ctx, &proxy_id, generation).await {
            return rejected_err("Proxy 期望状态已更新，切换中止");
        }
        match set_node_if_current(ctx, &proxy_id, generation, Some(&next.id)).await {
            Ok(true) => {}
            Ok(false) => return rejected_err("Proxy 期望状态已更新，切换中止"),
            Err(e) => return rejected_err(format!("写入节点映射失败：{e:#}")),
        }
        match reconcile::reconcile_proxy(ctx, &proxy_id, generation, true).await {
            Ok(()) => {
                let port = ctx.running_of(&proxy_id).await.map_or(0, |r| r.port);
                return proxytool_protocol::Resp::applied(Some(json!({
                    "proxy_id": proxy_id,
                    "node_id": next.id,
                    "sub": next.sub,
                    "addr": next.addr,
                    "port": port,
                })));
            }
            Err(ReconcileError::Conflict(msg)) => {
                restore_previous(ctx, &proxy_id, generation, &previous).await;
                last_error = Some(msg);
                break;
            }
            Err(e) => {
                let msg = format!("{e}");
                say!("候选 {} 切换对账失败：{msg}", next.id);
                last_error = Some(msg);
                if !generation_current(ctx, &proxy_id, generation).await {
                    return rejected_err("Proxy 期望状态已更新，切换中止");
                }
                restore_previous(ctx, &proxy_id, generation, &previous).await;
            }
        }
    }
    proxytool_protocol::Resp::failed(
        Some(json!({"proxy_id": proxy_id, "node_id": previous})),
        format!(
            "未找到通过质量验证的替换节点，保留原节点 {previous}{}",
            last_error
                .as_deref()
                .map(|e| format!("（{e}）"))
                .unwrap_or_default()
        ),
    )
}

async fn apply_settings_effects(ctx: &Arc<Ctx>, diff: &SettingsDiff) -> Vec<String> {
    let mut reconciled = Vec::new();
    let st = ctx.snapshot().await;
    let eph = ctx.ephemeral_list().await;

    let mut targets_to_reconcile: Vec<String> = Vec::new();
    let mut targets_to_wake: Vec<String> = Vec::new();

    for p in &st.proxies {
        if !p.enabled {
            continue;
        }
        let need_reconcile = diff.reconcile_include
            || (diff.reconcile_listen && p.policy.listen_addr.is_none())
            || (diff.reconcile_countries && p.policy.countries.is_none());
        if need_reconcile {
            targets_to_reconcile.push(p.proxy_id.clone());
        } else if diff.wake_watch || diff.invalidate_measure || diff.invalidate_ip {
            targets_to_wake.push(p.proxy_id.clone());
        }
    }
    for e in &eph {
        let need_reconcile = diff.reconcile_include
            || (diff.reconcile_listen && e.policy.listen_addr.is_none())
            || (diff.reconcile_countries && e.policy.countries.is_none());
        if need_reconcile {
            targets_to_reconcile.push(e.proxy_id.clone());
        } else if diff.wake_watch || diff.invalidate_measure || diff.invalidate_ip {
            targets_to_wake.push(e.proxy_id.clone());
        }
    }

    let auto_recover = ctx.settings().await.auto_recover;
    let unknown_policy = if diff.reconcile_countries {
        reconcile::UnknownPolicy::DenyUnverified
    } else {
        reconcile::UnknownPolicy::TolerateActive
    };
    for pid in targets_to_wake {
        // auto_recover 从 false 切回 true 时，此前退出的看护任务需幂等重新登记（F204）
        if auto_recover {
            watch::start_watch(ctx, &pid).await;
        }
        if diff.invalidate_measure || diff.invalidate_ip {
            watch::request_recheck(ctx, &pid).await;
        } else {
            watch::wake_watch(ctx, &pid).await;
        }
    }
    for pid in targets_to_reconcile {
        let generation = bump_generation(ctx, &pid).await;
        reconciled.push(pid.clone());
        let c = ctx.clone();
        tokio::spawn(async move {
            if let Err(e) =
                reconcile::reconcile_proxy_with_policy(&c, &pid, generation, false, unknown_policy)
                    .await
            {
                say!("设置变更后对账 Proxy {pid} 失败：{e}");
                ensure_watch_if_enabled(&c, &pid).await;
            }
        });
    }
    reconciled
}

pub async fn settings_set(ctx: &Arc<Ctx>, patch: SettingsPatch) -> proxytool_protocol::Resp {
    let _m = ctx.mutation_mu.lock().await;
    let (settings, diff) = match ctx.update_settings(&patch).await {
        Ok(res) => res,
        Err(e) => return rejected_err(format!("配置校验失败，未写入：{e:#}")),
    };
    let reconciled = apply_settings_effects(ctx, &diff).await;
    proxytool_protocol::Resp::applied(Some(json!({
        "settings": settings,
        "invalidated_measure": diff.invalidate_measure,
        "invalidated_ip": diff.invalidate_ip,
        "reconciled_proxies": reconciled,
    })))
}

pub async fn settings_reset(ctx: &Arc<Ctx>, p: SettingsResetParams) -> proxytool_protocol::Resp {
    let _m = ctx.mutation_mu.lock().await;
    let (settings, diff) = match ctx.reset_settings(&p.fields).await {
        Ok(res) => res,
        Err(e) => return rejected_err(format!("配置重置失败，未写入：{e:#}")),
    };
    let reconciled = apply_settings_effects(ctx, &diff).await;
    proxytool_protocol::Resp::applied(Some(json!({
        "settings": settings,
        "invalidated_measure": diff.invalidate_measure,
        "invalidated_ip": diff.invalidate_ip,
        "reconciled_proxies": reconciled,
    })))
}

pub async fn state_view(ctx: &Ctx) -> Value {
    let mut st = ctx.snapshot().await;
    for n in &mut st.nodes {
        n.cred.clear();
    }
    serde_json::to_value(st).unwrap_or(Value::Null)
}

pub async fn sub_list(ctx: &Ctx) -> proxytool_protocol::Resp {
    let st = ctx.snapshot().await;
    let list: Vec<Value> = st
        .subs
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "url": s.url,
                "updated_at": s.updated_at,
                "created_at": s.created_at,
            })
        })
        .collect();
    proxytool_protocol::Resp::ok(Value::Array(list))
}

pub async fn sub_add(ctx: &Arc<Ctx>, p: SubAddParams) -> proxytool_protocol::Resp {
    let _m = ctx.mutation_mu.lock().await;
    match ctx.upsert_subscription(&p.name, &p.url).await {
        Ok((rec, existed)) => proxytool_protocol::Resp::applied(Some(json!({
            "name": rec.name,
            "url": rec.url,
            "updated": existed,
            "created_at": rec.created_at,
        }))),
        Err(e) => rejected_err(format!("{e:#}")),
    }
}

/// 删除订阅及仅属于该订阅的节点；事务提交后回收不再被任何订阅引用的 git-cache，
/// 并触发对使用已删节点或显式引用该订阅的 Proxy 的重新对账（显式订阅引用保留并报错）。
pub async fn sub_remove(ctx: &Arc<Ctx>, p: SubRemoveParams) -> proxytool_protocol::Resp {
    let _m = ctx.mutation_mu.lock().await;
    let (deleted_nodes, old_url) = match ctx.remove_subscription(&p.name).await {
        Ok(r) => r,
        Err(e) => return rejected_err(format!("{e:#}")),
    };
    let deleted_set: std::collections::HashSet<&str> =
        deleted_nodes.iter().map(String::as_str).collect();

    // 事务提交后再回收 git-cache；清理失败不影响订阅删除结果。
    let mut cache_cleaned = false;
    if let Some(url) = &old_url
        && let Some(dir) = sub::git_cache_dir(&ctx.paths.data_dir, url)
    {
        let still_used = ctx.state.read().await.subs.iter().any(|s| {
            sub::git_cache_dir(&ctx.paths.data_dir, &s.url).as_deref() == Some(dir.as_path())
        });
        if !still_used && dir.exists() {
            match std::fs::remove_dir_all(&dir) {
                Ok(()) => cache_cleaned = true,
                Err(e) => say!("回收 git-cache {} 失败（忽略）：{e}", dir.display()),
            }
        }
    }

    let st = ctx.snapshot().await;
    let mut invalidated_proxies = Vec::new();
    let mut affected_ids = Vec::new();
    for pr in &st.proxies {
        let explicit_ref = pr
            .policy
            .subscriptions
            .as_ref()
            .is_some_and(|subs| subs.iter().any(|s| s == &p.name));
        if explicit_ref {
            invalidated_proxies.push(pr.name.clone());
        }
        let running_node_deleted = st
            .running
            .iter()
            .find(|r| r.proxy_id == pr.proxy_id)
            .is_some_and(|r| deleted_set.contains(r.node_id.as_str()));
        let desired_node_deleted = pr
            .node_id
            .as_deref()
            .is_some_and(|id| deleted_set.contains(id));
        if pr.enabled && (explicit_ref || running_node_deleted || desired_node_deleted) {
            affected_ids.push(pr.proxy_id.clone());
        }
    }
    for e in ctx.ephemeral_list().await {
        let explicit_ref = e
            .policy
            .subscriptions
            .as_ref()
            .is_some_and(|subs| subs.iter().any(|s| s == &p.name));
        let running_node_deleted = st
            .running
            .iter()
            .find(|r| r.proxy_id == e.proxy_id)
            .is_some_and(|r| deleted_set.contains(r.node_id.as_str()));
        if explicit_ref || running_node_deleted {
            affected_ids.push(e.proxy_id.clone());
        }
    }
    for pid in &affected_ids {
        let generation = bump_generation(ctx, pid).await;
        let c = ctx.clone();
        let pid_c = pid.clone();
        tokio::spawn(async move {
            if let Err(err) = reconcile::reconcile_proxy(&c, &pid_c, generation, false).await {
                say!("订阅删除后对账 Proxy {pid_c}：{err}");
                ensure_watch_if_enabled(&c, &pid_c).await;
            }
        });
    }
    proxytool_protocol::Resp::applied(Some(json!({
        "removed": p.name,
        "deleted_nodes": deleted_nodes.len(),
        "cache_cleaned": cache_cleaned,
        "invalidated_proxies": invalidated_proxies,
        "reconciled_proxies": affected_ids,
    })))
}

pub async fn job_submit<F>(ctx: &Arc<Ctx>, kind: &str, fut: F) -> proxytool_protocol::Resp
where
    F: std::future::Future<Output = Result<()>> + Send + 'static,
{
    match crate::ctx::spawn_job(ctx.clone(), kind, fut).await {
        Ok((id, log)) => proxytool_protocol::Resp::applied(Some(json!({
            "job_id": id,
            "log": log,
        }))),
        Err(e) => rejected_err(format!("提交任务失败：{e:#}")),
    }
}

/// 读取 job 日志增量片段（路径仅来自 ctx.jobs 内部登记）。
pub async fn read_job_log(
    ctx: &Ctx,
    job_id: u64,
    offset: u64,
    limit: usize,
) -> proxytool_protocol::Resp {
    let (log, running) = {
        let jobs = ctx.jobs.lock().expect("jobs lock poisoned");
        match jobs.get(&job_id) {
            Some(j) => (j.log.clone(), j.running),
            None => return rejected_err(format!("job {job_id} 不存在")),
        }
    };
    let limit = if limit == 0 { 65536 } else { limit };
    match read_log_slice(&log, offset, limit) {
        Ok((content, next_offset, more)) => proxytool_protocol::Resp::ok(json!({
            "content": content,
            "next_offset": next_offset,
            "more": more,
            "finished": !running,
        })),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => proxytool_protocol::Resp::ok(json!({
            "content": "",
            "next_offset": offset,
            "more": false,
            "finished": !running,
        })),
        Err(e) => rejected_err(format!("读取 job 日志失败：{e}")),
    }
}

fn read_log_slice(path: &Path, offset: u64, limit: usize) -> std::io::Result<(String, u64, bool)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let start = offset.min(len);
    file.seek(SeekFrom::Start(start))?;
    let limit = limit.clamp(1, 1024 * 1024);
    let to_read = (len - start).min(limit as u64);
    let mut buf = vec![0u8; usize::try_from(to_read).unwrap_or(0)];
    file.read_exact(&mut buf)?;
    let next = start + to_read;
    Ok((String::from_utf8_lossy(&buf).into_owned(), next, next < len))
}

pub async fn job_status(ctx: &Ctx, job_id: u64) -> proxytool_protocol::Resp {
    let jobs = ctx.jobs.lock().expect("jobs lock poisoned");
    match jobs.get(&job_id) {
        Some(j) => proxytool_protocol::Resp::ok(json!({
            "running": j.running,
            "ok": j.ok,
            "error": j.error,
            "log": j.log,
        })),
        None => rejected_err(format!("job {job_id} 不存在")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxytool_core::deployment::Paths;

    fn test_ctx(tag: &str) -> Arc<Ctx> {
        let root = std::env::temp_dir().join(format!(
            "proxytool-cmd-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let paths = Paths::under_root(&root, "main").unwrap();
        Ctx::open_with_git_hosts(paths, vec!["github.com".into()]).unwrap()
    }

    #[tokio::test]
    async fn settings_set_rejects_invalid_patch_atomically() {
        let ctx = test_ctx("settings-bad");
        let before = ctx.settings().await;
        let resp = settings_set(
            &ctx,
            SettingsPatch {
                listen_addr: Some("0.0.0.0".into()),
                probe_timeout: Some(0),
                ..SettingsPatch::default()
            },
        )
        .await;
        assert_eq!(resp.status, proxytool_protocol::OpStatus::Rejected);
        assert_eq!(ctx.settings().await.listen_addr, before.listen_addr);
        assert_eq!(ctx.settings().await.probe_timeout, before.probe_timeout);
    }

    #[tokio::test]
    async fn settings_set_benign_change_reconciles_zero_proxies() {
        let ctx = test_ctx("settings-benign");
        let rec = new_proxy_record(
            new_proxy_id(),
            "default".into(),
            18082,
            true,
            None,
            ProxyPolicy::default(),
            Utc::now(),
        )
        .unwrap();
        ctx.upsert_proxy(&rec).await.unwrap();
        let resp = settings_set(
            &ctx,
            SettingsPatch {
                probe_concurrency: Some(9),
                probe_batch_size: Some(15),
                ..SettingsPatch::default()
            },
        )
        .await;
        assert_eq!(resp.status, proxytool_protocol::OpStatus::Applied);
        let reconciled = resp.data.unwrap()["reconciled_proxies"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(reconciled, 0, "无关设置变更不应触发 Proxy 重启/对账");
    }

    #[tokio::test]
    async fn sub_remove_keeps_explicit_proxy_ref_and_reports_invalidation() {
        let ctx = test_ctx("sub-rm-ref");
        let add = sub_add(
            &ctx,
            SubAddParams {
                name: "sub-a".into(),
                url: "https://example.com/a.txt".into(),
            },
        )
        .await;
        assert_eq!(add.status, proxytool_protocol::OpStatus::Applied);
        let rec = new_proxy_record(
            new_proxy_id(),
            "bound".into(),
            18083,
            false,
            None,
            ProxyPolicy {
                subscriptions: Some(vec!["sub-a".into()]),
                ..ProxyPolicy::default()
            },
            Utc::now(),
        )
        .unwrap();
        ctx.upsert_proxy(&rec).await.unwrap();
        let rm = sub_remove(
            &ctx,
            SubRemoveParams {
                name: "sub-a".into(),
            },
        )
        .await;
        assert_eq!(rm.status, proxytool_protocol::OpStatus::Applied);
        let data = rm.data.unwrap();
        assert_eq!(
            data["invalidated_proxies"],
            json!(["bound"]),
            "应显式报告引用失效的 Proxy"
        );
        // 不得自动退回“全部订阅”
        let back = ctx.snapshot().await.proxies.remove(0);
        assert_eq!(back.policy.subscriptions, Some(vec!["sub-a".into()]));
    }

    #[tokio::test]
    async fn settings_set_listen_addr_skips_overridden_proxy_and_reconciles_inheriting() {
        let ctx = test_ctx("settings-listen");
        let inherit = new_proxy_record(
            new_proxy_id(),
            "inherit".into(),
            18084,
            true,
            None,
            ProxyPolicy::default(),
            Utc::now(),
        )
        .unwrap();
        let pinned = new_proxy_record(
            new_proxy_id(),
            "pinned".into(),
            18085,
            true,
            None,
            ProxyPolicy {
                listen_addr: Some("127.0.0.1".into()),
                ..ProxyPolicy::default()
            },
            Utc::now(),
        )
        .unwrap();
        ctx.upsert_proxy(&inherit).await.unwrap();
        ctx.upsert_proxy(&pinned).await.unwrap();

        let resp = settings_set(
            &ctx,
            SettingsPatch {
                listen_addr: Some("0.0.0.0".into()),
                ..SettingsPatch::default()
            },
        )
        .await;
        assert_eq!(resp.status, proxytool_protocol::OpStatus::Applied);
        let reconciled = resp.data.unwrap()["reconciled_proxies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        assert_eq!(reconciled, vec![inherit.proxy_id]);
        assert!(!reconciled.contains(&pinned.proxy_id));
    }

    #[tokio::test]
    async fn sub_remove_deletes_active_exclusive_node_and_cleans_git_cache() {
        let ctx = test_ctx("sub-rm-cache");
        let url = "git+ssh://git@github.com/u/r.git#main:sub.txt";
        let add = sub_add(
            &ctx,
            SubAddParams {
                name: "sub-git".into(),
                url: url.into(),
            },
        )
        .await;
        assert_eq!(add.status, proxytool_protocol::OpStatus::Applied);
        let cache_dir = sub::git_cache_dir(&ctx.paths.data_dir, url).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let (expected_url, ep) = ctx.begin_sub_refresh("sub-git").await.unwrap();
        let node = proxytool_protocol::model::Node::new(
            "sub-git",
            proxytool_protocol::model::NodeType::Vless,
            "1.1.1.1",
            443,
            "vless://only@1.1.1.1:443#only",
        );
        let node_id = node.id.clone();
        assert!(
            ctx.commit_sub_refresh("sub-git", &expected_url, ep, &[node])
                .await
                .unwrap()
                .is_some()
        );

        let rec = new_proxy_record(
            new_proxy_id(),
            "using-only".into(),
            18086,
            true,
            Some(node_id.clone()),
            ProxyPolicy::default(),
            Utc::now(),
        )
        .unwrap();
        ctx.upsert_proxy(&rec).await.unwrap();

        let rm = sub_remove(
            &ctx,
            SubRemoveParams {
                name: "sub-git".into(),
            },
        )
        .await;
        assert_eq!(rm.status, proxytool_protocol::OpStatus::Applied);
        let data = rm.data.unwrap();
        assert_eq!(data["deleted_nodes"], 1);
        assert_eq!(data["cache_cleaned"], true);
        assert_eq!(data["reconciled_proxies"], json!([rec.proxy_id]));
        assert!(!cache_dir.exists(), "git-cache 目录应被清理");
        assert!(ctx.snapshot().await.nodes.is_empty());
    }

    #[tokio::test]
    async fn sub_add_rejects_malicious_urls() {
        let ctx = test_ctx("sub-sec");
        for url in [
            "file:///etc/passwd",
            "git+--upload-pack=id",
            "git+ssh://git@evil.example/u/r.git#main:sub.txt",
            "git+ssh://git@github.com/u/r.git#main:../secret",
        ] {
            let resp = sub_add(
                &ctx,
                SubAddParams {
                    name: "evil".into(),
                    url: url.into(),
                },
            )
            .await;
            assert_eq!(
                resp.status,
                proxytool_protocol::OpStatus::Rejected,
                "应拒绝 URL: {url}"
            );
        }
    }

    #[tokio::test]
    async fn auto_still_registers_fallback_reconcile_when_job_slot_busy() {
        let ctx = test_ctx("auto-busy");
        // 先占住批量 job 槽，模拟并发 test/sub.update 运行中
        let (busy_id, _) = crate::ctx::spawn_job(ctx.clone(), "test", async {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            Ok(())
        })
        .await
        .unwrap();

        let resp = auto(
            &ctx,
            AutoParams {
                name: Some("default".into()),
                port: 18080,
                skip_update: true,
                ..AutoParams::default()
            },
        )
        .await;
        assert_eq!(resp.status, proxytool_protocol::OpStatus::Failed);
        let msg = resp.error.unwrap_or_default();
        assert!(msg.contains("期望状态已提交"), "错误消息：{msg}");
        assert!(msg.contains("兜底对账"), "错误消息：{msg}");

        let st = ctx.snapshot().await;
        assert_eq!(st.proxies.len(), 1);
        assert!(st.proxies[0].enabled);

        // 等待兜底对账任务执行（因无节点应失败并登记 watch）
        let pid = st.proxies[0].proxy_id.clone();
        let mut watched = false;
        for _ in 0..30 {
            if ctx.watches.lock().await.contains_key(&pid) {
                watched = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(watched, "job 槽被占时仍应登记看护保证收敛");
        crate::watch::stop_watch(&ctx, &pid).await;
        if let Some(h) = ctx
            .jobs
            .lock()
            .expect("jobs lock poisoned")
            .get_mut(&busy_id)
            .and_then(|j| j.handle.take())
        {
            h.abort();
        }
    }

    #[tokio::test]
    async fn auto_recover_reenable_restores_watch_registration() {
        let ctx = test_ctx("watch-reenable");
        let rec = new_proxy_record(
            new_proxy_id(),
            "recover-me".into(),
            18087,
            true,
            None,
            ProxyPolicy::default(),
            Utc::now(),
        )
        .unwrap();
        ctx.upsert_proxy(&rec).await.unwrap();

        // 先将 auto_recover 置 false，模拟 watch 退出且不在 ctx.watches 中（F204）
        let off = settings_set(
            &ctx,
            SettingsPatch {
                auto_recover: Some(false),
                ..SettingsPatch::default()
            },
        )
        .await;
        assert_eq!(off.status, proxytool_protocol::OpStatus::Applied);
        watch::stop_watch(&ctx, &rec.proxy_id).await;
        assert!(!ctx.watches.lock().await.contains_key(&rec.proxy_id));

        // 切回 true 后应幂等重新登记 watch
        let on = settings_set(
            &ctx,
            SettingsPatch {
                auto_recover: Some(true),
                ..SettingsPatch::default()
            },
        )
        .await;
        assert_eq!(on.status, proxytool_protocol::OpStatus::Applied);
        assert!(
            ctx.watches.lock().await.contains_key(&rec.proxy_id),
            "auto_recover 从 false 改回 true 后必须恢复看护登记"
        );
        // 再次触发应幂等，不产生重复看护项
        let first_id = ctx.watches.lock().await.get(&rec.proxy_id).unwrap().id;
        let _ = settings_set(
            &ctx,
            SettingsPatch {
                watch_interval_secs: Some(45),
                ..SettingsPatch::default()
            },
        )
        .await;
        let second_id = ctx.watches.lock().await.get(&rec.proxy_id).unwrap().id;
        assert_eq!(first_id, second_id, "重复登记必须幂等");
        watch::stop_watch(&ctx, &rec.proxy_id).await;
    }

    #[tokio::test]
    async fn disable_prevents_stale_generation_reconcile_from_writing_running() {
        let ctx = test_ctx("stale-disable");
        let rec = new_proxy_record(
            new_proxy_id(),
            "default".into(),
            18081,
            true,
            None,
            ProxyPolicy::default(),
            Utc::now(),
        )
        .unwrap();
        let old_gen = commit_and_bump(&ctx, &rec.proxy_id, || ctx.upsert_proxy(&rec))
            .await
            .unwrap();
        let resp = proxy_disable(
            &ctx,
            ProxyNameParams {
                name: "default".into(),
            },
        )
        .await;
        assert_eq!(resp.status, proxytool_protocol::OpStatus::Applied);

        // 旧代次迟到执行不应启动进程或写入 running
        reconcile::reconcile_proxy(&ctx, &rec.proxy_id, old_gen, false)
            .await
            .unwrap();
        let st = ctx.snapshot().await;
        assert!(!st.proxies[0].enabled);
        assert!(st.running.is_empty());
    }
}
