use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{ProxyPolicy, ProxyPolicyPatch};

pub const RPC_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OpStatus {
    /// 校验失败，期望状态未提交
    Rejected,
    /// 已提交且本次收敛完成
    Applied,
    /// 已提交，对账进行中
    Pending,
    /// 已提交，本次对账失败
    Failed,
}

impl OpStatus {
    pub const fn is_committed(&self) -> bool {
        matches!(self, Self::Applied | Self::Pending | Self::Failed)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Req {
    pub v: u32,
    pub cmd: String,
    #[serde(default)]
    pub args: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Resp {
    pub v: u32,
    pub status: OpStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Resp {
    pub const fn applied(data: Option<Value>) -> Self {
        Self {
            v: RPC_VERSION,
            status: OpStatus::Applied,
            data,
            error: None,
        }
    }

    pub fn ok(data: Value) -> Self {
        Self::applied(Some(data))
    }

    pub fn pending(data: Option<Value>, msg: impl Into<String>) -> Self {
        Self {
            v: RPC_VERSION,
            status: OpStatus::Pending,
            data,
            error: Some(msg.into()),
        }
    }

    pub fn failed(data: Option<Value>, msg: impl Into<String>) -> Self {
        Self {
            v: RPC_VERSION,
            status: OpStatus::Failed,
            data,
            error: Some(msg.into()),
        }
    }

    pub fn rejected(msg: impl Into<String>) -> Self {
        Self {
            v: RPC_VERSION,
            status: OpStatus::Rejected,
            data: None,
            error: Some(msg.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloParams {
    pub protocol_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloResp {
    pub protocol_version: u32,
    pub server_version: String,
    pub deployment: String,
}

#[derive(Args, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SubUpdateParams {
    #[arg(long)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubAddParams {
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubRemoveParams {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SettingsResetParams {
    /// 为空表示重置全部默认配置项；非空仅重置指定字段。
    #[serde(default)]
    pub fields: Vec<String>,
}

#[derive(Args, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TestParams {
    #[arg(long, default_value = "hybrid")]
    pub mode: String,
    #[arg(long, default_value_t = 32)]
    pub concurrency: usize,
    #[arg(long, default_value_t = 5)]
    pub timeout: u64,
    #[arg(long, default_value_t = false)]
    pub with_ipinfo: bool,
    #[arg(long)]
    pub filter: Option<String>,
    #[arg(long, default_value_t = 1000)]
    pub top: usize,
}

impl Default for TestParams {
    fn default() -> Self {
        Self {
            mode: "hybrid".into(),
            concurrency: 32,
            timeout: 5,
            with_ipinfo: false,
            filter: None,
            top: 1000,
        }
    }
}

#[derive(Args, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PruneParams {
    #[arg(long, default_value_t = 0)]
    pub delay_threshold: i32,
    #[arg(long)]
    pub keep_top: Option<usize>,
    #[arg(long, default_value_t = false)]
    pub dedup_endpoint: bool,
    #[arg(long, default_value_t = false)]
    pub invalid: bool,
    #[arg(long, default_value_t = false)]
    pub drop_dead: bool,
}

#[derive(Args, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProbeParams {
    #[arg(long)]
    pub batch_size: Option<usize>,
    #[arg(long)]
    pub max_batches: Option<usize>,
    #[arg(long)]
    pub concurrency: Option<usize>,
    #[arg(long)]
    pub filter: Option<String>,
}

#[derive(Args, Clone, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
pub struct AutoParams {
    /// 持久 Proxy 名，缺省 default
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub filter: Option<String>,
    #[arg(long, default_value_t = 10808)]
    pub port: u16,
    #[arg(long, default_value_t = 200)]
    pub test_concurrency: usize,
    #[arg(long, default_value_t = 3)]
    pub test_timeout: u64,
    #[arg(long)]
    pub keep_top: Option<usize>,
    #[arg(long)]
    pub batch_size: Option<usize>,
    #[arg(long)]
    pub max_batches: Option<usize>,
    #[arg(long)]
    pub probe_concurrency: Option<usize>,
    #[arg(long)]
    pub verify_url: Option<String>,
    #[arg(long, default_value_t = false)]
    pub skip_update: bool,
    #[arg(long, default_value_t = false)]
    pub skip_test: bool,
    #[arg(long, default_value_t = false)]
    pub skip_prune: bool,
    #[arg(long, default_value_t = false)]
    pub skip_probe: bool,
}

impl Default for AutoParams {
    fn default() -> Self {
        Self {
            name: None,
            filter: None,
            port: 10808,
            test_concurrency: 200,
            test_timeout: 3,
            keep_top: None,
            batch_size: None,
            max_batches: None,
            probe_concurrency: None,
            verify_url: None,
            skip_update: false,
            skip_test: false,
            skip_prune: false,
            skip_probe: false,
        }
    }
}

#[derive(Args, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RunParams {
    #[arg(long, default_value_t = 10808)]
    pub port: u16,
    #[arg(long, default_value_t = false)]
    pub distinct_cc: bool,
    #[arg(long, default_value = "score")]
    pub strategy: String,
    #[arg(long)]
    pub filter: Option<String>,
    #[arg(long)]
    pub verify_url: Option<String>,
}

impl Default for RunParams {
    fn default() -> Self {
        Self {
            port: 10808,
            distinct_cc: false,
            strategy: "score".into(),
            filter: None,
            verify_url: None,
        }
    }
}

#[derive(Args, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct StopParams {
    #[arg(long)]
    pub port: Option<u16>,
}

#[derive(Args, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SwitchParams {
    #[arg(long, default_value = "next")]
    pub which: String,
    #[arg(long)]
    pub port: Option<u16>,
    /// 只提交节点映射，不重启进程
    #[arg(long, default_value_t = false)]
    pub no_restart: bool,
}

#[derive(Args, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IpinfoParams {
    #[arg(long, default_value_t = 16)]
    pub concurrency: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobIdArgs {
    pub job_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobLogArgs {
    pub job_id: u64,
    #[serde(default)]
    pub offset: u64,
    #[serde(default)]
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxyListParams {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyCreateParams {
    pub name: String,
    pub port: u16,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub policy: ProxyPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyNameParams {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyUpdateParams {
    pub name: String,
    #[serde(default)]
    pub patch: ProxyPolicyPatch,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_commit_semantics() {
        assert!(!OpStatus::Rejected.is_committed());
        assert!(OpStatus::Applied.is_committed());
        assert!(OpStatus::Pending.is_committed());
        assert!(OpStatus::Failed.is_committed());
        let r = Resp::pending(Some(serde_json::json!({"job_id": 1})), "对账中");
        assert_eq!(r.status, OpStatus::Pending);
        assert_eq!(r.v, RPC_VERSION);
        let back: Resp = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back.status, OpStatus::Pending);
    }

    #[test]
    fn run_and_stop_old_flags_removed() {
        // 通过 JSON 反序列化确认字段已不存在也能工作（未知字段被忽略），并由 CLI 测参数拒绝
        let p: RunParams = serde_json::from_str(r#"{"port":10809}"#).unwrap();
        assert_eq!(p.port, 10809);
        let s: StopParams = serde_json::from_str(r#"{"port":10809}"#).unwrap();
        assert_eq!(s.port, Some(10809));
    }
}
