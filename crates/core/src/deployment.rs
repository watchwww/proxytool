use anyhow::{Result, anyhow};
use std::path::PathBuf;

pub use proxytool_protocol::paths::{
    DEFAULT_SERVER as DEFAULT_DEPLOYMENT, cli_socket_path, validate_server_name,
};

pub const DEPLOYMENT_ENV: &str = "PROXYTOOL_DEPLOYMENT";

pub fn validate_deployment_name(name: &str) -> Result<()> {
    validate_server_name(name).map_err(|e| anyhow!(e))
}

pub fn current_deployment() -> Result<String> {
    let name = std::env::var(DEPLOYMENT_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_DEPLOYMENT.to_string());
    validate_deployment_name(&name)?;
    Ok(name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub deployment: String,
    /// Server 独占的数据目录（含 SQLite 单一配置/状态真源 state.db、日志与 git-cache）
    pub data_dir: PathBuf,
    pub socket: PathBuf,
}

impl Paths {
    /// 按部署命名约定构造默认生产路径。
    pub fn for_deployment(deployment: &str) -> Result<Self> {
        validate_deployment_name(deployment)?;
        Ok(Self {
            deployment: deployment.to_string(),
            data_dir: PathBuf::from(format!("/var/lib/proxytool/{deployment}/data")),
            socket: PathBuf::from(format!("/run/proxytool/{deployment}/server.sock")),
        })
    }

    /// 隔离测试用：在给定根目录下构造一套部署路径。
    pub fn under_root(root: impl Into<PathBuf>, deployment: &str) -> Result<Self> {
        validate_deployment_name(deployment)?;
        let root = root.into();
        Ok(Self {
            deployment: deployment.to_string(),
            data_dir: root.join("var/lib/proxytool").join(deployment).join("data"),
            socket: root
                .join("run/proxytool")
                .join(deployment)
                .join("server.sock"),
        })
    }

    /// Server 运行期路径：支持无特权直接运行、systemd user 与 systemd system。
    pub fn from_env(deployment: &str) -> Result<Self> {
        let mut paths = Self::for_deployment(deployment)?;
        if let Some(dir) = std::env::var_os("PROXYTOOL_DATA_DIR") {
            paths.data_dir = PathBuf::from(dir);
        }
        if let Some(path) = std::env::var_os("PROXYTOOL_SOCKET") {
            paths.socket = PathBuf::from(path);
        } else if let Some(root) = std::env::var_os("PROXYTOOL_RUN_DIR") {
            paths.socket = PathBuf::from(root).join(deployment).join("server.sock");
        }
        Ok(paths)
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("state.db")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    pub fn singbox_dir(&self) -> PathBuf {
        self.logs_dir().join("singbox")
    }
}

impl std::fmt::Display for Paths {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.deployment)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployment_paths_shape() {
        let p = Paths::for_deployment("backup").unwrap();
        assert_eq!(p.data_dir, PathBuf::from("/var/lib/proxytool/backup/data"));
        assert_eq!(p.socket, PathBuf::from("/run/proxytool/backup/server.sock"));
        assert!(Paths::for_deployment("BAD NAME").is_err());
        let r = Paths::under_root("/tmp/x", "main").unwrap();
        assert_eq!(
            r.db_path(),
            PathBuf::from("/tmp/x/var/lib/proxytool/main/data/state.db")
        );
    }
}
