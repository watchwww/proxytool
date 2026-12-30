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

/// 创建或校验 Server 独占私有目录（0700）：拒绝符号链接，宽权限且属主匹配时收紧，否则拒绝。
pub fn ensure_private_dir(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(anyhow!("私有目录不能是符号链接：{}", path.display()));
        }
        if !meta.is_dir() {
            return Err(anyhow!("私有路径不是目录：{}", path.display()));
        }
    } else {
        // 逐级创建缺失父目录，目标目录本身以 0700 创建
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }

    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(anyhow!("私有目录非法：{}", path.display()));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(anyhow!(
                "私有目录 {} 权限过宽（{:04o}）且属主非当前进程（uid={} != euid={}），拒绝使用",
                path.display(),
                mode,
                meta.uid(),
                euid
            ));
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// 核对并收紧已有私有普通文件权限至 0600；不存在则跳过，符号链接/非普通文件或异属主宽权限直接拒绝。
pub fn tighten_private_file(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() {
        return Err(anyhow!("私有文件不能是符号链接：{}", path.display()));
    }
    if !meta.is_file() {
        return Err(anyhow!("私有路径不是普通文件：{}", path.display()));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(anyhow!(
                "私有文件 {} 权限过宽（{:04o}）且属主非当前进程（uid={} != euid={}），拒绝使用",
                path.display(),
                mode,
                meta.uid(),
                euid
            ));
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// 递归核对并收紧既有私有目录树（目录 -> 0700，普通文件 -> 0600，拒绝符号链接）。
pub fn tighten_private_tree(root: &std::path::Path) -> Result<()> {
    let meta = match std::fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() {
        return Err(anyhow!("私有目录不能是符号链接：{}", root.display()));
    }
    if !meta.is_dir() {
        return tighten_private_file(root);
    }
    ensure_private_dir(root)?;
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let p = entry.path();
        let m = std::fs::symlink_metadata(&p)?;
        if m.file_type().is_symlink() {
            return Err(anyhow!("私有目录树内发现符号链接：{}", p.display()));
        }
        if m.is_dir() {
            tighten_private_tree(&p)?;
        } else if m.is_file() {
            tighten_private_file(&p)?;
        }
    }
    Ok(())
}

/// 使用 `O_NOFOLLOW` + `0600` 打开私有文件，并基于 fd 执行 `set_permissions(0o600)` 收紧已有宽权限文件。
pub fn open_private_file(
    path: &std::path::Path,
    create_new: bool,
    truncate: bool,
) -> Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW);
    if create_new {
        opts.create_new(true);
    } else {
        opts.create(true).truncate(truncate);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(anyhow!("私有路径不是普通文件：{}", path.display()));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(anyhow!(
                "私有文件 {} 权限过宽（{:04o}）且属主非当前进程，拒绝写入",
                path.display(),
                mode
            ));
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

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

    #[test]
    fn private_dir_and_file_tighten_and_reject_symlinks() {
        let root = std::env::temp_dir().join(format!(
            "proxytool-priv-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let dir = root.join("data");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&dir).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let f = dir.join("secret.txt");
        std::fs::write(&f, "old").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _fh = open_private_file(&f, false, true).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let link = dir.join("link");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert!(open_private_file(&link, false, true).is_err());
        assert!(tighten_private_file(&link).is_err());
        assert!(ensure_private_dir(&link).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
