use std::path::PathBuf;

pub const DEFAULT_SERVER: &str = "main";

/// 校验部署名/Server 名：仅小写字母、数字、连字符，以字母或数字开头，长度 1..=31（确保 proxytool-<name> ≤ 32）。
pub fn validate_server_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 31 {
        return Err(format!("非法 Server 名 {name:?}：长度必须为 1..=31"));
    }
    if !name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return Err(format!("非法 Server 名 {name:?}：必须以小写字母或数字开头"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(format!(
            "非法 Server 名 {name:?}：仅允许小写字母、数字和连字符"
        ));
    }
    Ok(())
}

/// CLI 寻址：只按部署名约定拼 Socket，不读取数据库，也不自动拉起 Server。
pub fn cli_socket_path(server: &str) -> Result<PathBuf, String> {
    validate_server_name(server)?;
    if let Some(path) = std::env::var_os("PROXYTOOL_SOCKET") {
        return Ok(PathBuf::from(path));
    }
    if let Some(root) = std::env::var_os("PROXYTOOL_RUN_DIR") {
        return Ok(PathBuf::from(root).join(server).join("server.sock"));
    }
    Ok(PathBuf::from(format!(
        "/run/proxytool/{server}/server.sock"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_name_rules() {
        assert!(validate_server_name("main").is_ok());
        assert!(validate_server_name("backup-2").is_ok());
        assert!(validate_server_name("").is_err());
        assert!(validate_server_name("-x").is_err());
        assert!(validate_server_name("Main").is_err());
        assert!(validate_server_name("a/b").is_err());
        assert!(validate_server_name(&"a".repeat(31)).is_ok());
        assert!(validate_server_name(&"a".repeat(32)).is_err());
    }

    #[test]
    fn socket_naming_default_and_env() {
        // 不修改全局环境变量，仅验证无覆盖时的命名契约
        if std::env::var_os("PROXYTOOL_SOCKET").is_none()
            && std::env::var_os("PROXYTOOL_RUN_DIR").is_none()
        {
            assert_eq!(
                cli_socket_path("backup").unwrap(),
                PathBuf::from("/run/proxytool/backup/server.sock")
            );
        }
        assert!(cli_socket_path("BAD").is_err());
    }
}
