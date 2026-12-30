use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// 将监听地址映射到本机可用于探测握手的目标地址（通配地址映射为对应回环）。
pub fn probe_target_addr(listen_addr: &str) -> String {
    match listen_addr.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) if ip.is_unspecified() => "127.0.0.1".to_string(),
        Ok(IpAddr::V6(ip)) if ip.is_unspecified() => "::1".to_string(),
        Ok(ip) => ip.to_string(),
        Err(_) => "127.0.0.1".to_string(),
    }
}

/// 指定监听地址的本地 SOCKS5 握手（不访问外网）。
pub async fn socks5_greeting_addr(listen_addr: &str, port: u16, timeout_ms: u64) -> bool {
    let target = probe_target_addr(listen_addr);
    let timeout = Duration::from_millis(timeout_ms.max(50));
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(timeout, TcpStream::connect((target.as_str(), port))).await
    else {
        return false;
    };
    if tokio::time::timeout(timeout, stream.write_all(&[0x05, 0x01, 0x00]))
        .await
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 2];
    match tokio::time::timeout(timeout, stream.read_exact(&mut buf)).await {
        Ok(Ok(2)) => buf == [0x05, 0x00],
        _ => false,
    }
}

/// 本地回环 SOCKS5 握手（不访问外网）：验证端口确有 mixed/socks 入站并接受无认证。
pub async fn socks5_greeting(port: u16, timeout_ms: u64) -> bool {
    socks5_greeting_addr("127.0.0.1", port, timeout_ms).await
}

/// Proxy Ready：进程仍存活 + 业务端口监听 + 本地 SOCKS/mixed 握手成功。
pub async fn wait_proxy_ready(port: u16, timeout_ms: u64) -> bool {
    let start = Instant::now();
    loop {
        if socks5_greeting(port, 500).await {
            return true;
        }
        if start.elapsed().as_millis() >= u128::from(timeout_ms) {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn probe_target_maps_unspecified_addresses() {
        assert_eq!(probe_target_addr("0.0.0.0"), "127.0.0.1");
        assert_eq!(probe_target_addr("::"), "::1");
        assert_eq!(probe_target_addr("127.0.0.2"), "127.0.0.2");
    }

    #[tokio::test]
    async fn handshake_succeeds_against_fake_socks5_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 3];
            sock.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();
        });
        assert!(wait_proxy_ready(port, 1000).await);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn handshake_fails_when_port_closed_or_not_socks() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 3];
            sock.read_exact(&mut req).await.unwrap();
            sock.write_all(&[0x05, 0xff]).await.unwrap();
        });
        assert!(!socks5_greeting(port, 300).await);
        task.await.unwrap();
        assert!(!socks5_greeting(port, 150).await);
    }
}
