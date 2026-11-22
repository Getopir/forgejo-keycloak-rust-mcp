// SPDX-License-Identifier: AGPL-3.0-or-later

//! Signal-level regression for the real daemon binary.
//!
//! The in-process shutdown tests cover the drain semantics. This test starts the
//! actual `forgejo-keycloak-rust-mcpd` process with a minimal local OIDC
//! discovery service, waits for `/health`, sends `SIGTERM` and requires a clean
//! zero exit instead of an abrupt termination.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const JWKS: &str = r#"{"keys":[{"kty":"EC","kid":"inc-466-test-signing","alg":"ES256","use":"sig","crv":"P-256","x":"Ob-JtvRn2qtopfCPTaRMyDp88Yy45yYjykrTvpeYBI8","y":"HdfFzF7RzXiKyxTWYdZ7A_HoQ6ux1R4uOxpgx6dD7I0"}]}"#;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct OidcServer {
    address: std::net::SocketAddr,
    handle: Option<thread::JoinHandle<()>>,
}

impl OidcServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut served = 0;
            while served < 2 && Instant::now() < deadline {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = serve_oidc_request(stream, address);
                        served += 1;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            }
        });
        Self {
            address,
            handle: Some(handle),
        }
    }

    fn discovery_url(&self) -> String {
        format!("http://{}/.well-known/openid-configuration", self.address)
    }
}

impl Drop for OidcServer {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve_oidc_request(mut stream: TcpStream, address: std::net::SocketAddr) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut request = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if request.len() > 16 * 1024 {
            break;
        }
    }
    let request_line = String::from_utf8_lossy(&request);
    let path = request_line
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let body = if path.ends_with("/jwks") {
        JWKS.to_string()
    } else {
        r#"{"jwks_uri":"__JWKS_URI__"}"#.replace("__JWKS_URI__", &format!("http://{address}/jwks"))
    };
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )?;
    stream.flush()
}

fn health(port: u16) -> Option<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    write!(
        stream,
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).ok()?;
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")?;
    let body = String::from_utf8_lossy(&response[split + 4..]).to_string();
    body.starts_with('{').then_some(body)
}

fn wait_for_health(child: &mut Child, port: u16) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("daemon exited before becoming healthy: {status}");
        }
        if let Some(body) = health(port) {
            return body;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("daemon never became healthy");
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("daemon did not exit within {timeout:?} of SIGTERM");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn sigterm_drains_and_exits_cleanly_in_the_real_binary() {
    let oidc = OidcServer::start();
    let port = free_port();
    let receipt_dir = std::env::temp_dir().join(format!("signal-receipts-{}", std::process::id()));
    let approval_path =
        std::env::temp_dir().join(format!("signal-approvals-{}.jsonl", std::process::id()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_forgejo-keycloak-rust-mcpd"))
        .args([
            "--issuer",
            "https://issuer.example/realms/agents",
            "--discovery-url",
            &oidc.discovery_url(),
            "--audience",
            "forgejo-mcp",
            "--resource",
            &format!("http://127.0.0.1:{port}/mcp"),
            "--bind",
            &format!("127.0.0.1:{port}"),
            "--operation-receipt-dir",
            receipt_dir.to_str().unwrap(),
            "--operation-observer-id",
            "signal-test-gateway",
            "--approval-store",
            approval_path.to_str().unwrap(),
            "--shutdown-drain-timeout-seconds",
            "5",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn forgejo-keycloak-rust-mcpd");

    let body = wait_for_health(&mut child, port);
    assert!(body.contains("\"status\":\"ok\""), "{body}");
    assert!(
        body.contains("\"operation_receipts\":\"configured\""),
        "{body}"
    );
    assert!(
        body.contains("\"shutdown_drain_timeout_seconds\":5"),
        "{body}"
    );
    assert!(body.contains("\"build_commit\""), "{body}");

    let killed = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(killed.success(), "kill -TERM failed");
    let status = wait_for_exit(&mut child, Duration::from_secs(10));
    assert!(
        status.success(),
        "the daemon did not exit cleanly after SIGTERM: {status}"
    );

    let _ = std::fs::remove_dir_all(&receipt_dir);
    let _ = std::fs::remove_file(&approval_path);
}
