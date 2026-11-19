// SPDX-FileCopyrightText: 2026 forgejo-keycloak-rust-mcp contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Focused TLS-trust regression for the reqwest 0.13 rustls platform verifier.
//!
//! The upgrade moves verification from the bundled webpki roots to
//! `rustls-platform-verifier` with the AWS-LC provider. These tests pin the
//! part of that contract an HTTP caller can observe: a chain anchored in an
//! explicitly trusted CA with a matching DNS name succeeds, while an
//! equivalent chain for another DNS name, or an untrusted CA, is rejected
//! before any HTTP request is served.
//!
//! Certificates are generated into a private temporary directory at test time
//! with the `openssl` CLI that CI already installs; no key material is stored
//! in the repository or written to test output.

use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const TEST_HOST: &str = "reqwest13.test";
const OTHER_HOST: &str = "other.reqwest13.test";

struct Fixture {
    ca_pem: Vec<u8>,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
}

fn openssl(directory: &Path, arguments: &[&str]) {
    let output = Command::new("openssl")
        .args(arguments)
        .current_dir(directory)
        .output()
        .expect("the reqwest TLS regression test requires the openssl CLI");
    assert!(
        output.status.success(),
        "openssl {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn generate_fixture() -> Fixture {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let directory = std::env::temp_dir().join(format!(
        "reqwest13-tls-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();

    openssl(
        &directory,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=reqwest13 test ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ],
    );
    openssl(
        &directory,
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-nodes",
            "-subj",
            "/CN=reqwest13.test",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
        ],
    );
    std::fs::write(
        directory.join("server.ext"),
        format!(
            "subjectAltName=DNS:{TEST_HOST}\n\
             basicConstraints=critical,CA:FALSE\n\
             keyUsage=critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage=serverAuth\n"
        ),
    )
    .unwrap();
    openssl(
        &directory,
        &[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "2",
            "-sha256",
            "-extfile",
            "server.ext",
            "-out",
            "server.pem",
        ],
    );

    let fixture = Fixture {
        ca_pem: std::fs::read(directory.join("ca.pem")).unwrap(),
        cert_pem: std::fs::read(directory.join("server.pem")).unwrap(),
        key_pem: std::fs::read(directory.join("server.key")).unwrap(),
    };
    let _ = std::fs::remove_dir_all(directory);
    fixture
}

fn pem_der_blocks(pem: &[u8], label: &str) -> Vec<Vec<u8>> {
    let text = String::from_utf8(pem.to_vec()).unwrap();
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut rest = text.as_str();
    while let Some(start) = rest.find(&begin) {
        let after_begin = &rest[start + begin.len()..];
        let Some(stop) = after_begin.find(&end) else {
            break;
        };
        let encoded: String = after_begin[..stop].lines().map(str::trim).collect();
        blocks.push(
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .unwrap(),
        );
        rest = &after_begin[stop + end.len()..];
    }
    blocks
}

async fn tls_server(
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
) -> (SocketAddr, tokio::task::JoinHandle<bool>) {
    let certificate = CertificateDer::from(pem_der_blocks(&cert_pem, "CERTIFICATE").remove(0));
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        pem_der_blocks(&key_pem, "PRIVATE KEY").remove(0),
    ));
    let config = tokio_rustls::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return false;
        };
        let Ok(mut stream) = acceptor.accept(tcp).await else {
            return false;
        };
        let mut request = [0u8; 4096];
        let _ = stream.read(&mut request).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        let _ = stream.shutdown().await;
        true
    });
    (address, server)
}

fn client(fixture: &Fixture, host: &str, address: SocketAddr, trust_ca: bool) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .resolve(host, address);
    if trust_ca {
        builder =
            builder.add_root_certificate(reqwest::Certificate::from_pem(&fixture.ca_pem).unwrap());
    }
    builder.build().unwrap()
}

#[tokio::test]
async fn platform_verifier_accepts_a_trusted_ca_with_a_matching_hostname() {
    let fixture = generate_fixture();
    let (address, server) = tls_server(fixture.cert_pem.clone(), fixture.key_pem.clone()).await;
    let response = client(&fixture, TEST_HOST, address, true)
        .get(format!("https://{TEST_HOST}:{}/", address.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "ok");
    assert!(server.await.unwrap());
}

#[tokio::test]
async fn platform_verifier_rejects_a_hostname_mismatch() {
    let fixture = generate_fixture();
    let (address, server) = tls_server(fixture.cert_pem.clone(), fixture.key_pem.clone()).await;
    let error = client(&fixture, OTHER_HOST, address, true)
        .get(format!("https://{OTHER_HOST}:{}/", address.port()))
        .send()
        .await
        .unwrap_err();
    assert!(!server.await.unwrap(), "TLS handshake must not complete");
    assert!(!error.is_timeout(), "{error}");
}

#[tokio::test]
async fn platform_verifier_rejects_an_untrusted_ca() {
    let fixture = generate_fixture();
    let (address, server) = tls_server(fixture.cert_pem.clone(), fixture.key_pem.clone()).await;
    let error = client(&fixture, TEST_HOST, address, false)
        .get(format!("https://{TEST_HOST}:{}/", address.port()))
        .send()
        .await
        .unwrap_err();
    assert!(!server.await.unwrap(), "TLS handshake must not complete");
    assert!(!error.is_timeout(), "{error}");
}
