// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use std::io::{BufReader, Read};

fn read_request(
    reader: &mut BufReader<std::net::TcpStream>,
) -> std::io::Result<Option<(String, String)>> {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut header = Vec::new();
    loop {
        if header.len() >= 64 * 1024 || std::time::Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "mock header budget exceeded",
            ));
        }
        let mut byte = [0];
        match reader.read_exact(&mut byte) {
            Ok(()) => header.push(byte[0]),
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error),
        }
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8(header)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let mut lines = text.split("\r\n");
    let first = format!("{}\r\n", lines.next().unwrap_or(""));
    let mut length = None;
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            if key.eq_ignore_ascii_case("transfer-encoding") {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "mock does not accept chunked requests",
                ));
            }
            if key.eq_ignore_ascii_case("content-length") {
                if length.is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "duplicate mock length",
                    ));
                }
                length = Some(value.trim().parse::<usize>().map_err(|error| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, error)
                })?);
            }
        }
    }
    let length = length.unwrap_or(0);
    if length > 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "mock body budget exceeded",
        ));
    }
    let mut body = vec![0; length];
    let mut offset = 0;
    while offset < length {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "mock body deadline exceeded",
            ));
        }
        reader.get_ref().set_read_timeout(Some(remaining))?;
        let count = reader.read(&mut body[offset..])?;
        if count == 0 {
            return Ok(None);
        }
        offset += count;
    }
    Ok(Some((
        first,
        String::from_utf8(body)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?,
    )))
}

fn server(
    responses: Vec<(u16, String, String)>,
) -> (String, std::thread::JoinHandle<Vec<(String, String)>>) {
    delayed_server(responses, None)
}

fn delayed_server(
    responses: Vec<(u16, String, String)>,
    delay: Option<Duration>,
) -> (String, std::thread::JoinHandle<Vec<(String, String)>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for (status, body, headers) in responses {
            let until = std::time::Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < until =>
                    {
                        std::thread::sleep(Duration::from_millis(2))
                    }
                    Err(error) => panic!("mock accept deadline: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let Some((request, content)) = read_request(&mut reader).unwrap() else {
                break;
            };
            let post = request.starts_with("POST ");
            requests.push((request, content));
            if status == 0 {
                continue;
            } // Inject EOF after the request without an HTTP response.
            if post && let Some(delay) = delay {
                std::thread::sleep(delay);
            }
            let written = write!(
                stream,
                "HTTP/1.1 {status} Result\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
                body.len()
            );
            if delay.is_none() {
                written.unwrap();
            }
        }
        requests
    });
    (base, handle)
}

fn json(body: serde_json::Value) -> (u16, String, String) {
    (200, body.to_string(), String::new())
}
fn capability() -> (u16, String, String) {
    (
        200,
        r#"{"version":"17.0.1"}"#.into(),
        "X-Forgejo-Diffpatch-CAS: commit-sha-v1\r\n".into(),
    )
}
fn options() -> (
    RepositoryTarget,
    ChangeFilesOptions,
    ChangeFilesReadbackExpectation,
) {
    let target = RepositoryTarget {
        owner: "owner".into(),
        repo: "repository".into(),
    };
    let options = ChangeFilesOptions {
        branch: Some("main".into()),
        new_branch: Some("feature".into()),
        message: Some("Exact mode commit".into()),
        signoff: None,
        files: vec![ChangeFileOperation {
            operation: "update".into(),
            path: "file".into(),
            sha: Some(git_blob_oid(b"same")),
            expected_prior_mode: Some("100644".into()),
            mode: Some("100755".into()),
            content: Some(base64::engine::general_purpose::STANDARD.encode(b"same")),
            from_path: None,
        }],
    };
    let expectation = ChangeFilesReadbackExpectation::from_options(
        "a".repeat(40),
        "Exact mode commit".into(),
        &options,
    )
    .unwrap();
    (target, options, expectation)
}
fn base_responses() -> Vec<(u16, String, String)> {
    vec![
        capability(),
        json(
            serde_json::json!({"commit":{"tree":{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}),
        ),
        json(
            serde_json::json!({"sha":"1111111111111111111111111111111111111111","page":1,"total_count":1,"truncated":false,"tree":[{"path":"file","type":"blob","mode":"100644","sha":git_blob_oid(b"same")}]}),
        ),
        capability(),
    ]
}
fn readback(parent: &str, mode: &str, blob: &str) -> Vec<(u16, String, String)> {
    vec![
        json(
            serde_json::json!({"name":"feature","commit":{"id":"cccccccccccccccccccccccccccccccccccccccc"}}),
        ),
        json(serde_json::json!({"statuses":[]})),
        json(
            serde_json::json!({"sha":"cccccccccccccccccccccccccccccccccccccccc","parents":[{"sha":parent}],"files":[{"filename":"file"}],"commit":{"message":"Exact mode commit","tree":{"sha":"cccccccccccccccccccccccccccccccccccccccc"}}}),
        ),
        json(
            serde_json::json!({"sha":"2222222222222222222222222222222222222222","page":1,"total_count":1,"truncated":false,"tree":[{"path":"file","type":"blob","mode":mode,"sha":blob}]}),
        ),
    ]
}
fn client(base: String) -> ForgejoClient {
    ForgejoClient::with_timeouts(base, Duration::from_secs(1), Duration::from_secs(3))
        .unwrap()
        .with_strict_diffpatch_cas(true)
}

#[tokio::test]
async fn positive_capability_preserves_modes_and_exact_parent_with_structured_patch_only() {
    let mut responses = base_responses();
    responses.push(json(
        serde_json::json!({"commit":{"sha":"cccccccccccccccccccccccccccccccccccccccc"}}),
    ));
    responses.extend(readback(&"a".repeat(40), "100755", &git_blob_oid(b"same")));
    let (base, handle) = server(responses);
    let (target, options, expected) = options();
    let (receipt, _) = client(base)
        .change_repository_files("fixture-token", &target, &options, Some(&expected))
        .await
        .unwrap();
    assert_eq!(
        receipt.commit_sha.as_deref(),
        Some("cccccccccccccccccccccccccccccccccccccccc")
    );
    assert_eq!(
        receipt.tree_sha.as_deref(),
        Some("2222222222222222222222222222222222222222")
    );
    let requests = handle.join().unwrap();
    let post = requests
        .iter()
        .find(|(line, _)| line.starts_with("POST "))
        .unwrap();
    assert!(post.0.contains("/diffpatch-cas "));
    let body: serde_json::Value = serde_json::from_str(&post.1).unwrap();
    assert_eq!(body["sha"], "a".repeat(40));
    assert_eq!(body["branch"], "main");
    assert_eq!(body["new_branch"], "feature");
    assert!(
        body["content"]
            .as_str()
            .unwrap()
            .contains("old mode 100644\nnew mode 100755\n")
    );
    assert_eq!(
        requests
            .iter()
            .filter(|(line, _)| line.starts_with("POST "))
            .count(),
        1
    );
}

#[tokio::test]
async fn mode_capability_absent_or_wrong_is_a_technical_failure_before_any_post() {
    for header in ["", "X-Forgejo-Diffpatch-CAS: unsupported\r\n"] {
        let (base, handle) = server(vec![(200, "{}".into(), header.into())]);
        let (target, options, expected) = options();
        assert!(matches!(
            client(base)
                .change_repository_files("fixture-token", &target, &options, Some(&expected))
                .await,
            Err(ForgejoError::ModePublicationUnavailable { .. })
        ));
        assert_eq!(handle.join().unwrap().len(), 1);
    }
    let (target, options, expected) = options();
    let disabled = ForgejoClient::with_timeouts(
        "http://127.0.0.1:1",
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .unwrap();
    assert!(matches!(
        disabled
            .change_repository_files("fixture-token", &target, &options, Some(&expected))
            .await,
        Err(ForgejoError::ModePublicationUnavailable { .. })
    ));
}

#[tokio::test]
async fn backend_capability_loss_during_freeze_refuses_the_post() {
    let mut responses = base_responses();
    responses.pop();
    responses.push(json(serde_json::json!({})));
    let (base, handle) = server(responses);
    let (target, options, expected) = options();
    assert!(matches!(
        client(base)
            .change_repository_files("fixture-token", &target, &options, Some(&expected))
            .await,
        Err(ForgejoError::ModePublicationUnavailable { .. })
    ));
    assert!(
        handle
            .join()
            .unwrap()
            .iter()
            .all(|(line, _)| !line.starts_with("POST "))
    );
}

#[tokio::test]
async fn incorrect_prior_mode_is_rejected_before_any_write() {
    let mut responses = base_responses();
    responses.pop();
    let (base, handle) = server(responses);
    let (target, mut options, expected) = options();
    options.files[0].expected_prior_mode = Some("120000".into());
    assert!(matches!(
        client(base)
            .change_repository_files("fixture-token", &target, &options, Some(&expected))
            .await,
        Err(ForgejoError::InvalidCommitManifest)
    ));
    assert!(
        handle
            .join()
            .unwrap()
            .iter()
            .all(|(line, _)| !line.starts_with("POST "))
    );
}

#[tokio::test]
async fn wrong_final_mode_blob_or_parent_never_returns_a_publication_receipt() {
    for (parent, mode, blob, count) in [
        ("b".repeat(40), "100755", git_blob_oid(b"same"), 3),
        ("a".repeat(40), "100644", git_blob_oid(b"same"), 4),
        ("a".repeat(40), "100755", git_blob_oid(b"wrong"), 4),
    ] {
        let mut responses = base_responses();
        responses.push(json(
            serde_json::json!({"commit":{"sha":"cccccccccccccccccccccccccccccccccccccccc"}}),
        ));
        responses.extend(readback(&parent, mode, &blob).into_iter().take(count));
        let (base, handle) = server(responses);
        let (target, options, expected) = options();
        assert!(matches!(
            client(base)
                .change_repository_files("fixture-token", &target, &options, Some(&expected))
                .await,
            Err(ForgejoError::ChangeFilesReadbackNoMatch { .. })
        ));
        assert_eq!(
            handle
                .join()
                .unwrap()
                .iter()
                .filter(|(line, _)| line.starts_with("POST "))
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn strict_backend_stale_base_refusal_is_not_replayed() {
    for status in [409, 422] {
        let expected_status = status;
        let mut responses = base_responses();
        responses.push((
            status,
            r#"{"message":"commit SHA does not match"}"#.into(),
            String::new(),
        ));
        let (base, handle) = server(responses);
        let (target, options, expected) = options();
        assert!(
            matches!(client(base).change_repository_files("fixture-token", &target, &options, Some(&expected)).await, Err(ForgejoError::Api { status, .. }) if status.as_u16() == expected_status)
        );
        assert_eq!(
            handle
                .join()
                .unwrap()
                .iter()
                .filter(|(line, _)| line.starts_with("POST "))
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn deadline_after_possible_submission_is_uncertain_and_never_reposts() {
    let mut responses = base_responses();
    responses.push(json(
        serde_json::json!({"commit":{"sha":"cccccccccccccccccccccccccccccccccccccccc"}}),
    ));
    let (base, handle) = delayed_server(responses, Some(Duration::from_millis(2500)));
    let (target, options, expected) = options();
    let mut client = client(base);
    client.request_timeout = Duration::from_secs(2);
    assert!(matches!(
        client
            .change_repository_files("fixture-token", &target, &options, Some(&expected))
            .await,
        Err(ForgejoError::ChangeFilesOutcomePending { .. })
    ));
    assert_eq!(
        handle
            .join()
            .unwrap()
            .iter()
            .filter(|(line, _)| line.starts_with("POST "))
            .count(),
        1
    );
}

fn tree_page(
    sha: &str,
    page: usize,
    total: usize,
    truncated: bool,
    entries: serde_json::Value,
) -> (u16, String, String) {
    json(
        serde_json::json!({"sha":sha,"page":page,"total_count":total,"truncated":truncated,"tree":entries}),
    )
}
#[tokio::test]
async fn tree_cache_reads_all_pages_once_for_many_paths_and_parent_directories() {
    let first: Vec<_> = (0..10).map(|i| serde_json::json!({"path":format!("file-{i}"),"type":"blob","mode":"100644","sha":"blob"})).collect();
    let second: Vec<_> = (10..20).map(|i| serde_json::json!({"path":format!("file-{i}"),"type":"blob","mode":"100644","sha":"blob"})).collect();
    let (base, handle) = server(vec![
        tree_page(
            "3333333333333333333333333333333333333333",
            1,
            2,
            true,
            serde_json::json!([{"path":"other","type":"blob","sha":"other"}]),
        ),
        tree_page(
            "3333333333333333333333333333333333333333",
            2,
            2,
            true,
            serde_json::json!([{"path":"dir","type":"tree","sha":"4444444444444444444444444444444444444444"}]),
        ),
        tree_page(
            "4444444444444444444444444444444444444444",
            1,
            20,
            true,
            serde_json::json!(first),
        ),
        tree_page(
            "4444444444444444444444444444444444444444",
            2,
            20,
            true,
            serde_json::json!(second),
        ),
    ]);
    let client = client(base);
    let (repo, _, _) = options();
    let mut cache = TreeCache::default();
    for i in 0..20 {
        assert!(
            client
                .mode_entry(
                    "fixture-token",
                    &repo,
                    "3333333333333333333333333333333333333333",
                    &format!("dir/file-{i}"),
                    &mut cache
                )
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(
        client
            .mode_entry(
                "fixture-token",
                &repo,
                "3333333333333333333333333333333333333333",
                "dir/missing",
                &mut cache
            )
            .await
            .unwrap()
            .is_none()
    );
    let requests = handle.join().unwrap();
    assert_eq!(requests.len(), 4);
    assert!(requests[1].0.contains("page=2&per_page=100"));
    assert!(requests[3].0.contains("page=2&per_page=100"));
}
#[tokio::test]
async fn incomplete_or_inconsistent_tree_metadata_never_proves_absence() {
    let entry = serde_json::json!([{"path":"first","type":"blob","sha":"blob"}]);
    let first = tree_page(
        "3333333333333333333333333333333333333333",
        1,
        2,
        true,
        entry.clone(),
    );
    let cases = vec![
        vec![json(serde_json::json!({"tree":[]}))],
        vec![tree_page(
            "3333333333333333333333333333333333333333",
            1,
            2,
            false,
            entry.clone(),
        )],
        vec![tree_page(
            "3333333333333333333333333333333333333333",
            1,
            1,
            true,
            entry.clone(),
        )],
        vec![
            first.clone(),
            tree_page(
                "3333333333333333333333333333333333333333",
                2,
                2,
                true,
                serde_json::json!([]),
            ),
        ],
        vec![
            first.clone(),
            tree_page(
                "3333333333333333333333333333333333333333",
                2,
                3,
                true,
                entry.clone(),
            ),
        ],
        vec![
            first.clone(),
            tree_page(
                "5555555555555555555555555555555555555555",
                2,
                2,
                true,
                entry.clone(),
            ),
        ],
        vec![
            first.clone(),
            tree_page(
                "3333333333333333333333333333333333333333",
                2,
                2,
                true,
                entry.clone(),
            ),
        ],
        vec![
            first.clone(),
            tree_page(
                "3333333333333333333333333333333333333333",
                1,
                2,
                true,
                entry,
            ),
        ],
        vec![first, (500, "{}".into(), String::new())],
    ];
    for replies in cases {
        let (base, handle) = server(replies);
        let client = client(base);
        let (repo, _, _) = options();
        let mut cache = TreeCache::default();
        assert!(
            client
                .mode_entry(
                    "fixture-token",
                    &repo,
                    "3333333333333333333333333333333333333333",
                    "missing",
                    &mut cache
                )
                .await
                .is_err()
        );
        assert!(cache.is_empty());
        handle.join().unwrap();
    }
}
#[tokio::test]
async fn deletion_success_requires_complete_tree_absence_not_upstream_errors() {
    for status in [200, 403, 500, 0] {
        let (target, mut options, _) = options();
        options.files[0].operation = "delete".into();
        options.files[0].mode = None;
        options.files[0].content = None;
        let expected = ChangeFilesReadbackExpectation::from_options(
            "a".repeat(40),
            "Exact mode commit".into(),
            &options,
        )
        .unwrap();
        let mut replies = base_responses();
        replies.push(json(
            serde_json::json!({"commit":{"sha":"cccccccccccccccccccccccccccccccccccccccc"}}),
        ));
        let mut after = readback(&"a".repeat(40), "100644", &git_blob_oid(b"same"));
        after.pop();
        replies.extend(after);
        replies.push(if status == 200 {
            tree_page(
                "2222222222222222222222222222222222222222",
                1,
                0,
                false,
                serde_json::Value::Null,
            )
        } else {
            (status, "{}".into(), String::new())
        });
        let (base, handle) = server(replies);
        let result = client(base)
            .change_repository_files("fixture-token", &target, &options, Some(&expected))
            .await;
        if status == 200 {
            assert!(result.is_ok());
        } else {
            // An incomplete tree readback cannot prove the deletion or reject
            // it; the commit may still have applied.
            assert!(matches!(
                result,
                Err(ForgejoError::ChangeFilesOutcomePending { .. })
            ));
        }
        handle.join().unwrap();
    }
}
#[test]
fn mock_server_stops_on_eof_without_a_header_loop() {
    let (base, handle) = server(vec![json(serde_json::json!({}))]);
    let stream = std::net::TcpStream::connect(base.trim_start_matches("http://")).unwrap();
    drop(stream);
    assert!(handle.join().unwrap().is_empty());
}

#[tokio::test]
async fn full_mode_batch_reuses_pre_and_post_tree_pages_instead_of_fetching_each_file() {
    let (target, mut options, _) = options();
    options.files = (0..20)
        .map(|i| ChangeFileOperation {
            operation: "update".into(),
            path: format!("file-{i}"),
            sha: Some(git_blob_oid(b"same")),
            expected_prior_mode: Some("100644".into()),
            mode: Some("100755".into()),
            content: Some(base64::engine::general_purpose::STANDARD.encode(b"same")),
            from_path: None,
        })
        .collect();
    let expected = ChangeFilesReadbackExpectation::from_options(
        "a".repeat(40),
        "Exact mode commit".into(),
        &options,
    )
    .unwrap();
    let entries = |range: std::ops::Range<usize>, mode: &str| {
        serde_json::Value::Array(range.map(|i|serde_json::json!({"path":format!("file-{i}"),"type":"blob","mode":mode,"sha":git_blob_oid(b"same")})).collect())
    };
    let files: Vec<_> = (0..20)
        .map(|i| serde_json::json!({"filename":format!("file-{i}")}))
        .collect();
    let replies = vec![
        capability(),
        json(
            serde_json::json!({"commit":{"tree":{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}),
        ),
        tree_page(
            "1111111111111111111111111111111111111111",
            1,
            20,
            true,
            entries(0..10, "100644"),
        ),
        tree_page(
            "1111111111111111111111111111111111111111",
            2,
            20,
            true,
            entries(10..20, "100644"),
        ),
        capability(),
        json(serde_json::json!({"commit":{"sha":"cccccccccccccccccccccccccccccccccccccccc"}})),
        json(
            serde_json::json!({"name":"feature","commit":{"id":"cccccccccccccccccccccccccccccccccccccccc"}}),
        ),
        json(serde_json::json!({"statuses":[]})),
        json(
            serde_json::json!({"sha":"cccccccccccccccccccccccccccccccccccccccc","parents":[{"sha":"a".repeat(40)}],"files":files,"commit":{"message":"Exact mode commit","tree":{"sha":"cccccccccccccccccccccccccccccccccccccccc"}}}),
        ),
        tree_page(
            "2222222222222222222222222222222222222222",
            1,
            20,
            true,
            entries(0..10, "100755"),
        ),
        tree_page(
            "2222222222222222222222222222222222222222",
            2,
            20,
            true,
            entries(10..20, "100755"),
        ),
    ];
    let (base, handle) = server(replies);
    assert!(
        client(base)
            .change_repository_files("fixture-token", &target, &options, Some(&expected))
            .await
            .is_ok()
    );
    let requests = handle.join().unwrap();
    assert_eq!(requests.len(), 11);
    assert_eq!(
        requests
            .iter()
            .filter(|(line, _)| line.contains("/git/trees/"))
            .count(),
        4
    );
}

#[tokio::test]
async fn commit_tree_selector_normalizes_then_pins_resolved_tree_pages_and_cache_alias() {
    let selector = "a".repeat(40);
    let resolved = "b".repeat(40);
    let (base, handle) = server(vec![
        tree_page(
            &resolved,
            1,
            2,
            true,
            serde_json::json!([{"path":"first","type":"blob","sha":"blob"}]),
        ),
        tree_page(
            &resolved,
            2,
            2,
            true,
            serde_json::json!([{"path":"second","type":"blob","sha":"blob"}]),
        ),
    ]);
    let client = client(base);
    let (repo, _, _) = options();
    let mut cache = TreeCache::default();
    assert!(
        client
            .mode_entry("fixture-token", &repo, &selector, "second", &mut cache)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(cache.resolved(&selector), resolved);
    assert!(
        client
            .mode_entry("fixture-token", &repo, &resolved, "first", &mut cache)
            .await
            .unwrap()
            .is_some()
    );
    let requests = handle.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[0]
            .0
            .contains(&format!("/git/trees/{selector}?page=1"))
    );
    assert!(
        requests[1]
            .0
            .contains(&format!("/git/trees/{resolved}?page=2"))
    );
}
