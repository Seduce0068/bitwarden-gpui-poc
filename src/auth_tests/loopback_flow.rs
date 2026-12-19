use super::*;

// --- R2-CORE-149: the public entry point's live-Session extraction ---

#[tokio::test]
async fn public_unlock_and_import_extracts_a_live_login_session() {
    use openwarden::{ApiKey, Client, Device, ServerUrls};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // `Session` has no public setter for `protected_key`/`kdf`; only the token
    // exchange fills them. A one-shot loopback token endpoint therefore gives
    // the test a genuine logged-in Session without a real account.
    let (master_key, protected, sync) = unlock_fixture();
    let token = serde_json::json!({
        "access_token": "test-access-token",
        "expires_in": 3600,
        "Key": protected.clone(),
        "Kdf": 0,
        "KdfIterations": 100_000,
    })
    .to_string();

    let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let base = format!("http://{}", listener.local_addr().expect("local addr"));
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("one token request");
        let mut request = [0u8; 4096];
        let _ = stream.read(&mut request).expect("read the token request");
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            token.len(), token
        );
        stream
            .write_all(response.as_bytes())
            .expect("write the token response");
    });

    let urls = ServerUrls::new(&base, &base).expect("loopback URLs are accepted");
    let client = Client::new(
        urls,
        Device {
            identifier: "r2-core-149-test-device".to_string(),
            name: "R2-CORE-149 test".to_string(),
            device_type: Device::LINUX_CLI,
        },
    )
    .expect("an HTTP client can be built");
    let session = client
        .login_api_key(&ApiKey {
            client_id: "user.1234".to_string(),
            client_secret: SecretString::from("client-secret".to_string()),
        })
        .await
        .expect("the loopback token response must produce a session");
    server.join().expect("the one-shot server must finish");

    // Preconditions: this live session really carries both values the public
    // function is supposed to read off it.
    assert_eq!(session.protected_key(), Some(protected.as_str()));
    let live_kdf = session.kdf();
    assert_eq!(
        live_kdf,
        Some(Kdf::Pbkdf2 {
            iterations: 100_000
        })
    );

    let authenticated = AuthenticatedVault {
        session,
        sync,
        master_key,
        from_cache: false,
    };
    // The public entry point extracts `protected_key()` and `kdf()` from this
    // Session and runs the real unlock/apply_sync/import sequence. A wrong
    // extraction would fail as MissingProtectedKey or an unlock error.
    let vault = unlock_and_import(authenticated).expect("the live session must unlock");
    assert!(vault.items.is_empty());

    // Complement for the KDF half: feed the exact value extracted from the live
    // session through the seam with a recording importer, proving that this
    // `Some(Kdf)` reaches openwarden's unlocked vault unchanged.
    SEEN_KDF.with(|seen| seen.borrow_mut().clear());
    let (second_key, second_protected, second_sync) = unlock_fixture();
    let observed = super::unlock_and_import_with(
        &second_protected,
        live_kdf,
        &second_key,
        second_sync,
        recording_import,
    )
    .expect("the session-derived KDF must unlock like production");
    assert!(observed.items.is_empty());
    assert_eq!(
        SEEN_KDF.with(|seen| seen.borrow().clone()),
        vec![live_kdf],
        "the live session's KDF must reach openwarden unchanged"
    );
}

// --- R2-CORE-152: loopback coverage for the two pre-sync failure branches ---

#[tokio::test]
async fn prelogin_failure_reaches_the_auth_error_with_the_server_detail() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // A loopback server rejects /identity/accounts/prelogin with an OAuth
    // error body. `authenticate` -> `authenticate_inner` (auth.rs:1162-1165)
    // must map it to PreloginDetail and stop before the token exchange: a
    // third request would find no listener, so the single-request server also
    // pins that the failure really short-circuits the login sequence.
    let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let base = format!("http://{}", listener.local_addr().expect("a local address"));
    let error_body = r#"{"error":"server_error"}"#;
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("one prelogin request");
        let mut request = [0u8; 4096];
        let n = stream
            .read(&mut request)
            .expect("read the prelogin request");
        assert!(n > 0, "the client closed before sending a request");
        let head = String::from_utf8_lossy(&request[..n]);
        let first = head.lines().next().unwrap_or_default().to_owned();
        let payload = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            error_body.len(), error_body
        );
        stream
            .write_all(payload.as_bytes())
            .expect("write the error response");
        first
    });

    let mut auth_config = config();
    auth_config.server_url = base;
    let error = authenticate(&auth_config, "r2-core-152-prelogin")
        .await
        .err()
        .expect("prelogin must fail");

    let first = server.join().expect("the loopback server must finish");
    assert!(
        first.starts_with("POST /identity/accounts/prelogin"),
        "{first}"
    );
    assert!(
        matches!(
            &error,
            AuthError::PreloginDetail(detail)
                if detail.contains("prelogin returned HTTP 500")
                    && detail.contains("server_error")
        ),
        "the real openwarden reason must survive: {error:?}"
    );
    assert_eq!(
        error,
        AuthError::Prelogin,
        "cause is diagnostic, not identity"
    );
    assert_eq!(error.message(), "サーバー情報の取得に失敗しました");
    assert_eq!(
        error.status_message(),
        "サーバー情報の取得に失敗しました（prelogin returned HTTP 500 (server_error)）"
    );
}

#[tokio::test]
async fn token_exchange_failure_reaches_the_auth_error_with_the_server_detail() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // Prelogin succeeds, then /identity/connect/token returns invalid_client.
    // `authenticate_inner` (auth.rs:1167-1170) must map that to LoginDetail
    // without attempting /api/sync, so exactly two requests reach the server.
    let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let base = format!("http://{}", listener.local_addr().expect("a local address"));
    let prelogin_body = r#"{"kdf":0,"kdfIterations":100000}"#;
    let token_body = r#"{"error":"invalid_client"}"#;
    let server = std::thread::spawn(move || {
        let mut seen = Vec::new();
        // `Connection: close` gives each request its own connection, so the
        // two accepts arrive in prelogin/then-token order.
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("a loopback request");
            let mut request = [0u8; 4096];
            let n = stream.read(&mut request).expect("read the request");
            assert!(n > 0, "the client closed before sending a request");
            let head = String::from_utf8_lossy(&request[..n]);
            let first = head.lines().next().unwrap_or_default().to_owned();
            let payload = if first.starts_with("POST /identity/accounts/prelogin") {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    prelogin_body.len(), prelogin_body
                )
            } else if first.starts_with("POST /identity/connect/token") {
                format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    token_body.len(), token_body
                )
            } else {
                panic!("unexpected loopback request: {first}");
            };
            stream
                .write_all(payload.as_bytes())
                .expect("write the loopback response");
            seen.push(first);
        }
        seen
    });

    let mut auth_config = config();
    auth_config.server_url = base;
    let error = authenticate(&auth_config, "r2-core-152-token")
        .await
        .err()
        .expect("the token exchange must fail");

    let seen = server.join().expect("the loopback server must finish");
    assert_eq!(
        seen.len(),
        2,
        "no /api/sync may follow a failed token exchange"
    );
    assert!(
        seen[0].starts_with("POST /identity/accounts/prelogin"),
        "{seen:?}"
    );
    assert!(
        seen[1].starts_with("POST /identity/connect/token"),
        "{seen:?}"
    );
    assert!(
        matches!(
            &error,
            AuthError::LoginDetail(detail)
                if detail.contains("token returned HTTP 400")
                    && detail.contains("invalid_client")
        ),
        "the real openwarden reason must survive: {error:?}"
    );
    assert_eq!(error, AuthError::Login, "cause is diagnostic, not identity");
    assert_eq!(error.message(), "ログインに失敗しました");
    assert_eq!(
        error.status_message(),
        "ログインに失敗しました（token returned HTTP 400 (invalid_client)）"
    );
}
