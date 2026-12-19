use super::*;

#[test]
fn cf_only_credentials_are_rejected_as_missing() {
    // `str::trim()` does not remove Unicode Cf, so a credential made only of
    // zero-width spaces used to pass the emptiness check and reach the server.
    for invisible in ["\u{200b}", "\u{feff}", "\u{200d}\u{2060}", " \u{ad}\t"] {
        let mut by_id = config();
        by_id.client_id = invisible.to_string();
        assert_eq!(
            validate_config(&by_id),
            Err(AuthError::MissingField("client_id")),
            "client_id={invisible:?}"
        );

        let mut by_secret = config();
        by_secret.client_secret = SecretString::from(invisible.to_string());
        assert_eq!(
            validate_config(&by_secret),
            Err(AuthError::MissingField("client_secret")),
            "client_secret={invisible:?}"
        );
    }

    // Clamping does not turn an invisible-only value into a present credential.
    let mut clamped = config();
    clamped.client_id = "\u{200b}".to_string();
    clamp_auth_config(&mut clamped);
    assert_eq!(
        validate_config(&clamped),
        Err(AuthError::MissingField("client_id"))
    );

    // Controls: visible text around a Cf character is still present, and an
    // ordinary whitespace-only value keeps its existing classification.
    let mut present = config();
    present.client_id = "\u{200b}user.1234\u{200b}".to_string();
    assert_eq!(validate_config(&present), Ok(()));
    let mut whitespace = config();
    whitespace.client_secret = SecretString::from(" \t\n".to_string());
    assert_eq!(
        validate_config(&whitespace),
        Err(AuthError::MissingField("client_secret"))
    );
}

#[test]
fn master_key_derive_success_path_is_deterministic() {
    // The rejection arm is pinned by `weak_kdf_is_rejected_by_the_real_derive`;
    // this covers the *success* arm of the same production call (auth.rs:1192)
    // with a policy whose minimum accepts a cheap two-iteration PBKDF2 KDF.
    // `derive` is pure: equal inputs must yield an equal key (observable via
    // `password_hash`), and changing any input must change it. No RNG, network
    // or clock is involved, so the assertions are fully deterministic.
    let cheap = KdfPolicy {
        pbkdf2_min_iterations: 2,
        ..KdfPolicy::default()
    };
    let kdf = Kdf::Pbkdf2 { iterations: 2 };
    let password = SecretString::from("correct horse".to_string());
    let email = "alice@example.com";

    let first = MasterKey::derive(&password, email, &kdf, &cheap)
        .expect("a policy-valid KDF must derive a master key");
    let second = MasterKey::derive(&password, email, &kdf, &cheap)
        .expect("the same inputs must derive again");
    let baseline = first.password_hash(&password);
    assert_eq!(
        baseline.expose_secret(),
        second.password_hash(&password).expose_secret(),
        "derive must be deterministic for identical inputs"
    );

    // The derived key really depends on every input, so the equality above is
    // not a constant-valued stub. Each variant uses a policy-valid iteration
    // count and the same cheap policy.
    let other_password = SecretString::from("correct horses".to_string());
    let changed = [
        (
            "password",
            MasterKey::derive(&other_password, email, &kdf, &cheap).unwrap(),
            &other_password,
        ),
        (
            "email",
            MasterKey::derive(&password, "bob@example.com", &kdf, &cheap).unwrap(),
            &password,
        ),
        (
            "kdf",
            MasterKey::derive(&password, email, &Kdf::Pbkdf2 { iterations: 3 }, &cheap).unwrap(),
            &password,
        ),
    ];
    for (label, key, pw) in changed {
        assert_ne!(
            baseline.expose_secret(),
            key.password_hash(pw).expose_secret(),
            "changing {label} must change the derived key"
        );
    }
}

#[test]
fn invisible_only_server_url_is_an_invalid_url_not_a_missing_field() {
    // Unlike the credential fields, `server_url` uses `trim().is_empty()` for
    // its missing-field check (auth.rs:722). Unicode Cf/Cc are not whitespace,
    // so an invisible-only value reaches the URL parser and is classified as
    // InvalidServerUrl (with the parser detail), not MissingField. Pin that
    // classification so a pasted zero-width space cannot be mistaken for an
    // unset server; the credential fields reject the same text as missing.
    for invisible in [
        "\u{200b}",
        "\u{feff}",
        "\u{200d}\u{2060}",
        "\u{0}",
        "\u{7f}",
        "\u{9f}",
    ] {
        assert!(
            !invisible.trim().is_empty(),
            "premise: trim keeps Cf/Cc: {invisible:?}"
        );
        assert!(
            !is_blocked_server_url_without_dns(invisible),
            "a scheme-less value is not a blocked host: {invisible:?}"
        );
        let mut value = config();
        value.server_url = invisible.to_string();
        let error = validate_config(&value).unwrap_err();
        assert_eq!(error, AuthError::InvalidServerUrl, "{invisible:?}");
        assert!(
            matches!(&error, AuthError::InvalidServerUrlDetail(_)),
            "the parser detail must survive: {invisible:?} -> {error:?}"
        );
        assert!(error.status_message().contains("サーバー URL が不正です"));
    }

    // Invisible characters in the path do not move the host out of a blocked
    // range: the SSRF classifier reads only `url.host_str()` (auth.rs:658-670).
    for value in [
        "http://169.254.169.254/\u{200b}latest",
        "http://metadata.google.internal/\u{200b}latest",
    ] {
        assert!(is_blocked_server_url_without_dns(value), "{value:?}");
    }
}

#[test]
fn invisible_only_email_is_an_invalid_email_not_a_missing_field() {
    // Symmetric with `invisible_only_server_url_is_an_invalid_url_not_a_missing_field`
    // above: `validate_config` uses `email.trim().is_empty()` first (auth.rs:738),
    // and `trim()` removes neither Unicode Cf nor Cc controls. A whole address
    // made only of invisible characters therefore reaches `valid_email` and is
    // classified as InvalidEmail, never MissingField -- just as the URL field
    // reaches its parser and reports InvalidServerUrl.
    for invisible in [
        "\u{200b}",
        "\u{feff}",
        "\u{200d}\u{2060}",
        "\u{ad}",
        "\u{0}",
        "\u{1f}",
        "\u{7f}",
        "\u{80}",
        "\u{9f}",
        " \u{200b}\u{0}\t",
    ] {
        assert!(
            !invisible.trim().is_empty(),
            "premise: trim keeps Cf/Cc: {invisible:?}"
        );
        assert!(!valid_email(invisible), "{invisible:?}");
        let mut value = config();
        value.email = invisible.to_string();
        assert_eq!(
            validate_config(&value),
            Err(AuthError::InvalidEmail),
            "email={invisible:?}"
        );
    }

    // Controls: an embedded invisible character is malformed too, a genuinely
    // blank address keeps its MissingField classification, and the URL field
    // takes the symmetric InvalidServerUrl path for the same invisible text.
    assert!(!valid_email("alice\u{200b}@example.com"));
    let mut embedded = config();
    embedded.email = "alice\u{200b}@example.com".into();
    assert_eq!(validate_config(&embedded), Err(AuthError::InvalidEmail));

    let mut blank = config();
    blank.email = " \t\n\u{3000}".into();
    assert_eq!(
        validate_config(&blank),
        Err(AuthError::MissingField("email"))
    );

    for invisible in ["\u{200b}", "\u{0}"] {
        let mut url = config();
        url.server_url = invisible.to_string();
        assert_eq!(validate_config(&url), Err(AuthError::InvalidServerUrl));
    }
}

#[test]
fn http_200_with_a_valid_sync_body_uses_the_live_response() {
    let _lock = crate::limits::env_lock();
    let (_temp, _env) = SyncRouteEnvGuard::isolated();
    // A fresh XDG cache root holds no cache, so a successful return can only
    // come from the live 200 path (auth.rs:1183-1191).
    let live = r#"{"profile":{"id":"live-user"},"folders":[],"ciphers":[]}"#;
    let (base, server) = loopback_login_server("HTTP/1.1 200 OK", live);

    let mut auth_config = config();
    auth_config.server_url = base;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a Tokio runtime for the loopback HTTP client");
    let vault = runtime
        .block_on(authenticate(&auth_config, "r2-core-153-live"))
        .expect("a valid 200 sync must be used directly");

    let seen = server.join().expect("the loopback server must finish");
    assert_eq!(seen.len(), 3, "prelogin, token and sync must all be sent");
    assert!(
        seen[0].starts_with("POST /identity/accounts/prelogin"),
        "{seen:?}"
    );
    assert!(
        seen[1].starts_with("POST /identity/connect/token"),
        "{seen:?}"
    );
    assert!(seen[2].starts_with("GET /api/sync"), "{seen:?}");
    assert!(
        !vault.from_cache,
        "auth.rs:1190-1191 must clear the flag on a live 200"
    );
    assert_eq!(vault.sync.user_id(), "live-user");
}
