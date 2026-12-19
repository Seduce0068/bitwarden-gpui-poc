use super::*;

#[test]
fn from_credentials_wraps_both_secrets_like_the_struct_literal() {
    // `ui::login_flow` builds its config through this constructor so it never
    // names `openwarden::SecretString` (ADR 2026-11-16). Pin that the wrapper
    // keeps every field and the redacted Debug rendering of the literal form.
    let built = AuthConfig::from_credentials(
        "https://vault.example.com",
        "user.1234",
        CLIENT_SECRET_CANARY,
        "alice@example.com",
        MASTER_PASSWORD_CANARY,
    );
    let literal = config();
    assert_eq!(built.server_url, literal.server_url);
    assert_eq!(built.client_id, literal.client_id);
    assert_eq!(built.email, literal.email);
    assert_eq!(
        built.client_secret.expose_secret(),
        literal.client_secret.expose_secret()
    );
    assert_eq!(
        built.master_password.expose_secret(),
        literal.master_password.expose_secret()
    );

    let rendered = format!("{built:?}");
    assert!(!rendered.contains(CLIENT_SECRET_CANARY), "{rendered}");
    assert!(!rendered.contains(MASTER_PASSWORD_CANARY), "{rendered}");
}

#[test]
fn debug_output_does_not_leak_secrets() {
    let value = config();
    let rendered = format!("{:?}", value);
    assert!(rendered.contains("[REDACTED]"), "{rendered}");
    // The debug output really contains both secret fields, so the redaction
    // assertion below has something to act on.
    assert!(rendered.contains("client_secret"), "{rendered}");
    assert!(rendered.contains("master_password"), "{rendered}");
    assert!(
        !rendered.contains(MASTER_PASSWORD_CANARY),
        "master_password value leaked: {rendered}"
    );
    assert!(
        !rendered.contains(CLIENT_SECRET_CANARY),
        "client_secret value leaked: {rendered}"
    );
    // The three non-`SecretString` fields used to be printed verbatim by the
    // derived `Debug`. Their field names must survive, but their actual values
    // must never appear in the rendering: a server URL can embed credentials,
    // and a client id or an email identifies the account.
    assert!(rendered.contains("server_url"), "{rendered}");
    assert!(rendered.contains("client_id"), "{rendered}");
    assert!(rendered.contains("email"), "{rendered}");
    assert!(
        !rendered.contains(&value.server_url),
        "server_url value leaked: {rendered}"
    );
    assert!(
        !rendered.contains(&value.client_id),
        "client_id value leaked: {rendered}"
    );
    assert!(
        !rendered.contains(&value.email),
        "email value leaked: {rendered}"
    );
}

#[test]
fn whitespace_only_secrets_are_rejected() {
    let mut value = config();
    value.client_secret = SecretString::from(" \t\n\u{3000}".to_string());
    assert_eq!(
        validate_config(&value),
        Err(AuthError::MissingField("client_secret"))
    );

    let mut value = config();
    value.master_password = SecretString::from(" \t\n\u{3000}".to_string());
    assert_eq!(
        validate_config(&value),
        Err(AuthError::MissingField("master_password"))
    );
}

#[test]
fn control_character_only_credentials_are_rejected_as_blank() {
    // Cc is not whitespace, so `trim()` alone let NUL / DEL / C1 controls
    // through. `credential_is_blank` now treats them like whitespace for every
    // credential field, matching the email guard's Cc rejection.
    for control in ['\u{0}', '\u{1}', '\u{1f}', '\u{7f}', '\u{80}', '\u{9f}'] {
        let invisible = control.to_string();

        let mut value = config();
        value.client_id = invisible.clone();
        assert_eq!(
            validate_config(&value),
            Err(AuthError::MissingField("client_id")),
            "U+{:04X}",
            control as u32
        );

        let mut value = config();
        value.client_secret = SecretString::from(invisible.clone());
        assert_eq!(
            validate_config(&value),
            Err(AuthError::MissingField("client_secret")),
            "U+{:04X}",
            control as u32
        );

        let mut value = config();
        value.master_password = SecretString::from(invisible);
        assert_eq!(
            validate_config(&value),
            Err(AuthError::MissingField("master_password")),
            "U+{:04X}",
            control as u32
        );
    }
}

#[test]
fn secret_clamp_never_splits_a_utf8_character() {
    let long = "あ".repeat(MAX_CLIENT_SECRET_LEN + 2);
    let mut secret = SecretString::from(long.clone());
    super::truncate_secret_to_limit(&mut secret, MAX_CLIENT_SECRET_LEN);

    let clamped = secret.expose_secret();
    assert_eq!(clamped.chars().count(), MAX_CLIENT_SECRET_LEN);
    assert_eq!(clamped, "あ".repeat(MAX_CLIENT_SECRET_LEN));
    // `s.is_char_boundary(s.len())` is vacuously true; pin the observable
    // truncation instead: exact byte length and a complete final scalar.
    assert_eq!(clamped.len(), MAX_CLIENT_SECRET_LEN * 'あ'.len_utf8());
    assert!(clamped.ends_with('あ'));
    // The caller's original string is untouched by the SecretString clamp.
    assert_eq!(long.chars().count(), MAX_CLIENT_SECRET_LEN + 2);

    let mut two = SecretString::from("あい".to_string());
    super::truncate_secret_to_limit(&mut two, 1);
    assert_eq!(two.expose_secret(), "あ");
    super::truncate_secret_to_limit(&mut two, 0);
    assert!(two.expose_secret().is_empty());
}

#[test]
fn secret_clamp_is_a_no_op_when_the_value_fits() {
    // `char_boundary_at` returns None for a value at or under the limit, so
    // truncate_secret_to_limit returns before replacing the buffer
    // (auth.rs:380-386). The same SecretString instance and its contents must
    // survive unchanged — in particular, no zeroizing of an in-bounds secret.
    let mut secret = SecretString::from("short-secret".to_string());
    super::truncate_secret_to_limit(&mut secret, 100);
    assert_eq!(secret.expose_secret(), "short-secret");

    // Exactly at the limit is still a no-op (the boundary is just past the end).
    let at_limit = "あ".repeat(10);
    let mut secret = SecretString::from(at_limit.clone());
    super::truncate_secret_to_limit(&mut secret, 10);
    assert_eq!(secret.expose_secret(), at_limit);
}

#[test]
fn api_key_trims_surrounding_whitespace_from_both_credentials() {
    let mut value = config();
    value.client_id = "  user.1234\t".to_string();
    value.client_secret = SecretString::from(" \tsecret-value\n".to_string());

    let api_key = super::api_key_from(&value);

    assert_eq!(api_key.client_id, "user.1234");
    assert_eq!(api_key.client_secret.expose_secret(), "secret-value");
    // The helper builds a fresh key; the caller's config is unchanged.
    assert_eq!(value.client_id, "  user.1234\t");
    assert_eq!(value.client_secret.expose_secret(), " \tsecret-value\n");
    // Validation trims too, so a padded-but-present secret stays acceptable.
    assert_eq!(validate_config(&value), Ok(()));
}

#[test]
fn authenticate_with_timeout_clamps_a_copy_and_leaves_the_caller_untouched() {
    fn snapshot(config: &AuthConfig) -> (String, String, String, String, String) {
        (
            config.server_url.clone(),
            config.client_id.clone(),
            config.client_secret.expose_secret().to_string(),
            config.email.clone(),
            config.master_password.expose_secret().to_string(),
        )
    }

    // An empty client id fails validation deterministically on the clamped
    // copy, so this test never touches the network. All other fields are
    // deliberately over-long: if the function clamped `config` in place they
    // would be shortened, which this assertion forbids (auth.rs:998-1004).
    let mut original = config();
    original.server_url = "http://127.0.0.1:8080".into();
    original.client_id.clear();
    original.client_secret = SecretString::from("x".repeat(MAX_CLIENT_SECRET_LEN + 10));
    original.email = format!("a@example.com{}", "b".repeat(MAX_EMAIL_LEN));
    original.master_password = SecretString::from("p".repeat(MAX_MASTER_PASSWORD_LEN + 10));
    let before = snapshot(&original);

    let result = smol::block_on(authenticate_with_timeout(
        &original,
        "device",
        std::time::Duration::ZERO,
    ));
    assert_eq!(result.err(), Some(AuthError::MissingField("client_id")));
    assert_eq!(snapshot(&original), before, "caller config was mutated");
}

#[test]
fn the_clamped_copy_is_what_validation_sees() {
    // An over-long email is rejected by `validate_config`, but the private
    // copy is clamped first. With a loopback URL and a zero budget the call
    // must therefore reach the timeout race instead of returning InvalidEmail.
    // This also proves the clamp is not merely a no-op copy.
    let mut original = config();
    original.server_url = "http://127.0.0.1:8080".into();
    original.email = format!("a@example.com{}", "b".repeat(MAX_EMAIL_LEN));
    assert_eq!(validate_config(&original), Err(AuthError::InvalidEmail));

    let before_email = original.email.clone();
    let result = timeout_runtime().block_on(authenticate_with_timeout(
        &original,
        "device",
        std::time::Duration::ZERO,
    ));
    assert_eq!(result.err(), Some(AuthError::Timeout));
    assert_eq!(original.email, before_email);
}

#[test]
fn whitespace_only_server_url_and_email_are_missing_fields() {
    // `validate_config` checks `.trim().is_empty()` for the two text fields
    // that live in Settings (auth.rs:737,746). A whitespace-only value is a
    // missing field, not an InvalidServerUrl / InvalidEmail failure.
    let mut value = config();
    value.server_url = " \t\n\u{3000}".into();
    assert_eq!(
        validate_config(&value),
        Err(AuthError::MissingField("server_url"))
    );

    let mut value = config();
    value.email = " \t\n\u{3000}".into();
    assert_eq!(
        validate_config(&value),
        Err(AuthError::MissingField("email"))
    );

    // The same check tolerates padding around an otherwise valid value: the
    // trimmed form is what later reaches `ServerUrls` / `valid_email`.
    let mut padded = config();
    padded.server_url = "  https://vault.example.com  ".into();
    padded.email = "  alice@example.com  ".into();
    assert_eq!(validate_config(&padded), Ok(()));
}

#[test]
fn auth_config_needs_drop_to_zeroize_credential_bearing_fields() {
    assert!(
        std::mem::needs_drop::<AuthConfig>(),
        "AuthConfig must run Drop to zeroize credential-bearing fields"
    );
    let cfg = AuthConfig::from_credentials(
        "https://user:pass@vault.example.com/?token=secret",
        "user.1234",
        "super-secret-api-key",
        "alice@example.com",
        "correct-horse-battery-staple",
    );
    let debug = format!("{cfg:?}");
    assert!(!debug.contains("user:pass"), "{debug}");
    assert!(!debug.contains("token=secret"), "{debug}");
    assert!(!debug.contains("user.1234"), "{debug}");
    assert!(!debug.contains("super-secret-api-key"), "{debug}");
    assert!(!debug.contains("alice@example.com"), "{debug}");
    assert!(!debug.contains("correct-horse-battery-staple"), "{debug}");
    drop(cfg);
}
