use super::*;

#[test]
fn error_messages_are_present() {
    for error in [
        UnlockError::MissingProtectedKey,
        UnlockError::UnlockFailed("detail".into()),
        UnlockError::ApplySyncFailed("detail".into()),
        UnlockError::ImportFailed("detail".into()),
    ] {
        assert!(!error.message().is_empty(), "{error:?}");
    }
    for error in [
        AuthError::MissingField("email"),
        AuthError::InvalidServerUrl,
        AuthError::BlockedServerUrl,
        AuthError::InvalidEmail,
        AuthError::ClientSetup,
        AuthError::Prelogin,
        AuthError::Login,
        AuthError::Sync,
        AuthError::KdfRejected,
        AuthError::Timeout,
    ] {
        assert!(!error.message().is_empty());
        assert!(!error.to_string().is_empty());
    }
}

#[test]
fn clamp_caps_every_field_without_reporting_an_error() {
    let mut value = AuthConfig {
        server_url: format!(
            "https://vault.example.com/{}",
            "s".repeat(MAX_SERVER_URL_LEN)
        ),
        client_id: "i".repeat(MAX_CLIENT_ID_LEN + 10),
        client_secret: SecretString::from("x".repeat(MAX_CLIENT_SECRET_LEN + 10)),
        // Truncation keeps the leading prefix, so put the valid address at the
        // front and pad the domain tail; the capped result stays deliverable.
        email: format!("a@example.com{}", "b".repeat(MAX_EMAIL_LEN)),
        master_password: SecretString::from("p".repeat(MAX_MASTER_PASSWORD_LEN + 10)),
    };

    clamp_auth_config(&mut value);

    assert_eq!(value.server_url.chars().count(), MAX_SERVER_URL_LEN);
    assert_eq!(value.client_id.chars().count(), MAX_CLIENT_ID_LEN);
    assert_eq!(
        value.client_secret.expose_secret().chars().count(),
        MAX_CLIENT_SECRET_LEN
    );
    assert_eq!(value.email.chars().count(), MAX_EMAIL_LEN);
    assert_eq!(
        value.master_password.expose_secret().chars().count(),
        MAX_MASTER_PASSWORD_LEN
    );
    // The retained text is the original prefix, not a substituted value.
    assert!(value.client_id.chars().all(|ch| ch == 'i'));
    assert!(value
        .client_secret
        .expose_secret()
        .chars()
        .all(|ch| ch == 'x'));
    // Truncation keeps the config usable; no length-only AuthError is raised.
    assert_eq!(validate_config(&value), Ok(()));

    // Re-applying the cap is a no-op.
    let before = (
        value.server_url.clone(),
        value.client_id.clone(),
        value.client_secret.expose_secret().to_string(),
        value.email.clone(),
        value.master_password.expose_secret().to_string(),
    );
    clamp_auth_config(&mut value);
    assert_eq!(
        (
            value.server_url.as_str(),
            value.client_id.as_str(),
            value.client_secret.expose_secret(),
            value.email.as_str(),
            value.master_password.expose_secret(),
        ),
        (
            before.0.as_str(),
            before.1.as_str(),
            before.2.as_str(),
            before.3.as_str(),
            before.4.as_str(),
        )
    );
}

#[test]
fn auth_error_other_keeps_its_text_until_the_ui_boundary() {
    // `AuthError::Other` is the honest fallback for failures this small enum
    // cannot describe. Its text is the Display/message/status value and is
    // kept when converting to `AppError`. The reverse conversion cannot keep
    // an owned String because `AuthError::Other` holds `&'static str`, so it
    // falls back to the generic message rather than mislabelling the failure
    // as a known family (auth.rs:206-236, 238-280).
    let error = AuthError::Other("unexpected OS RNG failure");
    assert_eq!(error.message(), "unexpected OS RNG failure");
    assert_eq!(error.to_string(), "unexpected OS RNG failure");
    assert_eq!(error.status_message(), "unexpected OS RNG failure");
    assert_eq!(error, AuthError::Other("unexpected OS RNG failure"));
    assert_ne!(error, AuthError::Other("different text"));
    assert_ne!(error, AuthError::Sync);

    let app = AppError::from(error.clone());
    assert!(matches!(&app, AppError::Other(text) if text == "unexpected OS RNG failure"));
    let restored = AuthError::from(app);
    assert_eq!(
        restored,
        AuthError::Other(crate::error::OTHER_ERROR_MESSAGE)
    );
    assert_ne!(restored, AuthError::Sync);
}

#[test]
fn boxed_cause_new_keeps_the_source_chain() {
    use crate::error::BoxedCause;
    use std::fmt;

    #[derive(Debug)]
    struct Inner(&'static str);
    impl fmt::Display for Inner {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Inner {}

    #[derive(Debug)]
    struct Outer(Inner);
    impl fmt::Display for Outer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("outer failure")
        }
    }
    impl std::error::Error for Outer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    let app = AppError::LoginCause(BoxedCause::new(Outer(Inner("inner cause"))));
    let cause = std::error::Error::source(&app).expect("typed cause");
    assert_eq!(cause.to_string(), "outer failure");
    let nested = std::error::Error::source(cause).expect("nested cause");
    assert_eq!(nested.to_string(), "inner cause");

    // `text()` deliberately flattens the chain; keep that documented contrast.
    let flat = AppError::LoginCause(BoxedCause::text("outer failure"));
    let flat_cause = std::error::Error::source(&flat).expect("text cause");
    assert!(std::error::Error::source(flat_cause).is_none());
}

#[test]
fn invalid_server_url_typed_cause_is_rendered_at_the_ui_boundary() {
    use crate::error::BoxedCause;
    use std::fmt;

    #[derive(Debug)]
    struct Inner(&'static str);
    impl fmt::Display for Inner {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Inner {}

    let app = AppError::InvalidServerUrlCause(BoxedCause::new(Inner("dns failure")));
    let cause = std::error::Error::source(&app).expect("typed cause kept by AppError");
    assert_eq!(cause.to_string(), "dns failure");

    let small = AuthError::from(app);
    assert!(
        small.status_message().contains("dns failure"),
        "{}",
        small.status_message()
    );
    // The small enum renders that detail for the status bar and now keeps the
    // typed chain in its `AuthDetail` payload (see `AuthError::source()`), so
    // the chain is still reachable after the boundary.
    let small_source = std::error::Error::source(&small).expect("typed cause kept by AuthError");
    assert_eq!(small_source.to_string(), "dns failure");
}

#[test]
fn apply_sync_failed_cause_round_trips_through_app_error() {
    use crate::error::BoxedCause;

    // `UnlockError::ApplySyncFailedCause` becomes the legacy cause-carrying
    // `AppError`, whose text is fully decorated (auth.rs:300-306). The reverse
    // conversion strips exactly that decoration (auth.rs:335-341), so the raw
    // detail and the typed cause must both survive the round trip.
    let detail = "key changed during apply_sync";
    let small = UnlockError::ApplySyncFailedCause(
        detail.to_string(),
        BoxedCause::text("openwarden key mismatch"),
    );
    let decorated = format!("同期データを取り込めません（{detail}）");
    assert_eq!(small.message(), decorated);
    assert!(std::error::Error::source(&small).is_some());

    let app = AppError::from(small.clone());
    assert!(
        matches!(&app, AppError::ApplySyncFailedCause(text, _) if text.as_str() == decorated),
        "AppError must hold the decorated status text: {app:?}"
    );
    assert_eq!(app.message(), decorated);
    assert!(std::error::Error::source(&app).is_some());

    let restored = UnlockError::from(app);
    match &restored {
        UnlockError::ApplySyncFailedCause(restored_detail, cause) => {
            assert_eq!(restored_detail.as_str(), detail);
            assert_eq!(cause.to_string(), "openwarden key mismatch");
        }
        other => panic!("cause was dropped: {other:?}"),
    }
    assert_eq!(restored.message(), decorated);
    assert_eq!(restored, UnlockError::ApplySyncFailed(detail.into()));
    assert!(std::error::Error::source(&restored).is_some());
    // Converting back adds the decoration exactly once, never twice.
    assert_eq!(AppError::from(restored).message(), decorated);
}

#[test]
fn legacy_apply_sync_cause_text_is_stripped_only_once() {
    use crate::error::BoxedCause;

    // The legacy variant stores a formatted message. `unlock_detail` removes
    // prefix and suffix as a pair (auth.rs:288-292, 335-341); an embedded copy
    // of the decoration must not be swallowed as well.
    let nested = "同期データを取り込めません（混入）";
    let app = AppError::ApplySyncFailedCause(
        format!("同期データを取り込めません（{nested}）"),
        BoxedCause::text("io failure"),
    );
    let small = UnlockError::from(app);
    assert!(
        matches!(&small, UnlockError::ApplySyncFailedCause(detail, _) if detail == nested),
        "only the outer decoration may be stripped: {small:?}"
    );
    assert!(std::error::Error::source(&small).is_some());

    // A message with the prefix but no closing suffix is kept verbatim as the
    // detail; the next conversion decorates that text exactly once.
    let truncated = "同期データを取り込めません（truncated";
    let raw = UnlockError::from(AppError::ApplySyncFailedCause(
        truncated.to_string(),
        BoxedCause::text("io failure"),
    ));
    assert_eq!(
        raw,
        UnlockError::ApplySyncFailedCause(truncated.to_string(), BoxedCause::text("io failure"))
    );
    assert_eq!(
        AppError::from(raw).message(),
        format!("同期データを取り込めません（{truncated}）")
    );
}

#[test]
fn timeout_error_round_trips_through_app_error() {
    // `Timeout` is one of the plain variants with no detail sibling, so both
    // conversion directions must preserve identity, message and equality
    // (auth.rs:53-140, 206-236, 238-280).
    let auth = AuthError::Timeout;
    let app = crate::error::AppError::from(auth.clone());
    assert!(matches!(&app, crate::error::AppError::Timeout));
    assert_eq!(app.message(), auth.message());
    assert_eq!(AuthError::from(app), auth);
    assert_eq!(auth.status_message(), "ログインがタイムアウトしました");
    assert_eq!(auth.to_string(), "ログインがタイムアウトしました");
    assert_eq!(auth, AuthError::Timeout);
    assert_ne!(auth, AuthError::Other("ログインがタイムアウトしました"));

    // The reverse direction starts from `AppError` and must not be confused
    // with a cause-carrying failure or the generic `Other` fallback.
    let from_app = AuthError::from(crate::error::AppError::Timeout);
    assert!(matches!(&from_app, AuthError::Timeout));
    assert_eq!(
        crate::error::AppError::from(from_app),
        crate::error::AppError::Timeout
    );
}

#[test]
fn auth_error_family_messages_are_fixed() {
    // `AuthError::message()` (auth.rs:144-162) is what the status bar shows;
    // pin every family so a wording change is an explicit, reviewed edit.
    for (error, expected) in [
        (AuthError::MissingField("email"), "認証情報が未入力です"),
        (
            AuthError::InvalidServerUrl,
            "サーバー URL が不正です（HTTPS または loopback の HTTP）",
        ),
        (
            AuthError::BlockedServerUrl,
            "サーバー URL が link-local アドレスを指しています",
        ),
        (AuthError::InvalidEmail, "メールアドレスの形式が不正です"),
        (
            AuthError::ClientSetup,
            "クライアントを初期化できませんでした",
        ),
        (AuthError::Prelogin, "サーバー情報の取得に失敗しました"),
        (AuthError::Login, "ログインに失敗しました"),
        (AuthError::Sync, "同期に失敗しました"),
        (AuthError::KdfRejected, "KDF 設定がポリシーで拒否されました"),
        (AuthError::Timeout, "ログインがタイムアウトしました"),
    ] {
        assert_eq!(error.message(), expected, "{error:?}");
        assert_eq!(error.to_string(), expected, "{error:?}");
    }
    // A detail-carrying sibling keeps the family message; only
    // `status_message()` may append its retained cause.
    for (detailed, plain) in [
        (
            AuthError::InvalidServerUrlDetail("why".into()),
            AuthError::InvalidServerUrl,
        ),
        (
            AuthError::ClientSetupDetail("why".into()),
            AuthError::ClientSetup,
        ),
        (AuthError::PreloginDetail("why".into()), AuthError::Prelogin),
        (AuthError::LoginDetail("why".into()), AuthError::Login),
        (AuthError::SyncDetail("why".into()), AuthError::Sync),
        (
            AuthError::KdfRejectedDetail("why".into()),
            AuthError::KdfRejected,
        ),
    ] {
        assert_eq!(detailed.message(), plain.message(), "{detailed:?}");
        assert_eq!(detailed.to_string(), plain.to_string(), "{detailed:?}");
    }
}

#[test]
fn plain_auth_errors_convert_forward_to_the_matching_app_error_variant() {
    use crate::error::AppError;

    // `AppError`'s PartialEq compares message + detail only, so equality alone
    // cannot distinguish a wrong plain variant that shares its family text.
    // Discriminants pin the exact arm of the forward conversion
    // (auth.rs:206-236); source() must stay absent because plain variants carry
    // no typed cause.
    let cases: Vec<(&str, AuthError, AppError)> = vec![
        (
            "missing_field",
            AuthError::MissingField("client_id"),
            AppError::MissingField("client_id"),
        ),
        (
            "invalid_server_url",
            AuthError::InvalidServerUrl,
            AppError::InvalidServerUrl,
        ),
        (
            "blocked_server_url",
            AuthError::BlockedServerUrl,
            AppError::BlockedServerUrl,
        ),
        (
            "invalid_email",
            AuthError::InvalidEmail,
            AppError::InvalidEmail,
        ),
        (
            "client_setup",
            AuthError::ClientSetup,
            AppError::ClientSetup,
        ),
        ("prelogin", AuthError::Prelogin, AppError::Prelogin),
        ("login", AuthError::Login, AppError::Login),
        ("sync", AuthError::Sync, AppError::Sync),
        (
            "kdf_rejected",
            AuthError::KdfRejected,
            AppError::KdfRejected,
        ),
        ("timeout", AuthError::Timeout, AppError::Timeout),
        (
            "other",
            AuthError::Other("canary"),
            AppError::Other("canary".to_string()),
        ),
    ];
    assert_eq!(cases.len(), 11);

    for (name, auth, expected) in cases {
        let family_message = auth.message().to_string();
        let converted: AppError = auth.into();
        assert_eq!(
            std::mem::discriminant(&converted),
            std::mem::discriminant(&expected),
            "{name}: wrong AppError variant"
        );
        assert_eq!(converted, expected, "{name}");
        assert_eq!(converted.message(), family_message.as_str(), "{name}");
        assert_eq!(converted.to_string(), family_message, "{name}");
        assert!(std::error::Error::source(&converted).is_none(), "{name}");
    }

    // `OtherDetail` is the owned-text exception: forward conversion maps it to
    // `AppError::Other`, keeping the rendered text (there is no typed cause to
    // retain at this boundary). Its message is the detail itself, not the sync
    // family label used by the plain cases above.
    const DETAIL: &str = "キャッシュを読み込めません（mode 0644、期待 0600）";
    let converted: AppError = AuthError::OtherDetail(DETAIL.to_string()).into();
    assert_eq!(converted, AppError::Other(DETAIL.to_string()));
    assert_eq!(converted.message(), DETAIL);
    assert_eq!(converted.to_string(), DETAIL);
    assert!(std::error::Error::source(&converted).is_none());
}

#[test]
fn plain_app_error_variants_convert_back_to_plain_auth_errors() {
    // The reverse direction (AppError -> AuthError) must map a plain variant
    // to its plain sibling, not to a `Detail` variant or the generic `Other`
    // fallback (auth.rs:238-280). `AppError` is not Clone, so each case is
    // consumed once and the expected family message is captured up front.
    let cases: Vec<(AppError, AuthError, &str)> = vec![
        (
            AppError::MissingField("server_url"),
            AuthError::MissingField("server_url"),
            "認証情報が未入力です",
        ),
        (
            AppError::InvalidServerUrl,
            AuthError::InvalidServerUrl,
            "サーバー URL が不正です（HTTPS または loopback の HTTP）",
        ),
        (
            AppError::BlockedServerUrl,
            AuthError::BlockedServerUrl,
            "サーバー URL が link-local アドレスを指しています",
        ),
        (
            AppError::InvalidEmail,
            AuthError::InvalidEmail,
            "メールアドレスの形式が不正です",
        ),
        (
            AppError::ClientSetup,
            AuthError::ClientSetup,
            "クライアントを初期化できませんでした",
        ),
        (
            AppError::Prelogin,
            AuthError::Prelogin,
            "サーバー情報の取得に失敗しました",
        ),
        (AppError::Login, AuthError::Login, "ログインに失敗しました"),
        (AppError::Sync, AuthError::Sync, "同期に失敗しました"),
        (
            AppError::KdfRejected,
            AuthError::KdfRejected,
            "KDF 設定がポリシーで拒否されました",
        ),
        (
            AppError::Timeout,
            AuthError::Timeout,
            "ログインがタイムアウトしました",
        ),
    ];
    assert_eq!(cases.len(), 10);

    for (app, expected, family_message) in cases {
        let converted = AuthError::from(app);
        assert_eq!(converted, expected, "{family_message}");
        assert_eq!(converted.message(), family_message);
        assert!(
            !matches!(
                &converted,
                AuthError::Other(_)
                    | AuthError::InvalidServerUrlDetail(_)
                    | AuthError::ClientSetupDetail(_)
                    | AuthError::PreloginDetail(_)
                    | AuthError::LoginDetail(_)
                    | AuthError::SyncDetail(_)
                    | AuthError::KdfRejectedDetail(_)
            ),
            "a plain failure must not pick up a detail sibling: {converted:?}"
        );
        // The forward direction still lands back in the same family.
        assert_eq!(AppError::from(converted).message(), family_message);
    }

    // Round trip for the owned-text exception: `AppError::Other` converts back
    // to plain `AuthError::Other`, so the detail text survives but the
    // `OtherDetail` variant does not. Equality must still separate the two
    // AuthError variants, while two identical `OtherDetail` values compare
    // equal and two different observed modes do not.
    const DETAIL: &str = "owned diagnostic text";
    let app = AppError::from(AuthError::OtherDetail(DETAIL.to_string()));
    assert_eq!(app, AppError::Other(DETAIL.to_string()));
    let back = AuthError::from(app);
    // `AuthError::Other` only holds a `&'static str`, so the reverse boundary
    // falls back to the generic message rather than leaking an owned string.
    let generic = crate::error::OTHER_ERROR_MESSAGE;
    assert_eq!(back, AuthError::Other(generic));
    assert_eq!(back.message(), generic);
    assert_eq!(back.status_message(), generic);
    assert_ne!(back, AuthError::OtherDetail(DETAIL.to_string()));
    assert_eq!(
        AuthError::OtherDetail("a".to_string()),
        AuthError::OtherDetail("a".to_string())
    );
    assert_ne!(
        AuthError::OtherDetail("a".to_string()),
        AuthError::OtherDetail("b".to_string())
    );
}

#[test]
fn missing_protected_key_round_trips_through_app_error() {
    // This variant has no detail/cause sibling, so both conversions must keep
    // the exact discriminant and status text (auth.rs:295-353).
    let small = UnlockError::MissingProtectedKey;
    let message = small.message();
    assert!(!message.is_empty());

    let app = AppError::from(small.clone());
    assert!(matches!(&app, AppError::MissingProtectedKey));
    assert_eq!(app.message(), message);
    assert!(std::error::Error::source(&app).is_none());

    let restored = UnlockError::from(app);
    assert!(matches!(&restored, UnlockError::MissingProtectedKey));
    assert_eq!(restored, UnlockError::MissingProtectedKey);
    assert_eq!(restored.message(), message);
    assert!(std::error::Error::source(&restored).is_none());

    // Also start from the plain AppError, the reverse direction.
    let from_app = UnlockError::from(AppError::MissingProtectedKey);
    assert_eq!(from_app, UnlockError::MissingProtectedKey);
    assert_eq!(AppError::from(from_app).message(), message);
}

#[test]
fn typed_cause_survives_the_auth_ui_boundary_round_trip() {
    use crate::error::{AppError, BoxedCause};

    // `AuthDetail` keeps the typed cause beside its rendered text, so every
    // cause-carrying auth family moves its whole `source()` chain across the UI
    // boundary and back. Status wording, family messages and the "cause is not
    // identity" equality rule must stay byte-for-byte unchanged.
    const OUTER: &str = "outer: HTTP 503";
    const INNER: &str = "HTTP 503";

    #[derive(Debug)]
    struct Inner(&'static str);
    impl std::fmt::Display for Inner {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Inner {}

    #[derive(Debug)]
    struct Outer(Inner);
    impl std::fmt::Display for Outer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "outer: {}", self.0)
        }
    }
    impl std::error::Error for Outer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    let cases = [
        (
            "invalid_server_url",
            AppError::InvalidServerUrlCause(BoxedCause::new(Outer(Inner(INNER)))),
            AuthError::InvalidServerUrl,
            AppError::InvalidServerUrl,
            "サーバー URL が不正です（outer: HTTP 503）",
        ),
        (
            "client_setup",
            AppError::ClientSetupCause(BoxedCause::new(Outer(Inner(INNER)))),
            AuthError::ClientSetup,
            AppError::ClientSetup,
            "クライアントを初期化できませんでした（outer: HTTP 503）",
        ),
        (
            "prelogin",
            AppError::PreloginCause(BoxedCause::new(Outer(Inner(INNER)))),
            AuthError::Prelogin,
            AppError::Prelogin,
            "サーバー情報の取得に失敗しました（outer: HTTP 503）",
        ),
        (
            "login",
            AppError::LoginCause(BoxedCause::new(Outer(Inner(INNER)))),
            AuthError::Login,
            AppError::Login,
            "ログインに失敗しました（outer: HTTP 503）",
        ),
        (
            "sync",
            AppError::SyncCause(BoxedCause::new(Outer(Inner(INNER)))),
            AuthError::Sync,
            AppError::Sync,
            "同期に失敗しました（outer: HTTP 503）",
        ),
        (
            "kdf_rejected",
            AppError::KdfRejectedCause(BoxedCause::new(Outer(Inner(INNER)))),
            AuthError::KdfRejected,
            AppError::KdfRejected,
            "KDF 設定がポリシーで拒否されました（outer: HTTP 503）",
        ),
    ];
    assert_eq!(cases.len(), 6, "all six auth cause families are pinned");

    for (name, app, plain_auth, _plain_app, expected_status) in cases {
        let typed = std::error::Error::source(&app)
            .unwrap_or_else(|| panic!("{name}: missing AppError source"));
        assert_eq!(typed.to_string(), OUTER, "{name}");
        assert_eq!(
            std::error::Error::source(typed)
                .expect("{name}: nested AppError source")
                .to_string(),
            INNER,
            "{name}"
        );

        // The reverse boundary now preserves the cause-carrying variant, so
        // compare against that variant rather than its plain family sibling.
        let expected_app = app.clone();
        let small = AuthError::from(app);
        assert_eq!(small, plain_auth, "{name}: cause is not identity");
        assert_eq!(small.message(), plain_auth.message(), "{name}");
        assert_eq!(small.status_message(), expected_status, "{name}");
        let in_ui = std::error::Error::source(&small)
            .unwrap_or_else(|| panic!("{name}: AuthError dropped the typed cause"));
        assert_eq!(in_ui.to_string(), OUTER, "{name}");
        assert_eq!(
            std::error::Error::source(in_ui)
                .expect("{name}: nested source inside AuthError")
                .to_string(),
            INNER,
            "{name}"
        );

        let restored = AppError::from(small);
        assert_eq!(
            std::mem::discriminant(&restored),
            std::mem::discriminant(&expected_app),
            "{name}: wrong AppError variant after the round trip"
        );
        assert_eq!(
            restored, expected_app,
            "{name}: cause is still not identity"
        );
        assert_eq!(restored.message(), expected_app.message(), "{name}");
        let cause = std::error::Error::source(&restored)
            .unwrap_or_else(|| panic!("{name}: no source after the round trip"));
        assert_eq!(cause.to_string(), OUTER, "{name}");
        assert_eq!(
            std::error::Error::source(cause)
                .expect("{name}: nested chain lost after the round trip")
                .to_string(),
            INNER,
            "{name}"
        );
    }
}
