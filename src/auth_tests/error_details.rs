use super::*;

#[test]
fn unrelated_errors_are_not_relabeled_as_domain_failures() {
    let unexpected = AppError::RandomUnavailable;
    assert_eq!(
        AuthError::from(unexpected.clone()).message(),
        OTHER_ERROR_MESSAGE,
        "an OS RNG failure must be reported as an unexpected failure"
    );
    assert_eq!(
        UnlockError::from(unexpected.clone()).message(),
        unexpected.message(),
        "UnlockError owns its detail, so the original message must survive"
    );
}

#[test]
fn missing_field_status_message_names_the_offending_field() {
    for field in [
        "server_url",
        "client_id",
        "client_secret",
        "email",
        "master_password",
    ] {
        let error = AuthError::MissingField(field);
        assert_eq!(error.message(), "認証情報が未入力です");
        let status = error.status_message();
        assert!(status.contains(field), "{status}");
        assert!(status.contains(error.message()), "{status}");
    }
}

#[test]
fn login_cause_detail_survives_conversion_to_auth_error() {
    use crate::error::BoxedCause;

    let app = AppError::LoginCause(BoxedCause::text("login returned HTTP 400 (invalid_client)"));
    let small = AuthError::from(app);
    assert_eq!(small.message(), AuthError::Login.message());
    assert!(small.status_message().contains("invalid_client"));

    // Converting back keeps the detail as a cause instead of collapsing to the
    // plain `Login` variant; `AppError`'s PartialEq still treats both as equal.
    let restored = AppError::from(small);
    assert!(matches!(&restored, AppError::LoginCause(_)));
    assert!(std::error::Error::source(&restored).is_some());
    assert_eq!(restored, AppError::Login);
}

#[test]
fn sync_cause_detail_survives_conversion_to_auth_error() {
    use crate::error::BoxedCause;

    let small = AuthError::from(AppError::SyncCause(BoxedCause::text("HTTP timeout")));
    assert_eq!(small.message(), AuthError::Sync.message());
    assert!(small.status_message().contains("HTTP timeout"));

    let from_parse = AuthError::from(AppError::InvalidLoginCause(
        "bad sync key casing".into(),
        BoxedCause::text("bad sync key casing"),
    ));
    assert_eq!(from_parse.message(), AuthError::Sync.message());
    assert!(from_parse.status_message().contains("bad sync key casing"));
}

#[test]
fn invalid_server_url_cause_detail_survives_conversion_to_auth_error() {
    use crate::error::BoxedCause;

    let app = AppError::InvalidServerUrlCause(BoxedCause::text("URL scheme must be https"));
    let small = AuthError::from(app);
    assert_eq!(small.message(), AuthError::InvalidServerUrl.message());
    assert!(
        small.status_message().contains("URL scheme must be https"),
        "{}",
        small.status_message()
    );
    assert!(
        matches!(
            &small,
            AuthError::InvalidServerUrlDetail(detail)
                if detail.as_str() == "URL scheme must be https"
        ),
        "the parser detail must survive: {small:?}"
    );

    // The detail variant is the same failure as the plain one and converts
    // back to a cause-carrying AppError instead of dropping the context.
    assert_eq!(small, AuthError::InvalidServerUrl);
    let restored = AppError::from(small);
    assert!(matches!(&restored, AppError::InvalidServerUrlCause(_)));
    assert!(std::error::Error::source(&restored).is_some());
    assert_eq!(restored, AppError::InvalidServerUrl);
}

#[test]
fn client_setup_cause_detail_survives_conversion_to_auth_error() {
    use crate::error::BoxedCause;

    let app = AppError::ClientSetupCause(BoxedCause::text("client id rejected"));
    let small = AuthError::from(app);
    assert_eq!(small.message(), AuthError::ClientSetup.message());
    assert!(
        small.status_message().contains("client id rejected"),
        "{}",
        small.status_message()
    );
    assert_eq!(small, AuthError::ClientSetup);

    let restored = AppError::from(small);
    assert!(matches!(&restored, AppError::ClientSetupCause(_)));
    assert!(std::error::Error::source(&restored).is_some());
    assert_eq!(restored, AppError::ClientSetup);
}

#[test]
fn validate_config_keeps_the_url_parser_detail_variant() {
    let mut value = config();
    value.server_url = "http://vault.example.com".into();
    let error = validate_config(&value).unwrap_err();

    // The family comparison still holds, but the returned value now carries
    // the parser's reason instead of collapsing to the bare plain variant.
    assert_eq!(error, AuthError::InvalidServerUrl);
    assert!(
        matches!(&error, AuthError::InvalidServerUrlDetail(_)),
        "the URL parser detail must survive: {error:?}"
    );
    // The family message already ends in a parenthetical hint, so the detail
    // replaces that hint instead of producing two adjacent `（）` groups.
    let status = error.status_message();
    assert!(status.starts_with("サーバー URL が不正です（"), "{status}");
    assert!(
        !status.contains("HTTPS または loopback の HTTP"),
        "{status}"
    );
    assert!(!status.contains("）（"), "{status}");
}

#[test]
fn auth_detail_variants_compare_equal_to_plain_siblings() {
    // Cause/detail context is diagnostic, never part of failure identity.
    for (detailed, plain) in [
        (
            AuthError::InvalidServerUrlDetail("a".into()),
            AuthError::InvalidServerUrl,
        ),
        (
            AuthError::ClientSetupDetail("b".into()),
            AuthError::ClientSetup,
        ),
        (AuthError::LoginDetail("c".into()), AuthError::Login),
        (AuthError::SyncDetail("d".into()), AuthError::Sync),
    ] {
        assert_eq!(detailed, plain);
        assert_eq!(plain, detailed);
        assert_eq!(detailed.message(), plain.message());
    }
    assert_eq!(
        AuthError::InvalidServerUrlDetail("a".into()),
        AuthError::InvalidServerUrlDetail("b".into())
    );
    assert_ne!(AuthError::ClientSetup, AuthError::InvalidServerUrl);
    assert_ne!(
        AuthError::MissingField("email"),
        AuthError::MissingField("url")
    );
}

#[test]
fn prelogin_is_reflexive_and_keeps_its_detail() {
    assert_eq!(AuthError::Prelogin, AuthError::Prelogin);
    assert_eq!(
        AuthError::PreloginDetail("server unavailable".into()),
        AuthError::Prelogin
    );
    assert_eq!(
        AuthError::PreloginDetail("server unavailable".into()).message(),
        AuthError::Prelogin.message()
    );
    assert!(AuthError::PreloginDetail("server unavailable".into())
        .status_message()
        .contains("server unavailable"));
    let app: crate::error::AppError = AuthError::PreloginDetail("server unavailable".into()).into();
    assert!(matches!(app, crate::error::AppError::PreloginCause(_)));
    assert!(std::error::Error::source(&app).is_some());
}

#[test]
fn empty_detail_variants_do_not_add_empty_parentheses() {
    let cases = [
        AuthError::InvalidServerUrlDetail(String::new().into()),
        AuthError::ClientSetupDetail(String::new().into()),
        AuthError::PreloginDetail(String::new().into()),
        AuthError::LoginDetail(String::new().into()),
        AuthError::SyncDetail(String::new().into()),
        AuthError::KdfRejectedDetail(String::new().into()),
    ];
    for error in cases {
        let status = error.status_message();
        assert_eq!(status, error.message(), "{error:?}");
        assert!(!status.contains("（）"), "{status}");
    }
}

#[test]
fn plain_invalid_login_uses_the_same_sync_detail_arm_as_the_cause_variant() {
    use crate::error::BoxedCause;

    // auth.rs:266-268 matches both `AppError::InvalidLogin` and
    // `AppError::InvalidLoginCause` in one arm. The plain form must keep the
    // parse detail and classify as a retryable Sync failure, exactly like its
    // cause-carrying sibling.
    const DETAIL: &str = "bad sync key casing";
    let plain = AuthError::from(AppError::InvalidLogin(DETAIL.to_string()));
    let caused = AuthError::from(AppError::InvalidLoginCause(
        DETAIL.to_string(),
        BoxedCause::text(DETAIL),
    ));

    assert_eq!(plain, AuthError::Sync);
    assert_eq!(plain, caused);
    assert_eq!(caused, plain);
    assert_eq!(plain.message(), AuthError::Sync.message());
    assert!(
        plain.status_message().contains(DETAIL),
        "{}",
        plain.status_message()
    );
    assert_eq!(plain.status_message(), caused.status_message());
}

#[test]
fn other_detail_display_agrees_with_status_message() {
    const DETAIL: &str = "キャッシュを読み込めません（mode 0644、期待 0600）";
    let error = AuthError::OtherDetail(DETAIL.to_string());
    // Display must not hide the observed mode behind the generic sync family:
    // it delegates to `status_message()` for this owned-detail variant.
    assert_eq!(error.to_string(), error.status_message());
    assert!(error.to_string().contains("mode 0644"));
    assert!(error.to_string().contains("期待 0600"));
    // The family label stays a cheap, separate accessor with no runtime text,
    // so the two roles cannot be confused by callers.
    assert_eq!(error.family_message(), AuthError::Sync.message());
    assert_eq!(error.message(), error.family_message());
    let empty = AuthError::OtherDetail(String::new());
    assert_eq!(empty.to_string(), empty.status_message());
    assert_eq!(empty.to_string(), AuthError::Sync.message());
    // Every other variant keeps its family label in Display, including the
    // six cause-carrying siblings pinned by the existing wording tests.
    assert_eq!(
        AuthError::LoginDetail("x".into()).to_string(),
        AuthError::Login.message()
    );
}

#[test]
fn sync_detail_round_trips_through_app_error_with_its_cause() {
    use crate::error::AppError;

    const DETAIL: &str = "sync: unexpected key casing";
    let small = AuthError::SyncDetail(DETAIL.to_string().into());
    assert_eq!(small.message(), AuthError::Sync.message());
    assert_eq!(
        small,
        AuthError::Sync,
        "the cause is diagnostic, not identity"
    );

    // AuthError -> AppError keeps the typed cause reachable via source().
    let app = AppError::from(small);
    assert!(
        matches!(&app, AppError::SyncCause(cause) if cause.to_string() == DETAIL),
        "the detail must become the AppError cause: {app:?}"
    );
    assert!(std::error::Error::source(&app).is_some());
    assert_eq!(app.message(), AuthError::Sync.message());
    assert_eq!(app, AppError::Sync);

    // ...and back again without losing the text the status bar shows.
    let restored = AuthError::from(app);
    assert!(
        matches!(&restored, AuthError::SyncDetail(detail) if detail == DETAIL),
        "the detail must survive both conversions: {restored:?}"
    );
    assert_eq!(
        restored.status_message(),
        format!("同期に失敗しました（{DETAIL}）")
    );

    let empty = AppError::from(AuthError::SyncDetail(String::new().into()));
    assert!(matches!(empty, AppError::SyncCause(_)));
    assert!(std::error::Error::source(&empty).is_some());
}

#[test]
fn plain_auth_error_variants_render_the_same_status_and_family_message() {
    // `status_message()` (auth.rs:186-212) appends text only for `MissingField`
    // and for non-empty `Detail` variants, plus the metadata-aware
    // `BlockedServerUrl` exception pinned below. Every other plain variant must
    // fall through to `message()` unchanged, including `Other`'s
    // owned-by-reference family text. `to_string()` uses the same `message()`.
    let plain = [
        AuthError::InvalidServerUrl,
        AuthError::InvalidEmail,
        AuthError::ClientSetup,
        AuthError::Prelogin,
        AuthError::Login,
        AuthError::Sync,
        AuthError::KdfRejected,
        AuthError::Timeout,
        AuthError::Other("unclassified failure"),
    ];
    for error in plain {
        assert_eq!(error.status_message(), error.message(), "{error:?}");
        assert_eq!(error.status_message(), error.to_string(), "{error:?}");
    }
    // `BlockedServerUrl` is the deliberate exception: its status text also
    // names metadata addresses, while `message()` keeps the family wording
    // shared with `AppError` (error.rs) and `Display`.
    assert_eq!(
        AuthError::BlockedServerUrl.status_message(),
        "サーバー URL が link-local またはメタデータアドレスを指しています"
    );
    assert_ne!(
        AuthError::BlockedServerUrl.status_message(),
        AuthError::BlockedServerUrl.message()
    );
    // The decorated families really do differ, so the assertions above are not
    // vacuous: a stub that always returned `message()` would fail these two.
    assert_ne!(
        AuthError::MissingField("email").status_message(),
        AuthError::MissingField("email").message()
    );
    assert_ne!(
        AuthError::LoginDetail("invalid_client".into()).status_message(),
        AuthError::Login.message()
    );
}

#[test]
fn prelogin_cause_converts_forward_to_prelogin_detail() {
    use crate::error::{AppError, BoxedCause};

    // The AppError -> AuthError direction (auth.rs:256) must keep the
    // rendered cause in `PreloginDetail`; the sibling conversion and the
    // reflexive equality are covered by `prelogin_is_reflexive_and_keeps_its_detail`.
    const DETAIL: &str = "prelogin: TLS handshake failed";
    let app = AppError::PreloginCause(BoxedCause::text(DETAIL));
    assert!(
        std::error::Error::source(&app).is_some(),
        "premise: typed cause"
    );

    let small = AuthError::from(app);
    assert!(
        matches!(&small, AuthError::PreloginDetail(detail) if detail == DETAIL),
        "the cause text must survive the UI boundary: {small:?}"
    );
    assert_eq!(
        small,
        AuthError::Prelogin,
        "the cause is diagnostic, not identity"
    );
    assert_eq!(small.message(), AuthError::Prelogin.message());
    assert_eq!(small.to_string(), AuthError::Prelogin.message());
    assert_eq!(
        small.status_message(),
        format!("{}（{DETAIL}）", AuthError::Prelogin.message())
    );
    // The typed cause survives inside `AuthDetail` and is exposed through
    // `AuthError::source()`, not just after converting back to `AppError`.
    let small_source = std::error::Error::source(&small).expect("typed cause kept by AuthError");
    assert_eq!(small_source.to_string(), DETAIL);

    // Converting back restores a cause-carrying AppError with the same text.
    let restored = AppError::from(small);
    assert!(
        matches!(&restored, AppError::PreloginCause(cause) if cause.to_string() == DETAIL),
        "the detail must become the cause again: {restored:?}"
    );
    assert!(std::error::Error::source(&restored).is_some());
    assert_eq!(restored, AppError::Prelogin);

    // A typed (non-text) cause is rendered the same way at the UI boundary.
    #[derive(Debug)]
    struct Inner(&'static str);
    impl std::fmt::Display for Inner {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Inner {}
    let typed = AppError::PreloginCause(BoxedCause::new(Inner("connection refused")));
    let typed_small = AuthError::from(typed);
    assert!(
        typed_small.status_message().contains("connection refused"),
        "{}",
        typed_small.status_message()
    );
    assert_eq!(typed_small, AuthError::Prelogin);

    // An empty cause still selects the Detail variant but adds no decoration.
    let empty = AuthError::from(AppError::PreloginCause(BoxedCause::text("")));
    assert!(matches!(&empty, AuthError::PreloginDetail(detail) if detail.is_empty()));
    assert_eq!(empty.status_message(), AuthError::Prelogin.message());
    assert_eq!(empty, AuthError::Prelogin);
}

#[test]
fn empty_causes_keep_the_family_message_for_the_five_non_url_details() {
    use crate::error::{AppError, BoxedCause};

    // The five non-URL detail families share `cause_status`: an empty cause
    // adds no `（…）` suffix, a non-empty one adds exactly one group.
    let empty = [
        (
            AppError::ClientSetupCause(BoxedCause::text("")),
            AuthError::ClientSetup,
        ),
        (
            AppError::PreloginCause(BoxedCause::text("")),
            AuthError::Prelogin,
        ),
        (AppError::LoginCause(BoxedCause::text("")), AuthError::Login),
        (AppError::SyncCause(BoxedCause::text("")), AuthError::Sync),
        (
            AppError::KdfRejectedCause(BoxedCause::text("")),
            AuthError::KdfRejected,
        ),
    ];
    assert_eq!(empty.len(), 5, "all five families are pinned");
    for (app, plain) in empty {
        let small = AuthError::from(app);
        assert_eq!(small.status_message(), plain.message(), "{small:?}");
        assert_eq!(small.status_message(), small.to_string());
        assert!(!small.status_message().contains("（）"), "{small:?}");
        assert_eq!(small, plain, "the cause is diagnostic, not identity");
    }

    let populated = [
        AppError::ClientSetupCause(BoxedCause::text("reason")),
        AppError::PreloginCause(BoxedCause::text("reason")),
        AppError::LoginCause(BoxedCause::text("reason")),
        AppError::SyncCause(BoxedCause::text("reason")),
        AppError::KdfRejectedCause(BoxedCause::text("reason")),
    ];
    for app in populated {
        let status = AuthError::from(app).status_message();
        assert!(status.contains("reason"), "{status}");
        assert_eq!(status.matches('（').count(), 1, "{status}");
        assert!(status.ends_with('）'), "{status}");
    }
}

#[test]
fn invalid_server_url_detail_replaces_the_hint_instead_of_doubling_parentheses() {
    use crate::error::{AppError, BoxedCause};

    let family = "サーバー URL が不正です（HTTPS または loopback の HTTP）";
    assert_eq!(AuthError::InvalidServerUrl.message(), family);
    let detailed = AuthError::from(AppError::InvalidServerUrlCause(BoxedCause::text(
        "bad scheme",
    )));
    assert_eq!(
        detailed.status_message(),
        "サーバー URL が不正です（bad scheme）"
    );
    assert!(!detailed
        .status_message()
        .contains("HTTPS または loopback の HTTP"));
    assert!(!detailed.status_message().contains("）（"));

    // An empty cause keeps the full family message, hint included.
    let empty = AuthError::from(AppError::InvalidServerUrlCause(BoxedCause::text("")));
    assert_eq!(empty.status_message(), family);
    assert!(!empty.status_message().contains("（）"));
    assert_eq!(empty, AuthError::InvalidServerUrl);
}

#[test]
fn detail_variants_convert_forward_to_their_cause_app_error_arms() {
    use crate::error::{AppError, BoxedCause};

    // `From<AuthError> for AppError` (auth.rs:206-236) keeps the rendered
    // detail as the typed cause for the URL, client-setup and login families.
    // Equality alone cannot distinguish the arms because `AppError`'s
    // PartialEq compares rendered messages, so pin the exact discriminant and
    // the cause reachable through `Error::source()`.
    let cases: Vec<(&str, AuthError, AppError, &str, &str)> = vec![
        (
            "invalid_server_url",
            AuthError::InvalidServerUrlDetail("parser rejected the scheme".into()),
            AppError::InvalidServerUrlCause(BoxedCause::text("parser rejected the scheme")),
            "parser rejected the scheme",
            "サーバー URL が不正です（HTTPS または loopback の HTTP）",
        ),
        (
            "client_setup",
            AuthError::ClientSetupDetail("client id rejected".into()),
            AppError::ClientSetupCause(BoxedCause::text("client id rejected")),
            "client id rejected",
            "クライアントを初期化できませんでした",
        ),
        (
            "login",
            AuthError::LoginDetail("HTTP 400 invalid_client".into()),
            AppError::LoginCause(BoxedCause::text("HTTP 400 invalid_client")),
            "HTTP 400 invalid_client",
            "ログインに失敗しました",
        ),
    ];
    assert_eq!(cases.len(), 3);

    for (name, auth, expected, detail, family) in cases {
        let converted: AppError = auth.into();
        assert_eq!(
            std::mem::discriminant(&converted),
            std::mem::discriminant(&expected),
            "{name}: wrong AppError variant"
        );
        assert_eq!(converted, expected, "{name}");
        assert_eq!(converted.message(), family, "{name}");
        let source = std::error::Error::source(&converted).map(ToString::to_string);
        assert_eq!(source.as_deref(), Some(detail), "{name}");
    }
}

#[test]
fn text_only_auth_detail_still_round_trips_as_a_text_cause() {
    use crate::error::AppError;

    // A detail built by the UI (or composed by `sync_fallback_failure`) has no
    // typed cause. `AuthDetail::into_cause` still gives it a reachable source
    // with exactly the same text, so the old text-only behaviour is preserved.
    let small = AuthError::SyncDetail("composed: cache（HTTP 503）".into());
    assert_eq!(small, AuthError::Sync);
    assert!(std::error::Error::source(&small).is_none());
    let app = AppError::from(small);
    assert!(matches!(&app, AppError::SyncCause(_)));
    let cause = std::error::Error::source(&app).expect("text cause");
    assert_eq!(cause.to_string(), "composed: cache（HTTP 503）");
    assert!(std::error::Error::source(cause).is_none());
    let back = AuthError::from(app);
    assert_eq!(
        back.status_message(),
        "同期に失敗しました（composed: cache（HTTP 503））"
    );
    assert_eq!(back, AuthError::Sync);
}

#[test]
fn cloning_a_typed_auth_detail_keeps_the_rendered_text() {
    use crate::error::{AppError, BoxedCause};

    // `AuthError` is `Clone`; `BoxedCause::clone` keeps the chain text but not
    // its concrete type (error.rs). The status wording must still be identical.
    let small = AuthError::from(AppError::LoginCause(BoxedCause::new(
        std::io::Error::other("login transport"),
    )));
    let cloned = small.clone();
    assert_eq!(cloned, small);
    assert_eq!(cloned.message(), AuthError::Login.message());
    assert_eq!(cloned.status_message(), small.status_message());
    let restored = AppError::from(cloned);
    assert_eq!(
        std::error::Error::source(&restored)
            .expect("text cause after cloning")
            .to_string(),
        "login transport"
    );
}

#[test]
fn auth_error_catch_all_flattens_every_non_auth_family_to_other() {
    use crate::error::{AppError, BoxedCause};

    // `From<AppError> for AuthError` handles the auth families explicitly and
    // sends every *other* family through its catch-all arm (auth.rs:238-280).
    // Cover one representative of each remaining layer — unlock, vault sync,
    // cache, settings, TOTP, generator and the unclassified family — so the
    // claim matches the table. Both the plain and the cause-carrying spellings
    // of the unlock families are included: none of them has an `AuthError`
    // sibling, so the typed cause must not change the catch-all verdict.
    // `InvalidLogin` is deliberately absent: its two variants map to
    // `SyncDetail` (auth.rs:266-268) and are not catch-all inputs. Every case
    // below must render the honest generic failure, never a known auth family.
    let cases: Vec<(&str, AppError)> = vec![
        ("unlock/missing key", AppError::MissingProtectedKey),
        ("unlock/failed", AppError::UnlockFailed("bad key".into())),
        (
            "unlock/failed cause",
            AppError::UnlockFailedCause("bad key".into(), BoxedCause::text("io failure")),
        ),
        ("unlock/structured", AppError::unlock_failed("bad key")),
        (
            "unlock/structured cause",
            AppError::unlock_failed_cause("bad key", BoxedCause::text("io failure")),
        ),
        ("unlock/apply sync", AppError::apply_sync_failed("bad sync")),
        (
            "unlock/apply sync cause",
            AppError::ApplySyncFailedCause("bad sync".into(), BoxedCause::text("io failure")),
        ),
        ("unlock/import", AppError::import_failed("bad import")),
        (
            "unlock/import cause",
            AppError::ImportFailedCause("bad import".into(), BoxedCause::text("io failure")),
        ),
        ("vault sync/locked", AppError::Locked),
        ("settings/too large", AppError::TooLarge),
        (
            "settings/save",
            AppError::SettingsSaveCause("save detail".into(), BoxedCause::text("io failure")),
        ),
        ("cache/invalid", AppError::InvalidCache),
        (
            "cache/parse",
            AppError::CacheParse(BoxedCause::text("bad json")),
        ),
        (
            "cache/redact",
            AppError::CacheRedact(BoxedCause::text("bad key")),
        ),
        (
            "cache/serialize",
            AppError::CacheSerialize(BoxedCause::text("serde failure")),
        ),
        ("cache/user mismatch", AppError::UserMismatch),
        ("cache/server mismatch", AppError::ServerMismatch),
        ("cache/version mismatch", AppError::VersionMismatch),
        ("cache/expired", AppError::CacheExpired),
        ("cache/too large", AppError::CacheTooLarge),
        ("cache/not found", AppError::NotFound),
        ("cache/read failed", AppError::ReadFailed),
        (
            "cache/read failed cause",
            AppError::ReadFailedCause(BoxedCause::text("denied")),
        ),
        ("cache/parse failed", AppError::ParseFailed),
        (
            "cache/parse failed cause",
            AppError::ParseFailedCause(BoxedCause::text("bad json")),
        ),
        ("totp/missing", AppError::Missing),
        ("totp/invalid", AppError::Invalid),
        (
            "totp/invalid cause",
            AppError::InvalidCause(BoxedCause::text("bad secret")),
        ),
        ("generator/random unavailable", AppError::RandomUnavailable),
        (
            "generator/random unavailable cause",
            AppError::RandomUnavailableCause(BoxedCause::text("getrandom failed")),
        ),
        ("generator/invalid settings", AppError::InvalidSettings),
        (
            "other/unclassified",
            AppError::Other("anything else".into()),
        ),
    ];
    assert_eq!(cases.len(), 33, "every representative family is pinned");

    for (name, app) in cases {
        let small = AuthError::from(app);
        assert!(
            matches!(&small, AuthError::Other(text) if *text == OTHER_ERROR_MESSAGE),
            "{name}: wrong catch-all result: {small:?}"
        );
        assert_eq!(small.message(), OTHER_ERROR_MESSAGE, "{name}");
        assert_eq!(small.status_message(), OTHER_ERROR_MESSAGE, "{name}");
        assert_eq!(small, AuthError::Other(OTHER_ERROR_MESSAGE), "{name}");
        assert!(std::error::Error::source(&small).is_none(), "{name}");
        // The generic text must not be confused with a known auth family.
        assert_ne!(small, AuthError::Sync, "{name}");
        assert_ne!(small, AuthError::Login, "{name}");
        assert_ne!(small, AuthError::MissingField("email"), "{name}");
    }
}
