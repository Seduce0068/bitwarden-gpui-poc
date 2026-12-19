use super::*;

#[test]
fn cache_restore_failures_are_reported_by_cause() {
    use crate::error::{AppError, BoxedCause};

    assert_eq!(cache_restore_failure(AppError::NotFound), AuthError::Sync);
    assert_eq!(
        cache_restore_failure(AppError::ReadFailedCause(BoxedCause::text("denied"))).message(),
        "同期に失敗しました（キャッシュを読み込めません）"
    );
    assert_eq!(
        cache_restore_failure(AppError::CacheParse(BoxedCause::text("bad json"))).message(),
        "同期に失敗しました（キャッシュが破損しています）"
    );
    assert_eq!(
        cache_restore_failure(AppError::VersionMismatch).message(),
        "同期に失敗しました（キャッシュのバージョンに互換性がありません）"
    );
    assert_eq!(
        cache_restore_failure(AppError::ServerMismatch).message(),
        "同期に失敗しました（キャッシュが別のサーバーのものです）"
    );
}

#[test]
fn unrelated_cache_errors_are_not_called_corrupt() {
    let message = cache_restore_failure(AppError::RandomUnavailable).message();
    assert!(!message.contains("破損"), "{message}");
    assert_ne!(message, AuthError::Sync.message());
}

#[test]
fn cache_restore_failure_uses_the_generic_cache_wording() {
    use crate::error::{AppError, OTHER_ERROR_MESSAGE};

    // `cache_restore_failure` delegates classification to the cache layer
    // (auth.rs:1034-1044). A failure with no dedicated reason keeps the sync
    // family and the cache layer's generic fallback text
    // (cache.rs:1335-1350); it must neither collapse to a bare `Sync` status nor
    // be mislabelled as corruption. Pin the exact user-visible wording.
    const GENERIC: &str = "同期に失敗しました（キャッシュを復元できませんでした）";
    for error in [
        AppError::RandomUnavailable,
        AppError::Other("anything else".to_string()),
    ] {
        let status = cache_restore_failure(error);
        assert!(matches!(&status, AuthError::Other(_)), "{status:?}");
        assert_eq!(status.message(), GENERIC, "{status:?}");
        assert_eq!(status.status_message(), GENERIC, "{status:?}");
        // `Other` owns its text, so it is not equal to the plain `Sync`
        // variant; the generic text still leads with the sync family message.
        assert_ne!(status, AuthError::Sync);
        assert!(status.message().starts_with(AuthError::Sync.message()));
    }
    // The generic reason is distinct from every classified reason and from
    // the "no cache yet" silent case.
    assert_ne!(GENERIC, cache_restore_failure(AppError::NotFound).message());
    assert_ne!(
        GENERIC,
        cache_restore_failure(AppError::CacheExpired).message()
    );
    assert!(!GENERIC.contains(OTHER_ERROR_MESSAGE));
}

#[test]
fn expired_cache_message_reaches_the_status_bar() {
    assert_eq!(
        cache_restore_failure(AppError::CacheExpired).message(),
        "同期に失敗しました（キャッシュが有効期限を過ぎています）"
    );
}

#[test]
fn cache_too_large_message_reaches_the_status_bar() {
    assert_eq!(
        cache_restore_failure(AppError::CacheTooLarge).message(),
        "同期に失敗しました（キャッシュがサイズ上限を超えています）"
    );
}

#[test]
fn user_mismatch_cache_error_reaches_the_status_bar() {
    // The cache layer's `UserMismatch` reason must not collapse into the plain
    // Sync status: `cache_restore_failure` wraps it in `AuthError::Other`
    // (auth.rs:1034-1044).
    let error = cache_restore_failure(AppError::UserMismatch);
    assert!(matches!(&error, AuthError::Other(text) if text.contains("別のアカウント")));
    assert_eq!(
        error.message(),
        "同期に失敗しました（キャッシュが別のアカウントのものです）"
    );
    assert_eq!(
        error.status_message(),
        "同期に失敗しました（キャッシュが別のアカウントのものです）"
    );
    // The small enum's `Other` owns the text, so converting back preserves it.
    let app = AppError::from(error);
    assert!(matches!(app, AppError::Other(text) if text.contains("別のアカウント")));
}

#[test]
fn sync_fallback_failure_keeps_both_reasons() {
    use crate::error::BoxedCause;

    let fallback = cache_restore_failure(AppError::CacheParse(BoxedCause::text("corrupt")));
    let combined = super::sync_fallback_failure(
        fallback.clone(),
        Some(AppError::SyncCause(BoxedCause::text("HTTP 503"))),
    );
    assert_eq!(combined.message(), AuthError::Sync.message());
    assert!(
        combined.status_message().contains("破損"),
        "{}",
        combined.status_message()
    );
    assert!(combined.status_message().contains("HTTP 503"));
    assert!(
        !combined
            .status_message()
            .contains("同期に失敗しました（同期に失敗しました"),
        "the family message must not be prefixed twice: {}",
        combined.status_message()
    );

    // With no discarded sync error the tested cache status is unchanged.
    assert_eq!(
        super::sync_fallback_failure(fallback.clone(), None),
        fallback
    );
}

#[test]
fn missing_cache_plus_sync_failure_reports_only_the_sync_cause() {
    use crate::error::{AppError, BoxedCause};

    // A missing cache is the normal first-launch case, so its fallback is the
    // plain Sync status. The discarded sync error must still reach the bar.
    let fallback = cache_restore_failure(AppError::NotFound);
    assert_eq!(fallback, AuthError::Sync);
    let combined = super::sync_fallback_failure(
        fallback,
        Some(AppError::SyncCause(BoxedCause::text("HTTP 503"))),
    );
    assert_eq!(combined, AuthError::Sync);
    assert!(matches!(
        &combined,
        AuthError::SyncDetail(detail) if detail.as_str() == "HTTP 503"
    ));
    assert_eq!(combined.status_message(), "同期に失敗しました（HTTP 503）");
    assert!(!combined.status_message().contains("キャッシュ"));
}

#[test]
fn sync_fallback_adopts_the_cause_message_when_there_is_no_source() {
    // `AppError::Other` has no `Error::source()`. `sync_fallback_failure`
    // (auth.rs:1084-1113) must then render `cause.message()` instead of dropping
    // the discarded sync reason entirely.
    let fallback = cache_restore_failure(AppError::CacheExpired);
    let combined =
        super::sync_fallback_failure(fallback, Some(AppError::Other("no-source reason".into())));
    assert_eq!(combined.message(), AuthError::Sync.message());
    assert_eq!(
        combined.status_message(),
        "同期に失敗しました（キャッシュが有効期限を過ぎています（no-source reason））"
    );
    // An empty message still leaves the tested cache status untouched.
    let empty = super::sync_fallback_failure(
        cache_restore_failure(AppError::CacheExpired),
        Some(AppError::Other(String::new())),
    );
    assert_eq!(
        empty.status_message(),
        "同期に失敗しました（キャッシュが有効期限を過ぎています）"
    );
}

#[test]
fn sync_fallback_without_a_cause_keeps_the_cache_status_verbatim() {
    use crate::error::AppError;

    let fallback = cache_restore_failure(AppError::CacheExpired);
    let expected = fallback.status_message();
    assert_eq!(
        super::sync_fallback_failure(fallback.clone(), None).status_message(),
        expected
    );
    // A cause that renders to no text at all (no source, empty message) also
    // leaves the fallback untouched.
    let combined = super::sync_fallback_failure(fallback, Some(AppError::Other(String::new())));
    assert_eq!(combined.status_message(), expected);
}

#[test]
fn sync_fallback_flattens_only_the_first_source_level() {
    use crate::error::{AppError, BoxedCause};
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

    let cause = AppError::SyncCause(BoxedCause::new(Outer(Inner("inner failure"))));
    let combined =
        super::sync_fallback_failure(cache_restore_failure(AppError::NotFound), Some(cause));
    let status = combined.status_message();
    assert!(status.contains("outer failure"), "{status}");
    // Documented PoC constraint: the nested cause is not flattened further.
    assert!(!status.contains("inner failure"), "{status}");
}

#[test]
fn unrepresentable_deadline_takes_the_relative_timer_fallback() {
    use std::time::{Duration, Instant};

    let now = Instant::now();
    // Guard the premise: on this platform `Duration::MAX` really does make
    // `checked_add` fail, so the test exercises the fallback rather than a
    // very distant absolute deadline.
    assert_eq!(now.checked_add(Duration::MAX), None);

    assert_eq!(
        login_deadline(now, Duration::from_secs(30)),
        LoginDeadline::At(now.checked_add(Duration::from_secs(30)).unwrap())
    );
    assert_eq!(
        login_deadline(now, Duration::MAX),
        LoginDeadline::Relative(Duration::MAX)
    );
    assert_eq!(login_deadline(now, Duration::ZERO), LoginDeadline::At(now));

    // Both watchdog arms still report Timeout when their timer fires. The
    // relative form is built directly with ZERO so the assertion does not
    // wait out the sentinel duration (auth.rs:972-982).
    assert_eq!(
        smol::block_on(login_watchdog(LoginDeadline::Relative(Duration::ZERO))).err(),
        Some(AuthError::Timeout)
    );
    assert_eq!(
        smol::block_on(login_watchdog(LoginDeadline::At(Instant::now()))).err(),
        Some(AuthError::Timeout)
    );
}

#[test]
fn user_id_is_derived_from_the_personal_api_key_client_id() {
    // The failed-sync path has no fresh `profile.id` and `Session` exposes no
    // accessor, so the account id for the cache check comes from the API key.
    // Bitwarden personal client ids are `user.<uuid>` (auth.rs:1046-1062).
    assert_eq!(
        super::user_id_from_client_id("user.00000000-0000-0000-0000-000000000000"),
        "00000000-0000-0000-0000-000000000000"
    );
    assert_eq!(super::user_id_from_client_id("  user.abc  "), "abc");
    // A malformed id fails closed: with no usable `user.` prefix there is no
    // account id at all, which the cache layer rejects with `UserMismatch`.
    assert_eq!(super::user_id_from_client_id("user."), "");
    assert_eq!(super::user_id_from_client_id("user"), "");
    assert_eq!(super::user_id_from_client_id("organization.abc"), "");
}

#[test]
fn user_id_from_client_id_trims_and_fails_closed() {
    // `user_id_from_client_id` trims before looking for `user.`. If the prefix
    // is missing or has nothing after it, the result is empty rather than the
    // raw client id: the cache rejects an empty id with `UserMismatch`, so a
    // malformed API key cannot restore another account's vault.
    for (client_id, expected) in [
        ("\t user.abc \n", "abc"),
        ("\u{3000}user.abc\u{3000}", "abc"),
        ("  user.1234", "1234"),
    ] {
        assert_eq!(
            super::user_id_from_client_id(client_id),
            expected,
            "{client_id:?}"
        );
    }
    // No recognized prefix, or no id after it: no account id is invented and
    // the raw client id is not leaked into the cache comparison either.
    for malformed in [
        "",
        "   ",
        "user.",
        " user. \t",
        "user",
        "organization.",
        "USER.",
        "user .abc",
        ".user.abc",
    ] {
        let derived = super::user_id_from_client_id(malformed);
        assert_eq!(derived, "", "{malformed:?}");
        assert_ne!(derived, "abc", "{malformed:?} must not impersonate an id");
        if !malformed.trim().is_empty() {
            assert_ne!(derived, malformed.trim(), "{malformed:?} is not an id");
        }
    }
}

#[test]
fn empty_derived_user_id_is_rejected_by_the_cache_as_a_user_mismatch() {
    // The fail-closed contract is completed on the cache side without changing
    // `cache.rs`: an empty supplied id is rejected before the cache body is
    // even parsed (cache.rs `account_ids_match` / `validate`).
    let cache = crate::cache::SyncCache {
        version: 1,
        user_id: "real-account".to_string(),
        server_url: "https://vault.example.com".to_string(),
        body: Vec::new(),
        created_at: None,
    };
    let derived = super::user_id_from_client_id("organization.abc");
    assert_eq!(derived, "");
    assert_eq!(
        crate::cache::validate(&cache, derived, &cache.server_url),
        Err(crate::cache::SyncCacheError::UserMismatch)
    );
    // The rejection is specific to the missing id: a matching non-empty id
    // gets past the account check (the empty body then fails to parse).
    assert!(!matches!(
        crate::cache::validate(&cache, "real-account", &cache.server_url),
        Err(crate::cache::SyncCacheError::UserMismatch)
    ));
}

#[test]
fn sync_failure_restores_the_seeded_cache_and_marks_the_vault_from_cache() {
    // R2-CORE-151: this replaces the former struct-literal `from_cache` test.
    // Drive the production path `authenticate` -> `authenticate_inner`
    // (auth.rs:1138-1234): a loopback server answers prelogin and the API-key
    // token, then fails `/api/sync` with 503. The `parsed == None` arm
    // (auth.rs:1190-1209) must load the seeded cache and return a vault whose
    // `from_cache` is true. The cache-only folder id proves the data came from
    // disk rather than from a live response.
    struct EnvGuard {
        previous: [(&'static str, Option<std::ffi::OsString>); 2],
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, previous) in self.previous.iter_mut() {
                match previous.take() {
                    Some(value) => std::env::set_var(*key, value),
                    None => std::env::remove_var(*key),
                }
            }
        }
    }

    // `cached_sync_for_detailed` reads the platform cache path, so isolate the
    // process-global XDG variables under the lock the other suites also use.
    let _lock = crate::limits::env_lock();
    let temp = tempfile::tempdir().expect("a temporary directory");
    let cache_home = temp.path().join("cache-home");
    let config_home = temp.path().join("config-home");
    let previous = [
        ("XDG_CACHE_HOME", std::env::var_os("XDG_CACHE_HOME")),
        ("XDG_CONFIG_HOME", std::env::var_os("XDG_CONFIG_HOME")),
    ];
    std::env::set_var("XDG_CACHE_HOME", &cache_home);
    std::env::set_var("XDG_CONFIG_HOME", &config_home);
    let _env = EnvGuard { previous };

    // No fresh body: `sync_body` must fail so the real fallback runs. The
    // shared server bounds every accept with a deadline.
    let (base, server) = loopback_login_server("HTTP/1.1 503 Service Unavailable", "");

    // The cache envelope must match both the server URL and the non-default
    // account id `cache-only-5678` derived from the client id set below; the
    // folder id is a marker no live response could supply. The restored
    // `profile.id` then proves the data came from disk rather than from the
    // default `user.1234` or a live response.
    let cached_body = br#"{"profile":{"id":"cache-only-5678","key":"2.encrypted"},"folders":[{"id":"cache-only-folder","name":""}],"ciphers":[]}"#;
    let cache = crate::cache::SyncCache::from_body(cached_body.to_vec(), &base)
        .expect("the seeded sync body must be a valid cache entry");
    crate::cache::save_default(&cache).expect("the cache file must be writable");

    let mut auth_config = config();
    auth_config.server_url = base;
    // Derive that same non-default account id from the client id so the cache
    // lookup matches; the default `user.1234` is intentionally not used here.
    auth_config.client_id = "user.cache-only-5678".into();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a Tokio runtime for the loopback HTTP client");
    let vault = runtime
        .block_on(authenticate(&auth_config, "r2-core-151-device"))
        .expect("the failed sync must be rescued by the seeded cache");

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
        vault.from_cache,
        "auth.rs:1190-1209 must mark a restored vault"
    );
    // `SyncData` keeps its folders private; the decisive observable is that
    // the failed live sync was rescued at all (`from_cache`) with the seeded
    // non-default account id. A live response would have taken the 200 path
    // and returned `from_cache == false`.
    assert_eq!(vault.sync.user_id(), "cache-only-5678");
}

#[test]
fn sync_fallback_renders_only_the_immediate_source_of_a_deep_cause() {
    use crate::error::{AppError, BoxedCause};
    use std::fmt;

    #[derive(Debug)]
    struct Innermost(&'static str);
    impl fmt::Display for Innermost {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Innermost {}

    #[derive(Debug)]
    struct Middle(Innermost);
    impl fmt::Display for Middle {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("middle failure")
        }
    }
    impl std::error::Error for Middle {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[derive(Debug)]
    struct Outer(Middle);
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

    let cause = AppError::SyncCause(BoxedCause::new(Outer(Middle(Innermost("deepest cause")))));
    // BoxedCause::new keeps all three levels reachable through source().
    let first = std::error::Error::source(&cause).expect("typed cause");
    assert_eq!(first.to_string(), "outer failure");
    let second = std::error::Error::source(first).expect("second cause level");
    assert_eq!(second.to_string(), "middle failure");
    let third = std::error::Error::source(second).expect("third cause level");
    assert_eq!(third.to_string(), "deepest cause");

    let combined =
        super::sync_fallback_failure(cache_restore_failure(AppError::NotFound), Some(cause));
    let status = combined.status_message();
    assert!(status.contains("outer failure"), "{status}");
    // Documented PoC constraint (auth.rs:1084-1113): only the first source
    // level is flattened into the status, so the deeper text stays absent.
    assert!(!status.contains("middle failure"), "{status}");
    assert!(!status.contains("deepest cause"), "{status}");
}

#[test]
fn a_successful_cache_restore_has_no_place_to_keep_the_sync_cause() {
    use crate::error::{AppError, BoxedCause};

    // The real production fallback is already covered end to end by
    // `sync_failure_restores_the_seeded_cache_and_marks_the_vault_from_cache`
    // (auth.rs:1190-1209). This test pins only the remaining data contract:
    // auth.rs:1183-1209 binds `sync_cause` for the failure arm, while a
    // successful fallback builds `AuthenticatedVault` from `(sync, true)` and
    // drops the cause. The struct has no field for it, so the success status
    // can only be guided by `from_cache`.
    let (master_key, _protected, sync) = unlock_fixture();
    let session = Session::from_token(
        SecretString::from("test-access-token".to_string()),
        std::time::Duration::from_secs(3600),
    )
    .expect("a one-hour token must be accepted");
    let restored = AuthenticatedVault {
        session,
        sync,
        master_key,
        from_cache: true,
    };
    assert!(restored.from_cache, "only the stale-data flag survives");

    // The discarded cause is still an AppError at the call site, but there is
    // no AuthenticatedVault field to forward it to and the success branch
    // never calls sync_fallback_failure.
    let discarded = AppError::SyncCause(BoxedCause::text("HTTP 503 before restore"));
    assert_eq!(
        std::error::Error::source(&discarded).map(ToString::to_string),
        Some("HTTP 503 before restore".to_string())
    );
    assert_eq!(
        super::sync_fallback_failure(AuthError::Sync, None).status_message(),
        "同期に失敗しました",
        "a restored vault carries the stale-data flag, not the sync cause"
    );
}

#[test]
fn sync_fallback_strips_the_sync_prefix_from_a_generic_cache_other() {
    use crate::error::{AppError, BoxedCause};

    // An unrelated cache error has no specific reason, so `cache_restore_status`
    // supplies the generic, already-prefixed status that `cache_restore_failure`
    // wraps in `AuthError::Other` (cache.rs:1338-1350, auth.rs:1034-1044).
    // `sync_fallback_failure` must strip that family prefix and the surrounding
    // parentheses before composing the detail (auth.rs:1084-1113); otherwise the
    // status bar would read "同期に失敗しました（同期に失敗しました（…））".
    let fallback = cache_restore_failure(AppError::Other("unclassified cache failure".into()));
    assert!(matches!(&fallback, AuthError::Other(_)));
    assert_eq!(
        fallback.status_message(),
        "同期に失敗しました（キャッシュを復元できませんでした）"
    );

    let combined = super::sync_fallback_failure(
        fallback,
        Some(AppError::SyncCause(BoxedCause::text("HTTP 503"))),
    );
    assert_eq!(combined.message(), AuthError::Sync.message());
    assert_eq!(
        combined.status_message(),
        "同期に失敗しました（キャッシュを復元できませんでした（HTTP 503））"
    );
    assert!(matches!(
        &combined,
        AuthError::SyncDetail(detail)
            if detail.as_str() == "キャッシュを復元できませんでした（HTTP 503）"
    ));

    // An `Other` without the family prefix is kept verbatim by the `unwrap_or`
    // of the same strip step (auth.rs:1099-1111).
    let bare = super::sync_fallback_failure(
        AuthError::Other("未分類の失敗"),
        Some(AppError::Other("no-source reason".into())),
    );
    assert_eq!(
        bare.status_message(),
        "同期に失敗しました（未分類の失敗（no-source reason））"
    );
}

#[test]
fn sync_fallback_keeps_the_insecure_permission_mode_in_the_status() {
    use crate::error::{AppError, BoxedCause};

    // The only runtime-detail variant (`OtherDetail`) carries the observed
    // mode. R4 found that composing the fallback from `message()` dropped it
    // because that accessor must return a generic `&'static str`; the status
    // must be built from `status_message()` instead.
    let cause =
        BoxedCause::text("キャッシュファイルの権限が安全ではありません（mode 0644、期待 0600）");
    let fallback = super::cache_restore_failure(AppError::ReadFailedCause(cause));
    assert!(matches!(&fallback, AuthError::OtherDetail(text)
        if text.contains("mode 0644") && text.contains("期待 0600")));

    let combined = super::sync_fallback_failure(
        fallback,
        Some(AppError::SyncCause(BoxedCause::text("HTTP 503"))),
    );
    let status = combined.status_message();
    assert!(status.contains("mode 0644"), "{status}");
    assert!(status.contains("期待 0600"), "{status}");
    assert!(status.contains("HTTP 503"), "{status}");
    assert!(!status.contains("TOP_SECRET"), "{status}");
}

#[test]
fn typed_insecure_mode_survives_the_auth_boundary_and_sync_fallback() {
    use crate::error::AppError;

    // The typed variant must render the same status as the legacy text form
    // (see the preceding test), even when it enters `AuthError` directly
    // rather than through `cache_restore_failure`.
    let direct = AuthError::from(AppError::CacheInsecureMode {
        actual_mode: 0o644,
        expected_mode: 0o600,
    });
    assert!(matches!(&direct, AuthError::OtherDetail(text)
        if text.contains("mode 0644") && text.contains("期待 0600")));

    let via_restore = super::cache_restore_failure(AppError::CacheInsecureMode {
        actual_mode: 0o644,
        expected_mode: 0o600,
    });
    assert_eq!(direct.status_message(), via_restore.status_message());

    let combined = super::sync_fallback_failure(
        direct,
        Some(AppError::SyncCause(crate::error::BoxedCause::text(
            "HTTP 503",
        ))),
    );
    let status = combined.status_message();
    assert!(status.contains("mode 0644"), "{status}");
    assert!(status.contains("期待 0600"), "{status}");
    assert!(status.contains("HTTP 503"), "{status}");
}

#[test]
fn sync_fallback_uses_the_cause_message_when_its_source_is_empty() {
    use crate::error::{AppError, BoxedCause};
    use std::fmt;

    #[derive(Debug)]
    struct EmptySource;
    impl fmt::Display for EmptySource {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            Ok(())
        }
    }
    impl std::error::Error for EmptySource {}

    // `sync_fallback_failure` renders `Error::source()` first and falls back
    // to `cause.message()` when that text is empty (auth.rs:1088-1091). Here the
    // source exists but renders as `""`, so the assertion distinguishes this
    // branch from "no source at all" (covered by a sibling test).
    let cause = AppError::SyncCause(BoxedCause::new(EmptySource));
    let source = std::error::Error::source(&cause).expect("a typed source exists");
    assert_eq!(source.to_string(), "", "premise: empty source text");

    let combined =
        super::sync_fallback_failure(cache_restore_failure(AppError::CacheExpired), Some(cause));
    assert_eq!(combined.message(), AuthError::Sync.message());
    assert_eq!(
        combined.status_message(),
        "同期に失敗しました（キャッシュが有効期限を過ぎています（同期に失敗しました））"
    );
    assert!(matches!(
        &combined,
        AuthError::SyncDetail(detail)
            if detail.as_str() == "キャッシュが有効期限を過ぎています（同期に失敗しました）"
    ));
}

#[test]
fn http_200_with_unparseable_sync_body_restores_the_seeded_cache() {
    let _lock = crate::limits::env_lock();
    let (_temp, _env) = SyncRouteEnvGuard::isolated();
    let (base, server) = loopback_login_server("HTTP/1.1 200 OK", "not-json");

    // Seed the cache with the account id derived from the non-default client
    // id (`cache-only-5678`), deliberately different from the default `1234`.
    // The restored `profile.id` then proves the data came from the on-disk
    // cache, not from the default client id or the unparsable live body.
    let cached_body =
        br#"{"profile":{"id":"cache-only-5678","key":"2.encrypted"},"folders":[],"ciphers":[]}"#;
    let cache = crate::cache::SyncCache::from_body(cached_body.to_vec(), &base)
        .expect("the seeded sync body must be a valid cache entry");
    crate::cache::save_default(&cache).expect("the cache file must be writable");
    // Premise: it is the live 200 body that `parse_sync` rejects, not the cache.
    assert!(crate::vault_sync::parse_sync(b"not-json").is_err());

    let mut auth_config = config();
    auth_config.server_url = base;
    // Derive that same non-default account id from the client id so the cache
    // lookup matches; the default `user.1234` is intentionally not used here.
    auth_config.client_id = "user.cache-only-5678".into();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a Tokio runtime for the loopback HTTP client");
    let vault = runtime
        .block_on(authenticate(&auth_config, "r2-core-153-parse"))
        .expect("a 200 with an unparsable body must fall back to the cache");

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
    assert!(vault.from_cache, "auth.rs:1197-1200 must restore the cache");
    assert_eq!(vault.sync.user_id(), "cache-only-5678");
}
