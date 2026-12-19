use super::*;

#[test]
fn unlock_detail_survives_a_structural_round_trip() {
    // A detail that itself resembles the formatted message used to be mangled
    // by the prefix/suffix stripping conversion.
    let detail = "復号キーを取得できません（混入）";
    let app = AppError::unlock_failed(detail);
    assert_eq!(
        app.message(),
        format!("復号キーを取得できません（{detail}）")
    );
    let converted = crate::auth::UnlockError::from(app);
    assert!(
        matches!(converted, UnlockError::UnlockFailed(ref restored) if restored == detail),
        "raw detail must survive verbatim: {converted:?}"
    );

    let with_cause =
        AppError::unlock_failed_cause("cause-detail", BoxedCause::text("original io failure"));
    assert!(std::error::Error::source(&with_cause).is_some());
    let converted = crate::auth::UnlockError::from(with_cause);
    // The raw detail and the typed cause both survive the UI boundary now.
    assert!(
        matches!(converted, UnlockError::UnlockFailedCause(ref restored, _) if restored == "cause-detail"),
        "cause-carrying detail must survive: {converted:?}"
    );
    assert!(std::error::Error::source(&converted).is_some());
    assert_eq!(converted, UnlockError::UnlockFailed("cause-detail".into()));
}

#[test]
fn unlock_detail_does_not_add_a_second_prefix_when_text_has_no_suffix() {
    // `unlock_detail` strips prefix+suffix as a pair (auth.rs:305-310). A
    // legacy message carrying its prefix but truncated before the closing
    // `）` must stay verbatim. Routing all three prefix texts through
    // `AppError::ImportFailed` (as this test did) only exercised the import
    // call site (auth.rs:360); the unlock and apply-sync call sites
    // (auth.rs:346, 353) were never reached. Pin each family with its own
    // prefix now so all three strip fallbacks are covered.
    {
        let text = "復号キーを取得できません（truncated detail";
        let small = UnlockError::from(AppError::UnlockFailed(text.to_string()));
        assert_eq!(
            small,
            UnlockError::UnlockFailed(text.to_string()),
            "unlock prefix-only text must be kept verbatim: {small:?}"
        );
        let restored = AppError::from(small);
        assert_eq!(
            restored.message(),
            AppError::unlock_failed(text).message(),
            "the unlock status message must round-trip unchanged: {restored:?}"
        );
    }
    {
        let text = "同期データを取り込めません（truncated detail";
        let small = UnlockError::from(AppError::ApplySyncFailed(text.to_string()));
        assert_eq!(
            small,
            UnlockError::ApplySyncFailed(text.to_string()),
            "apply-sync prefix-only text must be kept verbatim: {small:?}"
        );
        let restored = AppError::from(small);
        assert_eq!(
            restored.message(),
            AppError::apply_sync_failed(text).message(),
            "the apply-sync status message must round-trip unchanged: {restored:?}"
        );
    }
    {
        let text = "vault 変換に失敗しました（truncated detail";
        let small = UnlockError::from(AppError::ImportFailed(text.to_string()));
        assert_eq!(
            small,
            UnlockError::ImportFailed(text.to_string()),
            "import prefix-only text must be kept verbatim: {small:?}"
        );
        let restored = AppError::from(small);
        assert_eq!(
            restored.message(),
            AppError::import_failed(text).message(),
            "the import status message must round-trip unchanged: {restored:?}"
        );
    }
    // A fully decorated legacy message is still reduced to its raw detail.
    let decorated = UnlockError::from(AppError::ImportFailed(
        "vault 変換に失敗しました（raw detail）".into(),
    ));
    assert_eq!(decorated, UnlockError::ImportFailed("raw detail".into()));
}

#[test]
fn unlock_error_cause_survives_a_round_trip() {
    use crate::error::BoxedCause;

    let error = UnlockError::UnlockFailedCause(
        "bad key".into(),
        BoxedCause::text("original decryption failure"),
    );
    assert!(std::error::Error::source(&error).is_some());
    let app = AppError::from(error);
    assert!(matches!(
        &app,
        AppError::UnlockFailedStructuredCause(_, _, _)
    ));
    let restored = UnlockError::from(app);

    // The cause-carrying variant equals its plain sibling (diagnostic context
    // is not identity), and both render the same status text.
    assert_eq!(restored, UnlockError::UnlockFailed("bad key".into()));
    assert_eq!(restored.message(), "復号キーを取得できません（bad key）");
    match restored {
        UnlockError::UnlockFailedCause(detail, cause) => {
            assert_eq!(detail, "bad key");
            assert_eq!(cause.to_string(), "original decryption failure");
        }
        other => panic!("cause was dropped: {other:?}"),
    }
}

#[test]
fn unlock_error_other_round_trips_through_app_error() {
    // `UnlockError` owns its detail, unlike `AuthError::Other`'s `&'static
    // str`, so both directions of the conversion keep the original text
    // (auth.rs:295-353).
    let detail = "unexpected unlock backend failure";
    let small = UnlockError::Other(detail.to_string());
    assert_eq!(small.message(), detail);
    assert_eq!(small.to_string(), detail);
    assert!(std::error::Error::source(&small).is_none());

    let app = AppError::from(small);
    assert!(matches!(&app, AppError::Other(text) if text == detail));
    assert_eq!(app.message(), detail);
    assert_eq!(app, AppError::Other(detail.to_string()));

    let restored = UnlockError::from(app);
    assert_eq!(restored, UnlockError::Other(detail.to_string()));
    assert_eq!(restored.message(), detail);
    assert_ne!(restored, UnlockError::MissingProtectedKey);

    // An empty detail is preserved too instead of being replaced by a
    // generic family message.
    let empty = UnlockError::from(AppError::Other(String::new()));
    assert_eq!(empty, UnlockError::Other(String::new()));
    assert_eq!(empty.message(), "");
}

#[test]
fn legacy_unlock_details_lose_only_the_status_decoration_on_a_round_trip() {
    use crate::error::BoxedCause;

    // The legacy (non-structured) AppError variants store a fully formatted
    // status message. `unlock_detail` must remove exactly that prefix/suffix
    // so the round trip through UnlockError keeps the raw detail (auth.rs:288,
    // 295-314); the modern constructors already store the raw detail.
    for (app, expected_detail, formatted) in [
        (
            AppError::UnlockFailed("復号キーを取得できません（bad key）".into()),
            "bad key",
            AppError::unlock_failed("bad key"),
        ),
        (
            AppError::ApplySyncFailed("同期データを取り込めません（bad sync）".into()),
            "bad sync",
            AppError::apply_sync_failed("bad sync"),
        ),
        (
            AppError::ImportFailed("vault 変換に失敗しました（bad import）".into()),
            "bad import",
            AppError::import_failed("bad import"),
        ),
    ] {
        let small = UnlockError::from(app);
        match &small {
            UnlockError::UnlockFailed(detail)
            | UnlockError::ApplySyncFailed(detail)
            | UnlockError::ImportFailed(detail) => {
                assert_eq!(detail.as_str(), expected_detail, "{small:?}");
            }
            other => panic!("unexpected variant: {other:?}"),
        }
        let restored = AppError::from(small);
        assert_eq!(restored.message(), formatted.message(), "{restored:?}");
    }

    // A detail that itself contains the decoration is stripped only once.
    let nested = "同期データを取り込めません（混入）";
    let small = UnlockError::from(AppError::apply_sync_failed(nested));
    assert!(
        matches!(&small, UnlockError::ApplySyncFailed(detail) if detail.as_str() == nested),
        "the embedded prefix must survive: {small:?}"
    );

    // Text without the expected prefix is never truncated.
    let raw = UnlockError::from(AppError::ImportFailed("raw detail".into()));
    assert_eq!(raw, UnlockError::ImportFailed("raw detail".into()));

    // The cause-carrying legacy variants follow the same rule and keep source.
    let cause = BoxedCause::text("original io failure");
    let small = UnlockError::from(AppError::ImportFailedCause(
        "vault 変換に失敗しました（cause detail）".into(),
        cause,
    ));
    match &small {
        UnlockError::ImportFailedCause(detail, _) => assert_eq!(detail.as_str(), "cause detail"),
        other => panic!("unexpected variant: {other:?}"),
    }
    assert!(std::error::Error::source(&small).is_some());
    assert_eq!(
        AppError::from(small).message(),
        AppError::import_failed_cause("cause detail", BoxedCause::text("original io failure"))
            .message()
    );
}

#[test]
fn unlock_and_import_missing_protected_key_branch() {
    let (master_key, _protected, sync) = unlock_fixture();
    let error = super::unlock_and_import_with(
        "",
        None,
        &master_key,
        sync,
        crate::vault_sync::import_logins,
    )
    .unwrap_err();
    assert_eq!(error, UnlockError::MissingProtectedKey);
    assert_eq!(error.message(), "復号キーが応答にありません");
}

#[test]
fn unlock_and_import_unlock_failure_keeps_its_typed_cause() {
    let (master_key, _protected, sync) = unlock_fixture();
    let error = super::unlock_and_import_with(
        "not-an-enc-string",
        None,
        &master_key,
        sync,
        crate::vault_sync::import_logins,
    )
    .unwrap_err();
    assert!(
        matches!(error, UnlockError::UnlockFailedCause(ref detail, _) if !detail.is_empty()),
        "{error:?}"
    );
    assert!(error.message().starts_with("復号キーを取得できません（"));
    assert!(std::error::Error::source(&error).is_some());
}

#[test]
fn unlock_and_import_apply_sync_failure_keeps_its_typed_cause() {
    let (master_key, protected, _sync) = unlock_fixture();
    // A profile key that differs from the session's protected key makes
    // `Vault::apply_sync` reject the sync with a typed key-change error.
    let body = r#"{"profile":{"id":"user-1","key":"2.different-key"},"folders":[],"ciphers":[]}"#;
    let sync = crate::vault_sync::parse_sync(body.as_bytes()).expect("sync JSON should parse");
    let error = super::unlock_and_import_with(
        &protected,
        None,
        &master_key,
        sync,
        crate::vault_sync::import_logins,
    )
    .unwrap_err();
    assert!(
        matches!(error, UnlockError::ApplySyncFailedCause(ref detail, _) if !detail.is_empty()),
        "{error:?}"
    );
    assert!(error.message().starts_with("同期データを取り込めません（"));
    assert!(std::error::Error::source(&error).is_some());
}

#[test]
fn unlock_and_import_import_failure_keeps_its_typed_cause() {
    let (master_key, protected, sync) = unlock_fixture();
    // `import_logins` can only fail on a locked vault, which is unreachable
    // after a successful unlock; the injected stub exercises the mapping.
    let error = super::unlock_and_import_with(&protected, None, &master_key, sync, locked_import)
        .unwrap_err();
    assert!(
        matches!(error, UnlockError::ImportFailedCause(ref detail, _) if detail.as_str() == "vault がロックされています"),
        "{error:?}"
    );
    assert_eq!(
        error.message(),
        "vault 変換に失敗しました（vault がロックされています）"
    );
    assert!(std::error::Error::source(&error).is_some());
}

#[test]
fn unlock_and_import_success_branch_uses_the_real_importer() {
    let (master_key, protected, sync) = unlock_fixture();
    let vault = super::unlock_and_import_with(
        &protected,
        None,
        &master_key,
        sync,
        crate::vault_sync::import_logins,
    )
    .expect("a valid protected key and sync must unlock");
    assert!(vault.items.is_empty());
}

#[test]
fn unlock_and_import_success_delivers_decrypted_items_to_the_model() {
    // The existing success test only asserts an empty vault, so it cannot
    // detect a success branch that silently drops or fails to decrypt items.
    // Here the login fields are real `EncString` ciphertexts under the user key
    // sealed in the fixture's protected key; the plaintext must reach `model`.
    let master_key = MasterKey::from_bytes([0x11; 32]);
    let stretched = master_key.stretch();
    let protected = EncString::encrypt(&stretched, &[0x22; 64])
        .expect("a 64-byte user key must encrypt")
        .to_string();
    // `Vault::unlock` decrypts `protected` into exactly these 64 bytes, which
    // become the user key used for every cipher field (the cipher has no own
    // `key`, so no per-item key is involved).
    let user_symmetric = openwarden::SymmetricKey::from_bytes(&[0x22; 64])
        .expect("a 64-byte user key must be valid");
    let enc = |plain: &[u8]| {
        EncString::encrypt(&user_symmetric, plain)
            .expect("a field must encrypt under the user key")
            .to_string()
    };
    // No `profile.key`: `apply_sync` would compare it with the session's
    // protected key. The fixture's keyless profile keeps the success path.
    let body = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": [],
        "ciphers": [{
            "id": "login-1",
            "type": 1,
            "name": enc(b"Decrypted Login"),
            "login": {
                "username": enc(b"alice@example.com"),
                "password": enc(b"correct horse battery staple"),
                "uris": [{ "uri": enc(b"https://example.com") }],
            },
            "revisionDate": "2024-01-01T00:00:00Z",
        }],
    })
    .to_string();
    let sync =
        crate::vault_sync::parse_sync(body.as_bytes()).expect("an encrypted sync body must parse");

    let vault = super::unlock_and_import_with(
        &protected,
        None,
        &master_key,
        sync,
        crate::vault_sync::import_logins,
    )
    .expect("a valid protected key and encrypted sync must unlock");

    assert_eq!(
        vault.items.len(),
        1,
        "the decrypted item must reach the model"
    );
    let item = &vault.items[0];
    assert_eq!(item.name, "Decrypted Login");
    let (username, password, _totp, uris) = item.login().expect("the item is a login");
    assert_eq!(username, "alice@example.com");
    assert_eq!(password, "correct horse battery staple");
    assert_eq!(uris.len(), 1);
    assert_eq!(uris[0].uri, "https://example.com");
}

#[test]
fn public_unlock_and_import_extracts_session_derived_inputs() {
    // The public entry point (auth.rs:878-894) reads `protected_key` and `kdf`
    // from the authenticated `Session` and forwards them to the shared helper.
    // `Session::from_token` is the only public constructor that needs no login
    // response; it leaves both fields unset, so the extracted protected key is
    // empty and must surface as `MissingProtectedKey`. This exercises the real
    // extraction path, not just the seam used by the four branch tests above.
    let (master_key, _protected, sync) = unlock_fixture();
    let session = Session::from_token(
        SecretString::from("test-access-token".to_string()),
        std::time::Duration::from_secs(3600),
    )
    .expect("a one-hour token must be accepted");
    assert_eq!(session.protected_key(), None, "fixture precondition");
    assert_eq!(session.kdf(), None, "fixture precondition");

    let authenticated = AuthenticatedVault {
        session,
        sync,
        master_key,
        from_cache: false,
    };
    let error = unlock_and_import(authenticated).unwrap_err();
    assert_eq!(error, UnlockError::MissingProtectedKey);
    assert_eq!(error.message(), "復号キーが応答にありません");
}

#[test]
fn unlock_and_import_success_uses_the_full_production_shape() {
    // Combines the three parts the other success tests keep separate: a
    // `profile.key` that matches the session's protected key (so apply_sync
    // does not lock), a real `Some(Kdf)` from the session, and cipher fields
    // encrypted under the user key the protected key decrypts to. No network,
    // no clock and no randomness: every ciphertext is built locally.
    let master_key = MasterKey::from_bytes([0x11; 32]);
    let stretched = master_key.stretch();
    let protected = EncString::encrypt(&stretched, &[0x22; 64])
        .expect("a 64-byte user key must encrypt")
        .to_string();
    let user_symmetric = openwarden::SymmetricKey::from_bytes(&[0x22; 64])
        .expect("a 64-byte user key must be valid");
    let enc = |plain: &[u8]| {
        EncString::encrypt(&user_symmetric, plain)
            .expect("a field must encrypt under the user key")
            .to_string()
    };

    let body = serde_json::json!({
        "profile": { "id": "user-1", "key": protected.clone() },
        "folders": [],
        "ciphers": [{
            "id": "login-1",
            "type": 1,
            "name": enc(b"Production Login"),
            "login": {
                "username": enc(b"alice@example.com"),
                "password": enc(b"correct horse battery staple"),
                "uris": [{ "uri": enc(b"https://example.com") }],
            },
            "revisionDate": "2024-01-01T00:00:00Z",
        }],
    })
    .to_string();
    let sync = crate::vault_sync::parse_sync(body.as_bytes())
        .expect("a production-shaped sync body must parse");
    assert_eq!(
        sync.protected_key(),
        Some(protected.as_str()),
        "the sync must carry the session's protected key"
    );

    SAW_KDF.with(|flag| flag.set(false));
    let vault = super::unlock_and_import_with(
        &protected,
        Some(TEST_KDF),
        &master_key,
        sync,
        observing_import,
    )
    .expect("matching key, Some(Kdf) and encrypted ciphers must unlock");

    assert!(
        SAW_KDF.with(Cell::get),
        "the session KDF must reach the unlocked vault"
    );
    assert_eq!(
        vault.items.len(),
        1,
        "the encrypted cipher must be imported"
    );
    let item = &vault.items[0];
    assert_eq!(item.name, "Production Login");
    let (username, password, _totp, uris) = item.login().expect("the item is a login");
    assert_eq!(username, "alice@example.com");
    assert_eq!(password, "correct horse battery staple");
    assert_eq!(uris.len(), 1);
    assert_eq!(uris[0].uri, "https://example.com");
}

#[test]
fn unlock_error_family_messages_are_fixed() {
    // `UnlockError::message()` (auth.rs:824-840) is the other status-bar
    // vocabulary; pin its wrapping text as well as the AuthError families.
    assert_eq!(
        UnlockError::MissingProtectedKey.message(),
        "復号キーが応答にありません"
    );
    assert_eq!(
        UnlockError::UnlockFailed("why".into()).message(),
        "復号キーを取得できません（why）"
    );
    assert_eq!(
        UnlockError::ApplySyncFailed("why".into()).message(),
        "同期データを取り込めません（why）"
    );
    assert_eq!(
        UnlockError::ImportFailed("why".into()).message(),
        "vault 変換に失敗しました（why）"
    );
    assert_eq!(UnlockError::Other("raw".into()).message(), "raw");
}

#[test]
fn unlock_error_equality_is_message_only_so_distinct_variants_can_collide() {
    // `UnlockError::PartialEq` (auth.rs:843-849) compares only `message()`.
    // Two values of different variants that render the same status text are
    // therefore equal. This characterization test pins that behaviour so a
    // future change to variant-aware equality is an explicit, reviewed edit.
    let missing = UnlockError::MissingProtectedKey;
    let impersonator = UnlockError::Other(missing.message());
    assert_ne!(
        std::mem::discriminant(&missing),
        std::mem::discriminant(&impersonator),
        "premise: these are different variants"
    );
    assert_eq!(missing.message(), impersonator.message());
    assert_eq!(missing, impersonator, "equality is message-only today");
    assert_eq!(impersonator, missing);

    // A crafted `Other` can render exactly the decorated text of a
    // detail-carrying sibling, so even those variants cross-compare equal.
    for (detailed, text) in [
        (
            UnlockError::UnlockFailed("x".into()),
            "復号キーを取得できません（x）",
        ),
        (
            UnlockError::ApplySyncFailed("x".into()),
            "同期データを取り込めません（x）",
        ),
        (
            UnlockError::ImportFailed("x".into()),
            "vault 変換に失敗しました（x）",
        ),
    ] {
        let crafted = UnlockError::Other(text.to_string());
        assert_ne!(
            std::mem::discriminant(&detailed),
            std::mem::discriminant(&crafted)
        );
        assert_eq!(detailed.message(), text);
        assert_eq!(
            detailed, crafted,
            "rendered text is the only identity: {text}"
        );
        assert_eq!(crafted, detailed);
    }
}

#[test]
fn unlock_error_display_and_to_string_equal_message_for_every_variant() {
    use crate::error::BoxedCause;

    // `UnlockError`'s Display impl (auth.rs:853-857) delegates to `message()`
    // instead of keeping a second rendering. Cover all eight variants,
    // including the cause-carrying ones whose extra context is only visible
    // through `status_message()` / `source()` and must not leak into Display.
    let cases = vec![
        UnlockError::MissingProtectedKey,
        UnlockError::UnlockFailed("why".into()),
        UnlockError::UnlockFailedCause("why".into(), BoxedCause::text("root cause")),
        UnlockError::ApplySyncFailed("why".into()),
        UnlockError::ApplySyncFailedCause("why".into(), BoxedCause::text("root cause")),
        UnlockError::ImportFailed("why".into()),
        UnlockError::ImportFailedCause("why".into(), BoxedCause::text("root cause")),
        UnlockError::Other("raw detail".into()),
    ];
    assert_eq!(cases.len(), 8);

    for error in cases {
        let expected = error.message();
        assert_eq!(format!("{error}"), expected, "{error:?}");
        assert_eq!(error.to_string(), expected, "{error:?}");
        // The same string is what PartialEq compares, so no variant can drift
        // between identity, Display and the status-bar message.
        assert_eq!(error, UnlockError::Other(expected.clone()));
    }
}

#[test]
fn plain_failed_unlock_variants_have_no_source() {
    use crate::error::BoxedCause;

    // Only the three `*Cause` variants override `Error::source()`
    // (auth.rs:859-868); their plain siblings store just a String and must
    // report None instead of inventing a cause.
    let plain = [
        UnlockError::UnlockFailed("why".into()),
        UnlockError::ApplySyncFailed("why".into()),
        UnlockError::ImportFailed("why".into()),
        UnlockError::MissingProtectedKey,
        UnlockError::Other("raw detail".into()),
    ];
    for error in &plain {
        assert!(
            std::error::Error::source(error).is_none(),
            "plain variant must have no source: {error:?}"
        );
    }

    // The positive half keeps the assertion meaningful: the cause-carrying
    // siblings do expose a source with the retained text.
    let caused = [
        UnlockError::UnlockFailedCause("why".into(), BoxedCause::text("root cause")),
        UnlockError::ApplySyncFailedCause("why".into(), BoxedCause::text("root cause")),
        UnlockError::ImportFailedCause("why".into(), BoxedCause::text("root cause")),
    ];
    for error in &caused {
        let source =
            std::error::Error::source(error).expect("a *Cause variant must keep its typed cause");
        assert_eq!(source.to_string(), "root cause", "{error:?}");
    }
}

#[test]
fn legacy_unlock_failed_cause_loses_only_the_status_decoration() {
    use crate::error::BoxedCause;

    // The legacy `AppError::UnlockFailedCause` stores a fully formatted
    // status message. `unlock_detail` (auth.rs:288-292) must strip that one
    // prefix/suffix pair when converting to `UnlockError::UnlockFailedCause`,
    // while `Error::source()` keeps the typed cause (auth.rs:859-868).
    let decorated = "復号キーを取得できません（bad key）";
    let app = AppError::UnlockFailedCause(
        decorated.to_string(),
        BoxedCause::text("original decryption failure"),
    );
    let small = UnlockError::from(app);
    match &small {
        UnlockError::UnlockFailedCause(detail, cause) => {
            assert_eq!(detail.as_str(), "bad key", "{small:?}");
            assert_eq!(cause.to_string(), "original decryption failure");
        }
        other => panic!("cause was dropped: {other:?}"),
    }
    assert_eq!(small.message(), "復号キーを取得できません（bad key）");
    assert!(std::error::Error::source(&small).is_some());

    // Converting back decorates exactly once, never twice.
    assert_eq!(
        AppError::from(small).message(),
        AppError::unlock_failed_cause("bad key", BoxedCause::text("original decryption failure"))
            .message()
    );

    // A detail that only resembles the prefix is kept verbatim.
    let truncated = "復号キーを取得できません（truncated";
    let raw = UnlockError::from(AppError::UnlockFailedCause(
        truncated.to_string(),
        BoxedCause::text("io failure"),
    ));
    assert_eq!(
        raw,
        UnlockError::UnlockFailedCause(truncated.to_string(), BoxedCause::text("io failure"))
    );
    assert_eq!(
        AppError::from(raw).message(),
        format!("復号キーを取得できません（{truncated}）")
    );
}

#[test]
fn unlock_error_catch_all_keeps_the_original_status_text_in_other() {
    use crate::error::{AppError, BoxedCause};

    // `From<AppError> for UnlockError` maps the unlock families explicitly but
    // has no variants for settings/cache/TOTP/generator failures. Its
    // catch-all (auth.rs:349-352) keeps the original message instead of
    // replacing it with the generic text, because `UnlockError::Other` owns a
    // `String`. Pin both halves: a typed cause exists on the AppError and is
    // dropped at this boundary, while the rendered text survives.
    let cases: Vec<AppError> = vec![
        AppError::TooLarge,
        AppError::SettingsSaveCause("save detail".into(), BoxedCause::text("io failure")),
        AppError::InvalidCache,
        AppError::CacheParse(BoxedCause::text("bad json")),
        // The envelope-level parse failure is a catch-all input here too; its
        // cause is dropped while the rendered reason text survives.
        AppError::ParseFailedCause(BoxedCause::text("bad json")),
        AppError::UserMismatch,
        AppError::CacheExpired,
        AppError::RandomUnavailable,
    ];
    for app in cases {
        let expected = app.message().to_string();
        let small = UnlockError::from(app);
        assert!(
            matches!(&small, UnlockError::Other(text) if *text == expected),
            "the catch-all must keep the original status text: {small:?}"
        );
        assert_eq!(small.message(), expected);
        assert_eq!(small.to_string(), expected);
        assert!(std::error::Error::source(&small).is_none(), "{small:?}");
    }

    // Premise: cause-carrying inputs really do have a source before the
    // conversion; the small `Other` variant deliberately does not.
    let caused = AppError::CacheParse(BoxedCause::text("bad json"));
    assert!(std::error::Error::source(&caused).is_some());
}

#[test]
fn unlock_error_forward_conversion_pins_the_four_discriminants() {
    use crate::error::{AppError, BoxedCause};

    // `From<UnlockError> for AppError` (auth.rs:295-314) must land each of the
    // four unlock families in its own `AppError` variant. `AppError`'s
    // PartialEq compares only rendered text/detail, so a wrong variant with an
    // equal message would pass `assert_eq!`; pin the exact discriminant.
    let families: Vec<(&str, UnlockError, AppError)> = vec![
        (
            "missing_protected_key",
            UnlockError::MissingProtectedKey,
            AppError::MissingProtectedKey,
        ),
        (
            "unlock_failed",
            UnlockError::UnlockFailed("detail".into()),
            AppError::unlock_failed("detail"),
        ),
        (
            "apply_sync_failed",
            UnlockError::ApplySyncFailed("detail".into()),
            AppError::apply_sync_failed("detail"),
        ),
        (
            "import_failed",
            UnlockError::ImportFailed("detail".into()),
            AppError::import_failed("detail"),
        ),
    ];
    assert_eq!(families.len(), 4);
    for (name, small, expected) in families {
        let converted = AppError::from(small);
        assert_eq!(
            std::mem::discriminant(&converted),
            std::mem::discriminant(&expected),
            "{name}: wrong forward AppError variant"
        );
        assert_eq!(converted, expected, "{name}");
    }

    // The cause-carrying spellings must keep their structured discriminants
    // too, not collapse to the plain family variant.
    let caused: Vec<(&str, UnlockError, AppError)> = vec![
        (
            "unlock_failed_cause",
            UnlockError::UnlockFailedCause("detail".into(), BoxedCause::text("io")),
            AppError::unlock_failed_cause("detail", BoxedCause::text("io")),
        ),
        (
            "apply_sync_failed_cause",
            UnlockError::ApplySyncFailedCause("detail".into(), BoxedCause::text("io")),
            AppError::apply_sync_failed_cause("detail", BoxedCause::text("io")),
        ),
        (
            "import_failed_cause",
            UnlockError::ImportFailedCause("detail".into(), BoxedCause::text("io")),
            AppError::import_failed_cause("detail", BoxedCause::text("io")),
        ),
        (
            "other",
            UnlockError::Other("raw".into()),
            AppError::Other("raw".into()),
        ),
    ];
    for (name, small, expected) in caused {
        let converted = AppError::from(small);
        assert_eq!(
            std::mem::discriminant(&converted),
            std::mem::discriminant(&expected),
            "{name}: wrong forward AppError variant"
        );
        assert_eq!(converted, expected, "{name}");
    }
}
