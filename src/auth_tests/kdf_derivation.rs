use super::*;

#[test]
fn master_password_padding_is_preserved_for_kdf() {
    // Unlike `client_secret` (trimmed by `clamp_auth_config` and `api_key_from`),
    // the master password reaches `MasterKey::derive` verbatim (auth.rs:1199-1204).
    // Trimming it in the model layer would silently derive a different key.
    let mut value = config();
    value.master_password = SecretString::from(" \tcorrect horse\n ".to_string());
    assert_eq!(
        validate_config(&value),
        Ok(()),
        "padding around visible text is still a present credential"
    );

    let before = value.master_password.expose_secret().to_string();
    clamp_auth_config(&mut value);
    assert_eq!(value.master_password.expose_secret(), before);
    assert_eq!(validate_config(&value), Ok(()));

    // Re-applying the cap is a no-op for the password as well.
    clamp_auth_config(&mut value);
    assert_eq!(value.master_password.expose_secret(), before);

    // The symmetric field is trimmed, which is the point of the contrast.
    let mut secret = config();
    secret.client_secret = SecretString::from(" \tsecret\n ".to_string());
    clamp_auth_config(&mut secret);
    assert_eq!(secret.client_secret.expose_secret(), "secret");
}

#[test]
fn kdf_rejection_is_reflexive_and_keeps_its_detail() {
    assert_eq!(AuthError::KdfRejected, AuthError::KdfRejected);
    assert_eq!(
        AuthError::KdfRejectedDetail("policy".into()),
        AuthError::KdfRejected
    );
    assert!(AuthError::KdfRejectedDetail("policy".into())
        .status_message()
        .contains("policy"));
    let app: crate::error::AppError = AuthError::KdfRejectedDetail("policy".into()).into();
    assert!(matches!(app, crate::error::AppError::KdfRejectedCause(_)));
}

#[test]
fn kdf_rejected_detail_renders_the_same_family_message() {
    // `message()` ignores the retained detail for every Detail variant
    // (auth.rs:144-162), so the KDF family text is identical with and without
    // one; only `status_message()` is allowed to differ.
    let plain = AuthError::KdfRejected;
    let detailed = AuthError::KdfRejectedDetail("policy: iterations 1000".into());
    assert_eq!(detailed.message(), plain.message());
    assert_eq!(detailed.message(), "KDF 設定がポリシーで拒否されました");
    assert_eq!(detailed.to_string(), plain.to_string());
    assert_eq!(detailed, plain);
    assert_eq!(plain, detailed);
    assert!(detailed
        .status_message()
        .contains("policy: iterations 1000"));
    assert_eq!(plain.status_message(), plain.message());

    // The equality rule is symmetric across different detail texts, and the
    // conversion back to AppError keeps the cause attached to the same family.
    assert_eq!(
        AuthError::KdfRejectedDetail("a".into()),
        AuthError::KdfRejectedDetail("b".into())
    );
    let app: crate::error::AppError = detailed.into();
    assert!(matches!(app, crate::error::AppError::KdfRejectedCause(_)));
    assert_eq!(app.message(), AuthError::KdfRejected.message());
}

#[test]
fn public_unlock_and_import_propagates_the_session_derived_kdf() {
    // The public entry point (auth.rs:895-917) extracts both `protected_key()`
    // and `kdf()` from the authenticated `Session` and forwards them unchanged
    // to the shared helper. Its own signature has no import seam and always
    // calls the real importer, so the value that reaches openwarden is observed
    // through that helper with a recording importer. `Session::from_token` is
    // the only public constructor that needs no login response and leaves kdf
    // unset, so a token-only session contributes `None`; the live-login
    // `Some(Kdf)` arm is pinned by
    // `unlock_and_import_forwards_the_session_kdf_to_openwarden` below.
    let session = Session::from_token(
        SecretString::from("test-access-token".to_string()),
        std::time::Duration::from_secs(3600),
    )
    .expect("a one-hour token must be accepted");
    let session_kdf = session.kdf();
    assert_eq!(session_kdf, None, "fixture precondition: token session kdf");

    // Drive the public function with the same session so the extraction path
    // itself is exercised, not only the helper it delegates to.
    let (public_key, _public_protected, public_sync) = unlock_fixture();
    let authenticated = AuthenticatedVault {
        session,
        sync: public_sync,
        master_key: public_key,
        from_cache: false,
    };
    assert_eq!(
        unlock_and_import(authenticated).unwrap_err(),
        UnlockError::MissingProtectedKey,
        "the public path must read the protected key from the Session"
    );

    // The kdf value extracted above is the one the public path passes on: pin
    // that it reaches openwarden's unlocked vault unchanged.
    SEEN_KDF.with(|seen| seen.borrow_mut().clear());
    let (master_key, protected, sync) = unlock_fixture();
    let vault =
        super::unlock_and_import_with(&protected, session_kdf, &master_key, sync, recording_import)
            .expect("the session-derived kdf must unlock like production");
    assert!(vault.items.is_empty());
    assert_eq!(
        SEEN_KDF.with(|seen| seen.borrow().clone()),
        vec![session_kdf],
        "the exact kdf extracted from the Session must reach openwarden"
    );
}

#[test]
fn unlock_and_import_forwards_the_session_kdf_to_openwarden() {
    // Production takes `kdf` from the live `Session` and passes it to
    // `unlock_and_import_with` (auth.rs:878-894, 896-941). `Session::from_token`
    // is the only public constructor needing no login response and leaves kdf
    // unset, so the existing branch tests all use `None`. This test supplies a
    // real `Some(Kdf)` and uses an import stub to observe the KDF that reached
    // the unlocked vault, covering the same path a real login takes.
    SAW_KDF.with(|flag| flag.set(false));

    let (master_key, protected, sync) = unlock_fixture();
    let vault = super::unlock_and_import_with(
        &protected,
        Some(TEST_KDF),
        &master_key,
        sync,
        observing_import,
    )
    .expect("a session-derived Some(Kdf) must unlock like production");
    assert!(vault.items.is_empty());
    assert!(
        SAW_KDF.with(Cell::get),
        "the supplied KDF must reach openwarden's unlocked vault"
    );
}

#[test]
fn weak_kdf_is_rejected_by_the_real_derive_and_reaches_the_status_bar() {
    use crate::error::{AppError, BoxedCause};

    // Exercise the production KDF guard through openwarden itself
    // (auth.rs:1199-1204): a below-minimum PBKDF2 count is refused before any
    // key derivation, so this is deterministic and cheap.
    let weak = Kdf::Pbkdf2 { iterations: 5_000 };
    let password = SecretString::from("correct horse".to_string());
    let error = MasterKey::derive(&password, "alice@example.com", &weak, &KdfPolicy::default())
        .expect_err("a downgraded iteration count must be refused");
    const REASON: &str = "pbkdf2 iterations below the minimum";
    let detail = error.to_string();
    assert_eq!(detail, format!("KDF parameters rejected: {REASON}"));

    // The production conversion keeps the typed error as the AppError cause
    // and renders its text into KdfRejectedDetail for the status bar.
    let small = AuthError::from(AppError::KdfRejectedCause(BoxedCause::new(error)));
    assert!(
        matches!(&small, AuthError::KdfRejectedDetail(text) if text.contains(REASON)),
        "the real KDF reason must survive: {small:?}"
    );
    assert_eq!(small.message(), "KDF 設定がポリシーで拒否されました");
    assert!(small.status_message().contains(REASON));

    let restored = AppError::from(small);
    assert!(matches!(&restored, AppError::KdfRejectedCause(_)));
    assert!(std::error::Error::source(&restored).is_some());
    assert_eq!(restored, AppError::KdfRejected);
}

#[test]
fn argon2id_kdf_derive_success_path_is_deterministic() {
    // Argon2id is the other KDF openwarden supports (`Kdf::Argon2id`, type 1).
    // A cheap but policy-valid parameter set keeps this deterministic: only
    // the minimum iteration/memory bounds are lowered, the default maximums
    // stay in force. This is the success arm of the same production call
    // (auth.rs:1187) whose PBKDF2 arm is pinned by the sibling test above.
    let cheap = KdfPolicy {
        argon2_min_iterations: 1,
        argon2_min_memory_mib: 1,
        ..KdfPolicy::default()
    };
    let kdf = Kdf::Argon2id {
        iterations: 2,
        memory_mib: 8,
        parallelism: 1,
    };
    let password = SecretString::from("correct horse".to_string());
    let email = "alice@example.com";

    let first = MasterKey::derive(&password, email, &kdf, &cheap)
        .expect("a policy-valid Argon2id KDF must derive a master key");
    let second = MasterKey::derive(&password, email, &kdf, &cheap)
        .expect("the same Argon2id inputs must derive again");
    let baseline = first.password_hash(&password);
    assert_eq!(
        baseline.expose_secret(),
        second.password_hash(&password).expose_secret(),
        "derive must be deterministic for identical Argon2id inputs"
    );

    // Every input matters, so the equality above is not a constant-valued
    // stub. Vary all five Argon2id inputs (password, email and each of the
    // three KDF fields) one at a time; every variant stays policy-valid under
    // the same cheap policy and within the dependency's Argon2 constraints
    // (`memory_mib * 1024 >= 8 * parallelism`, see openwarden 0.1.1's use of
    // `argon2::Params::new`).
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
            "iterations",
            MasterKey::derive(
                &password,
                email,
                &Kdf::Argon2id {
                    iterations: 3,
                    memory_mib: 8,
                    parallelism: 1,
                },
                &cheap,
            )
            .unwrap(),
            &password,
        ),
        (
            "memory_mib",
            MasterKey::derive(
                &password,
                email,
                &Kdf::Argon2id {
                    iterations: 2,
                    memory_mib: 16,
                    parallelism: 1,
                },
                &cheap,
            )
            .unwrap(),
            &password,
        ),
        (
            "parallelism",
            MasterKey::derive(
                &password,
                email,
                &Kdf::Argon2id {
                    iterations: 2,
                    memory_mib: 8,
                    parallelism: 2,
                },
                &cheap,
            )
            .unwrap(),
            &password,
        ),
    ];
    for (label, key, pw) in changed {
        assert_ne!(
            baseline.expose_secret(),
            key.password_hash(pw).expose_secret(),
            "changing {label} must change the Argon2id-derived key"
        );
    }
}

#[test]
fn argon2id_kdf_rejection_paths_are_reported_by_the_real_derive() {
    use crate::error::{AppError, BoxedCause};

    // `KdfPolicy::check` (openwarden-0.1.1/src/kdf.rs:119-155) refuses weak,
    // inflated and degenerate Argon2id parameters before any memory is
    // allocated. Drive the real derive so this pins the guard the production
    // `MasterKey::derive` call hits, plus its conversion to the status bar.
    let password = SecretString::from("correct horse".to_string());
    let email = "alice@example.com";
    for (kdf, reason) in [
        (
            Kdf::Argon2id {
                iterations: 1,
                memory_mib: 64,
                parallelism: 4,
            },
            "argon2id iterations below the minimum",
        ),
        (
            Kdf::Argon2id {
                iterations: 3,
                memory_mib: 1,
                parallelism: 4,
            },
            "argon2id memory below the minimum",
        ),
        (
            Kdf::Argon2id {
                iterations: 3,
                memory_mib: 64,
                parallelism: 0,
            },
            "argon2id parallelism is zero",
        ),
        (
            Kdf::Argon2id {
                iterations: 3,
                memory_mib: 64,
                parallelism: 64,
            },
            "argon2id parallelism above the maximum",
        ),
    ] {
        let error = MasterKey::derive(&password, email, &kdf, &KdfPolicy::default())
            .expect_err("a policy-violating Argon2id KDF must be refused");
        assert_eq!(
            error.to_string(),
            format!("KDF parameters rejected: {reason}")
        );

        let small = AuthError::from(AppError::KdfRejectedCause(BoxedCause::new(error)));
        assert!(
            matches!(&small, AuthError::KdfRejectedDetail(text) if text.contains(reason)),
            "the real Argon2id reason must survive: {small:?}"
        );
        assert_eq!(small.message(), "KDF 設定がポリシーで拒否されました");
        assert!(small.status_message().contains(reason));
    }
}

#[test]
fn kdf_upper_limit_guards_are_enforced_by_the_real_derive() {
    use crate::error::{AppError, BoxedCause};

    // The mirror image of the weak-KDF tests above: a hostile server can also
    // *inflate* the parameters to exhaust CPU/memory. `KdfPolicy::check`
    // (openwarden-0.1.1/src/kdf.rs:119-155) runs before any derivation, so each
    // case is refused immediately and cheaply. The default policy caps PBKDF2
    // at 10,000,000 iterations and Argon2id at 20 iterations / 1024 MiB.
    let policy = KdfPolicy::default();
    let password = SecretString::from("correct horse".to_string());
    let email = "alice@example.com";
    for (kdf, reason) in [
        (
            Kdf::Pbkdf2 {
                iterations: policy.pbkdf2_max_iterations + 1,
            },
            "pbkdf2 iterations above the maximum",
        ),
        (
            Kdf::Argon2id {
                iterations: policy.argon2_max_iterations + 1,
                memory_mib: 64,
                parallelism: 4,
            },
            "argon2id iterations above the maximum",
        ),
        (
            Kdf::Argon2id {
                iterations: 3,
                memory_mib: policy.argon2_max_memory_mib + 1,
                parallelism: 4,
            },
            "argon2id memory above the maximum",
        ),
    ] {
        // Pin the guard directly: it must name the specific upper bound.
        let guard_error = policy
            .check(&kdf)
            .expect_err("an inflated KDF must be refused");
        assert_eq!(
            guard_error.to_string(),
            format!("KDF parameters rejected: {reason}")
        );

        // Pin the production path (auth.rs:1194): `MasterKey::derive` calls the
        // same guard first, so the heavy work is never reached.
        let error = MasterKey::derive(&password, email, &kdf, &policy)
            .expect_err("the derive path must refuse the same inflated KDF");
        assert_eq!(error.to_string(), guard_error.to_string());

        let small = AuthError::from(AppError::KdfRejectedCause(BoxedCause::new(error)));
        assert!(
            matches!(&small, AuthError::KdfRejectedDetail(text) if text.contains(reason)),
            "the real upper-limit reason must survive: {small:?}"
        );
        assert_eq!(small.message(), "KDF 設定がポリシーで拒否されました");
        assert!(small.status_message().contains(reason));
    }
}

#[test]
fn default_kdf_policy_accepts_a_valid_pbkdf2_and_argon2id_derive() {
    // `authenticate_inner` uses `KdfPolicy::default()` (auth.rs:1199). The two
    // sibling success tests lower the policy minimums to keep derivation cheap,
    // so neither pins the real default: exercise it here at its lowest accepted
    // parameter set (openwarden-0.1.1/src/kdf.rs:99-110).
    let policy = KdfPolicy::default();
    let password = SecretString::from("correct horse".to_string());
    let email = "alice@example.com";

    let pbkdf2 = Kdf::Pbkdf2 {
        iterations: policy.pbkdf2_min_iterations,
    };
    policy
        .check(&pbkdf2)
        .expect("the default policy must accept its own PBKDF2 minimum");
    let from_pbkdf2 = MasterKey::derive(&password, email, &pbkdf2, &policy)
        .expect("a default-policy PBKDF2 KDF must derive");

    let argon2id = Kdf::Argon2id {
        iterations: policy.argon2_min_iterations,
        memory_mib: policy.argon2_min_memory_mib,
        parallelism: 1,
    };
    policy
        .check(&argon2id)
        .expect("the default policy must accept its own Argon2id minimum");
    let from_argon2id = MasterKey::derive(&password, email, &argon2id, &policy)
        .expect("a default-policy Argon2id KDF must derive");

    // Both arms produce real, distinct keys; a constant stub would fail this.
    assert_ne!(
        from_pbkdf2.password_hash(&password).expose_secret(),
        from_argon2id.password_hash(&password).expose_secret()
    );
    assert_eq!(
        from_pbkdf2.password_hash(&password).expose_secret(),
        MasterKey::derive(&password, email, &pbkdf2, &policy)
            .expect("the same PBKDF2 inputs must derive again")
            .password_hash(&password)
            .expose_secret(),
        "the PBKDF2 derive must be deterministic under the default policy"
    );
}
