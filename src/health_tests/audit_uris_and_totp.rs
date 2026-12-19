use super::*;

#[test]
fn insecure_uris_and_missing_totp_and_uri_are_reported() {
    let report = report_of(vec![login(
        "1",
        "A",
        "vT7#kQm2!zR9wP4$xL8@",
        "http://a.example",
        "",
    )]);
    let findings = &report.items[0].findings;
    assert!(findings.contains(&Finding::NoTotp));
    assert!(findings
        .iter()
        .any(|f| matches!(f, Finding::InsecureUri { uri } if uri == "http://a.example")));
    assert_eq!(report.with_totp, 0);
    assert_eq!(report.totp_coverage(), 0.0);

    let report = report_of(vec![VaultItem::new(
        "2",
        "NoUri",
        ItemData::Login {
            username: "u".into(),
            password: Zeroizing::new("vT7#kQm2!zR9wP4$xL8@".into()),
            totp: Zeroizing::new("S".into()),
            uris: Vec::new(),
        },
    )]);
    assert!(report.items[0].findings.contains(&Finding::NoUri));
}

#[test]
fn whitespace_and_format_only_uris_are_reported_as_no_uri() {
    // A blank-looking URI is no better than an empty list for autofill: the
    // audit shares the model's `is_visually_empty` rule with the name/card/
    // TOTP checks, so Cf-only and Cc-only values cannot masquerade as a real
    // URI (health.rs:860-902).
    for blank in [
        "",
        " ",
        "  \t  ",
        "\u{200b}",         // ZERO WIDTH SPACE (Cf)
        "\u{202e}\u{200b}", // bidi override + ZWSP
        "\u{00a0}",         // NO-BREAK SPACE
        "\u{0000}",         // NUL (Cc)
    ] {
        let item = VaultItem::new(
            "blank-uri",
            "Login",
            ItemData::Login {
                username: "u".into(),
                password: Zeroizing::new("vT7#kQm2!zR9wP4$xL8@".into()),
                totp: Zeroizing::new("GEZDGNBVGY3TQOJQ".into()),
                uris: vec![LoginUri::new(blank)],
            },
        );
        let report = report_of(vec![item]);
        let findings = &report.items[0].findings;
        assert!(
            findings.contains(&Finding::NoUri),
            "uri {blank:?}: {findings:?}"
        );
        assert!(
            !findings.contains(&Finding::UriUninspectable),
            "uri {blank:?}"
        );
        assert_eq!(findings.len(), 1, "uri {blank:?}: {findings:?}");
    }

    // A blank entry next to a real URI must not hide the real one: the login
    // stays clean and no NoUri is produced.
    let mixed = VaultItem::new(
        "blank-and-real",
        "Login",
        ItemData::Login {
            username: "u".into(),
            password: Zeroizing::new("vT7#kQm2!zR9wP4$xL8@".into()),
            totp: Zeroizing::new("GEZDGNBVGY3TQOJQ".into()),
            uris: vec![
                LoginUri::new("\u{200b}"),
                LoginUri::new("https://real.example"),
            ],
        },
    );
    assert!(
        report_of(vec![mixed]).items.is_empty(),
        "a visible URI keeps the login clean"
    );

    // The undecryptable marker still takes precedence over NoUri: it renders
    // visible text and is therefore not filtered out as a blank URI.
    use crate::vault_sync::UNDECRYPTABLE_URI;
    let marked = VaultItem::new(
        "undecryptable",
        "Login",
        ItemData::Login {
            username: "u".into(),
            password: Zeroizing::new("vT7#kQm2!zR9wP4$xL8@".into()),
            totp: Zeroizing::new("GEZDGNBVGY3TQOJQ".into()),
            uris: vec![LoginUri::new(UNDECRYPTABLE_URI)],
        },
    );
    let report = report_of(vec![marked]);
    assert!(report.items[0]
        .findings
        .contains(&Finding::UriUninspectable));
    assert!(!report.items[0].findings.contains(&Finding::NoUri));
}

#[test]
fn totp_coverage_counts_logins_only() {
    let mut note = VaultItem::new("3", "Note", ItemData::SecureNote { text: "x".into() });
    note.revision_date = NOW;
    let report = report_of(vec![
        login(
            "1",
            "A",
            "vT7#kQm2!zR9wP4$xL8@",
            "https://a.example",
            "SECRET",
        ),
        login("2", "B", "vT7#kQm2!zR9wP4$xL8@", "https://b.example", ""),
        note,
    ]);
    assert_eq!(report.logins, 2);
    assert_eq!(report.with_totp, 1);
    assert!((report.totp_coverage() - 0.5).abs() < 1e-6);
}

#[test]
fn insecure_uri_stores_only_scheme_and_host() {
    const RAW: &str = "http://user:token@example.com:8080/path?key=secret#frag";
    const MASKED: &str = "http://example.com:8080";

    let report = report_of(vec![login("1", "A", "vT7#kQm2!zR9wP4$xL8@", RAW, "")]);
    let (finding, uri) = report.items[0]
        .findings
        .iter()
        .find_map(|f| match f {
            Finding::InsecureUri { uri } => Some((f, uri)),
            _ => None,
        })
        .expect("the http URI must be reported");

    // The field itself holds the masked form, not the raw URI.
    assert_eq!(uri, MASKED, "stored uri must be masked");
    assert_eq!(finding.message(), format!("http の URI（{MASKED}）"));

    // Debug output and serde serialization must not leak credentials, path,
    // query or fragment -- neither for the finding nor for the whole report.
    let debug = format!("{finding:?}");
    let json = serde_json::to_string(finding).expect("serialize finding");
    let report_debug = format!("{report:?}");
    let report_json = serde_json::to_string(&report).expect("serialize report");
    for rendered in [&debug, &json, &report_debug, &report_json] {
        assert!(rendered.contains(MASKED), "{rendered}");
        for secret in [
            "user:token",
            "token",
            "/path",
            "key=secret",
            "secret",
            "#frag",
        ] {
            assert!(
                !rendered.contains(secret),
                "leaked {secret:?} in {rendered}"
            );
        }
    }
}

#[test]
fn invalid_totp_is_not_counted_as_configured() {
    const VALID: &str = "GEZDGNBVGY3TQOJQ";
    let report = report_of(vec![
        login(
            "1",
            "Broken",
            "vT7#kQm2!zR9wP4$xL8@",
            "https://a.example",
            "not base32!",
        ),
        login(
            "2",
            "Good",
            "wU8$kRl3#aS0yM7&tD2!",
            "https://b.example",
            VALID,
        ),
    ]);
    let broken = report.items.iter().find(|item| item.id == "1").unwrap();
    assert!(broken.findings.contains(&Finding::NoTotp));
    // The good login is clean, so it has no ItemReport at all.
    assert!(
        !report.items.iter().any(|item| item.id == "2"),
        "a valid TOTP must not create a finding: {:?}",
        report.items
    );
    assert_eq!(report.logins, 2);
    assert_eq!(report.with_totp, 1);
    assert!((report.totp_coverage() - 0.5).abs() < 1e-6);
}

#[test]
fn undecryptable_uri_is_not_reported_as_missing() {
    use crate::vault_sync::UNDECRYPTABLE_URI;

    let report = report_of(vec![VaultItem::new(
        "uri-undecryptable",
        "Login",
        ItemData::Login {
            username: "u".into(),
            password: Zeroizing::new("vT7#kQm2!zR9wP4$xL8@".into()),
            totp: Zeroizing::new(String::new()),
            uris: vec![LoginUri {
                uri: UNDECRYPTABLE_URI.into(),
                match_type: None,
            }],
        },
    )]);
    let findings = &report.items[0].findings;
    assert!(findings.contains(&Finding::UriUninspectable));
    assert!(
        !findings.contains(&Finding::NoUri),
        "a decryption failure is not the same as an empty URI list"
    );
    assert!(Finding::UriUninspectable
        .message()
        .contains("復号できませんでした"));
}

#[test]
fn uppercase_and_control_character_http_uris_are_detected() {
    for raw in [
        "HTTP://example.com",
        "Http://Example.com",
        "h\u{0007}ttp://example.com",
        "\u{200b}HTTP://example.com",
    ] {
        let report = report_of(vec![login("1", "A", "vT7#kQm2!zR9wP4$xL8@", raw, "SECRET")]);
        let finding = report.items[0]
            .findings
            .iter()
            .find(|finding| matches!(finding, Finding::InsecureUri { .. }))
            .unwrap_or_else(|| panic!("insecure URI hidden in {raw:?}"));
        let Finding::InsecureUri { uri } = finding else {
            unreachable!()
        };
        assert_eq!(uri, "http://example.com", "raw: {raw:?}");
    }
}

#[test]
fn backslashes_are_normalized_to_slashes_for_insecure_uri_detection() {
    // Browsers accept `\` where `/` is expected. `audit_item` maps every
    // backslash to '/' before both the scheme check and masking, so these
    // spellings must all produce the same masked finding (health.rs:689-705).
    for raw in [
        "http:\\\\example.com",
        "HTTP:\\\\Example.com\\path",
        "http:\\/example.com",
        "http:/\\example.com",
        "http:\\\\user:token@example.com\\secret",
    ] {
        let report = report_of(vec![login("1", "A", "vT7#kQm2!zR9wP4$xL8@", raw, "SECRET")]);
        let finding = report.items[0]
            .findings
            .iter()
            .find(|finding| matches!(finding, Finding::InsecureUri { .. }))
            .unwrap_or_else(|| panic!("insecure URI hidden in {raw:?}"));
        let Finding::InsecureUri { uri } = finding else {
            unreachable!()
        };
        assert_eq!(uri, "http://example.com", "raw: {raw:?}");
        assert!(!finding.message().contains("token"), "{raw:?}");
    }
    // The normalization does not widen the rule to secure schemes.
    let report = report_of(vec![login(
        "2",
        "B",
        "vT7#kQm2!zR9wP4$xL8@",
        "https:\\\\example.com",
        "SECRET",
    )]);
    assert!(
        !report.items.iter().any(|item| item
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::InsecureUri { .. }))),
        "{report:?}"
    );
}

#[test]
fn totp_helpers_agree_with_the_report() {
    let with = login(
        "1",
        "With",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    );
    let without = login(
        "2",
        "Without",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://b.example",
        "",
    );
    assert!(has_usable_totp(&with));
    assert!(has_totp_field(&with));
    assert!(!has_usable_totp(&without));
    assert!(!has_totp_field(&without));
    let vault = Vault {
        items: vec![with, without],
        folders: Vec::new(),
    };
    let report = audit(&vault, Thresholds::default(), NOW);
    assert_eq!(report.logins, 2);
    assert_eq!(report.with_totp, 1);
}

#[test]
fn non_ascii_totp_does_not_crash_the_audit() {
    // The health audit calls `is_valid_secret` on untrusted decrypted fields.
    // A leading multi-byte character used to panic in openwarden's byte
    // slicing; the ASCII guard in `code_at` must turn it into an ordinary
    // `NoTotp` finding instead (totp.rs:97-110).
    const BAD: &str = "あいうえおotpauth://totp/x?secret=GEZDGNBVGY3TQOJQ";
    const GOOD: &str = "GEZDGNBVGY3TQOJQ";

    let report = report_of(vec![
        login(
            "bad",
            "Bad",
            "vT7#kQm2!zR9wP4$xL8@",
            "https://a.example",
            BAD,
        ),
        login(
            "good",
            "Good",
            "tQ8#wLr1!eZ5vKp3$sM7@",
            "https://b.example",
            GOOD,
        ),
    ]);

    let bad = report.items.iter().find(|item| item.id == "bad").unwrap();
    assert!(bad.findings.contains(&Finding::NoTotp), "{bad:?}");
    assert!(
        !bad.findings.contains(&Finding::TotpUninspectable),
        "a malformed secret is not an undecryptable marker: {bad:?}"
    );
    // A clean item is omitted from the report, but it must never produce a
    // NoTotp finding just because the other item has a malformed secret.
    assert!(
        !report.items.iter().any(|item| item.id == "good"),
        "the valid TOTP login stays clean: {:?}",
        report.items
    );
    assert_eq!(report.logins, 2);
    assert_eq!(report.with_totp, 1);
    assert!((report.totp_coverage() - 0.5).abs() < 1e-6);
    assert!(!crate::totp::is_valid_secret(BAD));
}

#[test]
fn undecryptable_totp_marker_reaches_the_totp_uninspectable_finding() {
    // The import layer writes `UNDECRYPTABLE_TOTP` when a TOTP field exists but
    // its ciphertext cannot be opened (vault_sync.rs:329-336). The audit must
    // follow that marker to `Finding::TotpUninspectable` rather than reporting
    // `NoTotp`, so a 2FA-enabled login is not mislabelled as having no 2FA
    // (health.rs:670-677).
    let marked = login(
        "totp-marked",
        "Marked",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        UNDECRYPTABLE_TOTP,
    );
    assert!(crate::vault_sync::is_undecryptable_totp(
        marked.totp_secret().unwrap()
    ));
    assert!(!has_usable_totp(&marked), "a marker is not a usable secret");
    assert!(has_totp_field(&marked), "but the field is present");

    let report = report_of(vec![marked]);
    let item = report
        .items
        .iter()
        .find(|item| item.id == "totp-marked")
        .expect("the marked login must be reported");
    assert_eq!(item.findings, vec![Finding::TotpUninspectable], "{item:?}");
    assert!(!item.findings.contains(&Finding::NoTotp), "{item:?}");
    assert_eq!(report.logins, 1);
    assert_eq!(report.with_totp, 0);
    assert_eq!(report.totp_coverage(), 0.0);
    assert_eq!(
        Finding::TotpUninspectable.message(),
        "TOTP 検査対象外（復号できませんでした）"
    );
    // A genuinely empty field still takes the NoTotp branch.
    let empty = report_of(vec![login(
        "totp-empty",
        "Empty",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://b.example",
        "",
    )]);
    let empty_item = empty
        .items
        .iter()
        .find(|item| item.id == "totp-empty")
        .expect("the empty login must be reported");
    assert!(empty_item.findings.contains(&Finding::NoTotp));
    assert!(!empty_item.findings.contains(&Finding::TotpUninspectable));
}

#[test]
fn an_empty_uri_from_sync_is_reported_as_no_uri() {
    // openwarden drops an empty URI field while parsing a cipher
    // (vault.rs:340-363, 725-737), so the imported model has no URIs. The audit
    // must then report NoUri rather than UriUninspectable; exercise the real
    // sync -> import path instead of hand-writing an empty `uris` vector.
    let key = openwarden::UserKey::from_bytes(&[0u8; 64]).expect("a 64-byte test key");
    let state = openwarden::KeyState {
        protected_key: String::new(),
        kdf: None,
    };
    let mut vault = openwarden::Vault::open(key, state);
    let body = serde_json::json!({
        "profile": { "id": "user-1" },
        "folders": [],
        "ciphers": [{
            "id": "empty-uri",
            "type": 1,
            "name": null,
            "login": { "uris": [{ "uri": "" }] },
            "revisionDate": "2024-01-01T00:00:00Z"
        }]
    })
    .to_string();
    let sync = crate::vault_sync::parse_sync(body.as_bytes()).expect("sync JSON should parse");
    vault.apply_sync(sync).expect("sync should apply");
    let model = crate::vault_sync::import_logins(&vault).expect("import should succeed");
    let item = model.item("empty-uri").expect("the login must be imported");
    assert!(item.uris().is_empty(), "{:?}", item.uris());

    let mut imported = Vault::new();
    imported.items = vec![item.clone()];
    let report = audit(&imported, Thresholds::default(), NOW);
    assert!(
        report.items[0].findings.contains(&Finding::NoUri),
        "{:?}",
        report.items[0].findings
    );
    assert!(!report.items[0]
        .findings
        .contains(&Finding::UriUninspectable));
}

#[test]
fn mixed_uri_lists_are_audited_per_uri_without_leaking_any() {
    use crate::vault_sync::UNDECRYPTABLE_URI;

    // A single login can hold secure, insecure and undecryptable URIs at once.
    // The loop in `audit_item` (health.rs:703-725) must inspect every entry,
    // keep only scheme + host for each insecure one, and preserve the separate
    // decryption finding instead of reporting a missing URI.
    let mut item = VaultItem::new(
        "mixed",
        "Mixed",
        ItemData::Login {
            username: "u".into(),
            password: Zeroizing::new("vT7#kQm2!zR9wP4$xL8@".into()),
            totp: Zeroizing::new("GEZDGNBVGY3TQOJQ".into()),
            uris: vec![
                LoginUri::new("https://secure.example.com/login"),
                LoginUri::new(
                    "http://user:URI_SECRET@plain.example.com:8080/path?key=URI_KEY#frag",
                ),
                LoginUri::new(UNDECRYPTABLE_URI),
                LoginUri::new("HTTP://second.example.com/other"),
            ],
        },
    );
    item.revision_date = NOW;
    let report = report_of(vec![item]);
    let findings = &report.items[0].findings;

    let insecure: Vec<&str> = findings
        .iter()
        .filter_map(|finding| match finding {
            Finding::InsecureUri { uri } => Some(uri.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        insecure,
        vec!["http://plain.example.com:8080", "http://second.example.com"]
    );
    assert!(findings.contains(&Finding::UriUninspectable));
    assert!(!findings.contains(&Finding::NoUri));
    assert_eq!(findings.len(), 3, "{findings:?}");

    for rendered in [
        format!("{report:?}"),
        serde_json::to_string(&report).unwrap(),
    ] {
        for secret in [
            "URI_SECRET",
            "URI_KEY",
            "user:URI_SECRET",
            "/path",
            "#frag",
            "secure.example.com",
        ] {
            assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
        }
    }
}

#[test]
fn duplicate_http_uris_on_one_host_are_counted_twice_today() {
    // Characterization of the current behaviour, not a desired invariant:
    // `audit_item` pushes one `InsecureUri` per URI entry (health.rs:857-879)
    // without deduplicating by host, so two http URIs on the same host produce
    // two findings. `Report::total_findings`/`count_of` count both; `affected`
    // stays item-scoped. This was reconsidered in R2 and deliberately left
    // as-is: every insecure entry is worth reporting, and deduplicating by the
    // masked host would need a new rule (how to merge different ports/paths)
    // plus a UI wording change. Pinning the double count keeps that decision
    // explicit and makes any future dedup a reviewed change.
    let mut item = VaultItem::new(
        "dup-http",
        "Duplicate HTTP",
        ItemData::Login {
            username: "u".into(),
            password: Zeroizing::new("vT7#kQm2!zR9wP4$xL8@".into()),
            totp: Zeroizing::new("GEZDGNBVGY3TQOJQ".into()),
            uris: vec![
                LoginUri::new("http://dup.example.com/path-a"),
                // Port 80 is the scheme default, so `mask_uri` drops it and
                // both findings render the same masked host.
                LoginUri::new("http://dup.example.com:80/path-b?token=URI_SECRET"),
                LoginUri::new("https://dup.example.com/secure"),
            ],
        },
    );
    item.revision_date = NOW;
    let report = report_of(vec![item]);

    let insecure: Vec<&str> = report.items[0]
        .findings
        .iter()
        .filter_map(|finding| match finding {
            Finding::InsecureUri { uri } => Some(uri.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        insecure,
        vec!["http://dup.example.com", "http://dup.example.com"],
        "two http URI entries produce two identical masked findings"
    );
    // No other finding should be present: strong password, valid TOTP, named
    // item and revision == NOW avoid weak/reuse/TOTP/unnamed/stale findings.
    assert_eq!(report.items[0].findings.len(), 2, "{:?}", report.items[0]);
    assert_eq!(report.total_findings(), 2);
    assert_eq!(
        report.affected(),
        1,
        "findings are counted per URI, items once"
    );
    assert_eq!(report.count_of(Severity::High), 2);
    assert_eq!(report.count_of(Severity::Medium), 0);
    assert_eq!(report.count_of(Severity::Low), 0);
    let summary = report.summary();
    assert!(summary.contains("1 件に 2 個の問題"), "{summary}");
    assert!(summary.contains("高 2"), "{summary}");
    // The raw URI token never reaches the rendered finding.
    assert!(!format!("{report:?}").contains("URI_SECRET"));

    // Control: a single http URI on the same host yields exactly one finding,
    // so the doubling above is caused by the duplicate entry, not the fixture.
    let mut single_item = VaultItem::new(
        "single-http",
        "Single HTTP",
        ItemData::Login {
            username: "u".into(),
            password: Zeroizing::new("vT7#kQm2!zR9wP4$xL8@".into()),
            totp: Zeroizing::new("GEZDGNBVGY3TQOJQ".into()),
            uris: vec![LoginUri::new("http://dup.example.com/path-a")],
        },
    );
    single_item.revision_date = NOW;
    let single = report_of(vec![single_item]);
    assert_eq!(single.total_findings(), 1, "{:?}", single.items);
    assert_eq!(single.count_of(Severity::High), 1);
    assert_eq!(single.affected(), 1);
}

#[test]
fn whitespace_only_totp_field_counts_as_unset() {
    // A field containing only whitespace carries no secret: `is_valid_secret`
    // rejects it and the audit reports `NoTotp`. `has_totp_field` must agree
    // instead of claiming the field is present (health.rs:717-728), or the UI
    // badge would contradict the cryptographically unset secret.
    for (index, blank) in ["", " ", "\t\n", "\u{3000}"].iter().enumerate() {
        let item = login(
            &format!("blank-{index}"),
            "Blank",
            "vT7#kQm2!zR9wP4$xL8@",
            "https://a.example",
            blank,
        );
        assert!(!has_totp_field(&item), "{blank:?} must be unset");
        assert!(!has_usable_totp(&item), "{blank:?} must be unusable");
        assert!(!crate::totp::is_valid_secret(blank));
    }

    let report = report_of(vec![
        login(
            "blank",
            "Blank",
            "vT7#kQm2!zR9wP4$xL8@",
            "https://a.example",
            "  \t ",
        ),
        login(
            "good",
            "Good",
            "tQ8#wLr1!eZ5vKp3$sM7@",
            "https://b.example",
            "GEZDGNBVGY3TQOJQ",
        ),
    ]);
    let blank = report
        .items
        .iter()
        .find(|item| item.id == "blank")
        .expect("the blank-TOTP login must be reported");
    assert!(blank.findings.contains(&Finding::NoTotp), "{blank:?}");
    assert!(
        !blank.findings.contains(&Finding::TotpUninspectable),
        "{blank:?}"
    );
    assert_eq!(report.logins, 2);
    assert_eq!(report.with_totp, 1);
}

#[test]
fn cf_only_totp_field_counts_as_unset() {
    // `has_totp_field` now shares the model's `is_visually_empty` rule: a field
    // made only of Unicode Cf (with or without whitespace) renders nothing and
    // carries no secret, so it must agree with `NoTotp` and `with_totp`.
    for (index, blank) in [
        "\u{200b}",
        "\u{feff}\u{200d}",
        " \u{200b}\t\u{2060} ",
        "\u{ad}",
    ]
    .into_iter()
    .enumerate()
    {
        let item = login(
            &format!("cf-{index}"),
            "Cf",
            "vT7#kQm2!zR9wP4$xL8@",
            "https://a.example",
            blank,
        );
        assert!(!has_totp_field(&item), "{blank:?}");
        assert!(!has_usable_totp(&item), "{blank:?}");
        assert!(!crate::totp::is_valid_secret(blank), "{blank:?}");
    }

    // Controls: an undecryptable marker is still a present field (2FA is
    // known to be configured), and a real base32 secret is present and usable.
    let marked = login(
        "marked",
        "Marked",
        "wU8$kRl3#aS0yM7&tD2!",
        "https://b.example",
        UNDECRYPTABLE_TOTP,
    );
    assert!(has_totp_field(&marked));
    assert!(!has_usable_totp(&marked));
    let good = login(
        "good",
        "Good",
        "tQ8#wLr1!eZ5vKp3$sM7@",
        "https://c.example",
        "GEZDGNBVGY3TQOJQ",
    );
    assert!(has_totp_field(&good));
    assert!(has_usable_totp(&good));

    let report = report_of(vec![
        login(
            "cf",
            "Cf",
            "vT7#kQm2!zR9wP4$xL8@",
            "https://d.example",
            "\u{200b} \u{200d}",
        ),
        good,
    ]);
    let cf = report
        .items
        .iter()
        .find(|item| item.id == "cf")
        .expect("the Cf-only login must be reported");
    assert!(cf.findings.contains(&Finding::NoTotp), "{cf:?}");
    assert!(!cf.findings.contains(&Finding::TotpUninspectable), "{cf:?}");
    assert_eq!(report.logins, 2);
    assert_eq!(report.with_totp, 1);
}

#[test]
fn single_slash_http_uris_are_detected_as_insecure() {
    // Browsers normalize `http:/host` to `http://host`, so a single slash is
    // still an insecure scheme. The check (health.rs:884) must accept `http:/`
    // as a prefix, not only `http://`.
    for raw in [
        "http:/example.com",
        "HTTP:/Example.com",
        "http:/user:token@example.com/path?key=secret",
        "http:\\example.com",
    ] {
        let report = report_of(vec![login("1", "A", "vT7#kQm2!zR9wP4$xL8@", raw, "SECRET")]);
        let finding = report.items[0]
            .findings
            .iter()
            .find(|finding| matches!(finding, Finding::InsecureUri { .. }))
            .unwrap_or_else(|| panic!("single-slash URI was not detected: {raw:?}"));
        let Finding::InsecureUri { uri } = finding else {
            unreachable!()
        };
        assert_eq!(uri, "http://example.com", "raw: {raw:?}");
        assert!(!finding.message().contains("token"), "{raw:?}");
    }

    // https はフラグしない（スラッシュ無しの http: は InsecureUri として検出する）。
    let raw = "https:/example.com";
    let report = report_of(vec![login("2", "B", "vT7#kQm2!zR9wP4$xL8@", raw, "SECRET")]);
    assert!(
        !report.items.iter().any(|item| item
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::InsecureUri { .. }))),
        "{raw:?}"
    );

    let report = report_of(vec![login(
        "2",
        "B",
        "vT7#kQm2!zR9wP4$xL8@",
        "http:example.com",
        "SECRET",
    )]);
    assert!(
        report.items.iter().any(|item| item
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::InsecureUri { .. }))),
        "http:example.com must be flagged as insecure"
    );
}

#[test]
fn cc_only_totp_field_counts_as_unset() {
    // Same Cc coverage for the TOTP badge/finding/counter triad: a field made
    // only of NUL/DEL/C1 controls has no secret, so `has_totp_field` and
    // `has_usable_totp` must be false and the audit must emit NoTotp, not
    // TotpUninspectable (health.rs:727-730, 829-834).
    for (index, blank) in [
        "\u{0}",
        "\u{1f}",
        "\u{7f}",
        "\u{80}",
        "\u{9f}",
        " \u{0}\t\u{9f} ",
    ]
    .into_iter()
    .enumerate()
    {
        let item = login(
            &format!("cc-{index}"),
            "Cc",
            "vT7#kQm2!zR9wP4$xL8@",
            "https://a.example",
            blank,
        );
        assert!(!has_totp_field(&item), "totp={blank:?}");
        assert!(!has_usable_totp(&item), "totp={blank:?}");
    }

    let report = report_of(vec![
        login(
            "cc-blank",
            "Cc",
            "vT7#kQm2!zR9wP4$xL8@",
            "https://a.example",
            "\u{0}\u{9f}",
        ),
        login(
            "good",
            "Good",
            "tQ8#wLr1!eZ5vKp3$sM7@",
            "https://b.example",
            "GEZDGNBVGY3TQOJQ",
        ),
    ]);
    let blank = report
        .items
        .iter()
        .find(|item| item.id == "cc-blank")
        .expect("the Cc-only login must be reported");
    assert!(blank.findings.contains(&Finding::NoTotp), "{blank:?}");
    assert!(
        !blank.findings.contains(&Finding::TotpUninspectable),
        "{blank:?}"
    );
    assert_eq!(report.logins, 2);
    assert_eq!(report.with_totp, 1);
}

#[test]
fn mark_only_totp_field_is_present_but_not_usable_and_reports_no_totp() {
    // The TOTP badge uses the narrow `is_visually_empty` rule, which excludes
    // whitespace/Cc/Cf but not Unicode marks; duplicate detection and search
    // use the stricter `has_no_visible_identity` rule (model.rs:114-149).
    // A mark-only secret is therefore a *present* field with no usable value:
    // `is_valid_secret` rejects it and the audit emits NoTotp, not
    // TotpUninspectable.
    const MARK_ONLY: &str = "\u{0301}\u{0300}";
    assert!(!crate::model::credential_is_blank(MARK_ONLY));
    assert!(crate::model::has_no_visible_identity(MARK_ONLY));
    assert!(!crate::totp::is_valid_secret(MARK_ONLY));

    let item = login(
        "mark-totp",
        "MarkTOTP",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        MARK_ONLY,
    );
    assert!(has_totp_field(&item));
    assert!(!has_usable_totp(&item));

    let report = report_of(vec![item]);
    assert_eq!(
        report.items[0].findings,
        vec![Finding::NoTotp],
        "{report:?}"
    );
    assert_eq!(report.logins, 1);
    assert_eq!(report.with_totp, 0);
    assert_eq!(report.totp_coverage(), 0.0);
}
