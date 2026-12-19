use super::*;

#[test]
fn to_text_reports_totp_coverage_and_medium_low_counts() {
    // Three logins with https URIs so no High/InsecureUri finding can skew the
    // counts: one weak password (Medium), one missing TOTP (Low), one clean
    // login with a usable TOTP. The weak-password login also carries a valid
    // base32 secret, so coverage is 2/3 -> 67% after rounding.
    let weak = login("1", "Weak", "1234", "https://a.example", "SECRET");
    let no_totp = login(
        "2",
        "NoTotp",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://b.example",
        "",
    );
    let clean = login(
        "3",
        "Clean",
        "tQ8#wLr1!eZ5vKp3$sM7@",
        "https://c.example",
        "GEZDGNBVGY3TQOJQ",
    );
    let report = report_of(vec![weak, no_totp, clean]);

    assert_eq!(report.examined, 3);
    assert_eq!(report.logins, 3);
    assert_eq!(report.with_totp, 2);
    assert_eq!(report.affected(), 2);
    assert_eq!(report.total_findings(), 2);
    assert_eq!(report.count_of(Severity::High), 0);
    assert_eq!(report.count_of(Severity::Medium), 1);
    assert_eq!(report.count_of(Severity::Low), 1);

    let summary = report.summary();
    assert!(summary.contains("高 0 / 中 1 / 低 1"), "{summary}");
    assert!(summary.contains("パスワード検査対象外: 0 件"), "{summary}");

    // `to_text()` (health.rs:256-282) pins the TOTP coverage line separately
    // from the summary: the ratio, denominator and rounded percentage must all
    // be rendered, not just the `totp_coverage()` float.
    let text = report.to_text();
    assert!(text.starts_with("Vault 健全性レポート\n"), "{text}");
    assert!(text.contains(summary.as_str()), "{text}");
    assert!(text.contains("TOTP 設定済み: 2/3 (67%)\n"), "{text}");
    assert!(text.contains("パスワード検査対象外: 0 件\n"), "{text}");
}

#[test]
fn to_text_renders_the_item_kind_label_for_every_kind() {
    // `Report::to_text` (health.rs:271-277) renders each finding-bearing item
    // as `[severity] name (kind.label())`. All five `ItemKind` labels are
    // user-visible vocabulary in the exported report, so pin the exact line
    // for each kind: a label regression must not silently relabel an item.
    let kinds = [
        (ItemKind::Login, "ログイン"),
        (ItemKind::SecureNote, "メモ"),
        (ItemKind::Card, "カード"),
        (ItemKind::Identity, "ID"),
        (ItemKind::SshKey, "SSH鍵"),
    ];
    let severity_label = Finding::Unnamed.severity().label();
    let report = Report {
        examined: kinds.len(),
        items: kinds
            .iter()
            .map(|(kind, _)| ItemReport {
                id: format!("id-{}", kind.to_wire()),
                name: format!("Name-{}", kind.to_wire()),
                kind: *kind,
                findings: vec![Finding::Unnamed],
            })
            .collect(),
        ..Report::default()
    };

    let text = report.to_text();
    for (kind, label) in kinds {
        let name = format!("Name-{}", kind.to_wire());
        assert!(
            text.contains(&format!("[{severity_label}] {name} ({label})\n")),
            "missing kind label {label:?} for {name}: {text}"
        );
    }
    // A stub that printed one label for every item could not satisfy the
    // five distinct per-name assertions above; guard the premise as well.
    let labels: Vec<_> = kinds.iter().map(|(_, label)| *label).collect();
    for (index, label) in labels.iter().enumerate() {
        assert!(!labels[..index].contains(label), "duplicate label: {label}");
    }
}

#[test]
fn evidence_text_reports_when_there_is_no_login() {
    let report = report_of(Vec::new());
    assert_eq!(report.examined, 0);
    assert_eq!(report.logins, 0);
    assert_eq!(report.totp_coverage(), 0.0);
    let text = report.to_text();
    assert!(text.contains("Vault 健全性レポート"), "{text}");
    assert!(text.contains("TOTP 設定済み: 0/0 (0%)\n"), "{text}");
}

#[test]
fn evidence_text_reports_zero_totp_coverage_when_items_are_not_logins() {
    // A vault may hold non-login items while `logins` stays 0. The coverage
    // line must still be rendered with a zero denominator (health.rs:261-266),
    // not skipped or turned into a NaN/infinity percentage.
    let mut card = VaultItem::new("1", "Visa", ItemData::Card(CardData::default()));
    card.revision_date = NOW;
    let report = report_of(vec![card]);
    assert_eq!(report.examined, 1);
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.logins, 0);
    assert_eq!(report.with_totp, 0);
    assert_eq!(report.totp_coverage(), 0.0);
    let text = report.to_text();
    assert!(text.contains("Vault 健全性レポート"), "{text}");
    assert!(text.contains("TOTP 設定済み: 0/0 (0%)\n"), "{text}");
}

#[test]
fn item_without_findings_has_no_worst_severity() {
    let item = ItemReport {
        id: "x".into(),
        name: "Clean".into(),
        kind: ItemKind::Login,
        findings: Vec::new(),
    };
    assert_eq!(item.worst(), None);
}

#[test]
fn every_finding_has_a_nonempty_message() {
    let findings = [
        Finding::WeakPassword { bits: 10 },
        Finding::ReusedPassword { count: 2 },
        Finding::Stale { days: 400 },
        Finding::InsecureUri {
            uri: "http://example.com".into(),
        },
        Finding::NoTotp,
        Finding::TotpUninspectable,
        Finding::PasswordUninspectable,
        Finding::NoUri,
        Finding::UriUninspectable,
        Finding::NoCardNumber,
        Finding::SshFingerprintMismatch {
            computed: "SHA256:AAAA".into(),
        },
        Finding::SshFingerprintInvalid,
        Finding::Unnamed,
    ];
    for finding in findings {
        let message = finding.message();
        assert!(!message.trim().is_empty(), "{finding:?}");
    }
}

#[test]
fn insecure_uri_messages_never_include_secrets() {
    let finding = Finding::InsecureUri {
        uri: "http://user:token@example.com/path?key=secret".into(),
    };
    let message = finding.message();
    assert!(message.contains("http://example.com"), "{message}");
    assert!(!message.contains("token"), "{message}");
    assert!(!message.contains("secret"), "{message}");
}

#[test]
fn uninspectable_marker_never_reaches_report_debug_serde_or_messages() {
    let report = report_of(vec![login(
        "1",
        "Undecryptable",
        UNDECRYPTABLE_PASSWORD,
        "https://a.example",
        "SECRET",
    )]);
    let finding = Finding::PasswordUninspectable;
    for rendered in [
        format!("{report:?}"),
        serde_json::to_string(&report).expect("serialize report"),
        format!("{finding:?}"),
        serde_json::to_string(&finding).expect("serialize finding"),
        finding.message(),
    ] {
        assert!(!rendered.contains("undecryptable"), "{rendered}");
        assert!(!rendered.contains('\0'), "{rendered:?}");
    }
}

#[test]
fn insecure_uri_message_shows_the_stored_mask_once() {
    // `audit_item` stores an already-masked URI (scheme + host only).
    // `mask_uri` is idempotent, so rendering it again must keep that value.
    let finding = Finding::InsecureUri {
        uri: "http://example.com:8080".into(),
    };
    assert_eq!(finding.message(), "http の URI（http://example.com:8080）");
    // A status marker must not be reinterpreted as an invalid URI.
    let marker = Finding::InsecureUri {
        uri: "（復号できませんでした）".into(),
    };
    assert_eq!(marker.message(), "http の URI（（復号できませんでした））");
}

#[test]
fn mismatch_computed_fingerprint_reaches_the_finding_message() {
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMVYTn6DgHoRS29obD0RhrnbKgHhM1eqLvmbTWMGwSmR fp-test@example";
    const COMPUTED: &str = "SHA256:rU5/Ssu4iQF+Dh5DRCbEpCjexkxaSKWYzYW9pUPi7R0";
    let key = VaultItem::new(
        "ssh-mismatch",
        "SSH key",
        ItemData::SshKey(SshKeyData {
            public_key: KEY.into(),
            private_key: String::new().into(),
            fingerprint: "SHA256:DIFFERENT".into(),
        }),
    );
    let ItemData::SshKey(ssh) = &key.data else {
        panic!("the fixture must be an SSH key")
    };
    let computed = match ssh.verify_fingerprint() {
        crate::model::FingerprintVerify::Mismatch { computed } => computed,
        other => panic!("a wrong stored fingerprint must be a mismatch: {other:?}"),
    };
    assert_eq!(computed, COMPUTED);

    let report = report_of(vec![key]);
    let finding = report.items[0]
        .findings
        .iter()
        .find(|finding| matches!(finding, Finding::SshFingerprintMismatch { .. }))
        .expect("the recomputed mismatch must be audited");
    let Finding::SshFingerprintMismatch { computed: reported } = finding else {
        panic!("the finding must be a fingerprint mismatch")
    };
    assert_eq!(reported, &computed, "computed must propagate unchanged");
    let message = finding.message();
    assert!(message.contains("計算値"), "{message}");
    assert!(message.contains(COMPUTED), "{message}");
}

#[test]
fn empty_names_use_a_placeholder_in_the_report() {
    // The placeholder covers every name whose `trim()` is empty, including
    // whitespace-only ones (see `unnamed_items_are_reported`).
    for name in ["", "  ", "\t\n", "\u{3000}"] {
        let mut item = login(
            "1",
            name,
            "vT7#kQm2!zR9wP4$xL8@",
            "https://a.example",
            "GEZDGNBVGY3TQOJQ",
        );
        item.revision_date = NOW;
        let report = report_of(vec![item]);

        let reported = report
            .items
            .iter()
            .find(|entry| entry.id == "1")
            .expect("the unnamed item must be reported");
        assert_eq!(reported.name, "(名称未設定)", "name={name:?}");
        assert!(
            reported.findings.contains(&Finding::Unnamed),
            "name={name:?}"
        );
        assert!(report.to_text().contains("(名称未設定)"), "name={name:?}");
    }
}

#[test]
fn cf_only_names_use_the_unnamed_finding_and_placeholder() {
    // `trim()` does not remove Unicode Cf, so a name made only of zero-width
    // space / bidi controls rendered blank while escaping both the `Unnamed`
    // finding and the "(名称未設定)" placeholder. Both now share the model's
    // `is_visually_empty` rule with the TOTP badge and search paths.
    for (index, name) in [
        "\u{200b}",
        "\u{feff}\u{200d}",
        " \u{200b}\t\u{2060} ",
        "\u{ad}",
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("cf-name-{index}");
        let mut item = login(
            &id,
            name,
            "vT7#kQm2!zR9wP4$xL8@",
            "https://a.example",
            "GEZDGNBVGY3TQOJQ",
        );
        item.revision_date = NOW;
        let report = report_of(vec![item]);
        let reported = report
            .items
            .iter()
            .find(|entry| entry.id == id)
            .expect("the unnamed item must be reported");
        assert_eq!(reported.name, "(名称未設定)", "name={name:?}");
        assert!(
            reported.findings.contains(&Finding::Unnamed),
            "name={name:?}"
        );
        assert!(report.to_text().contains("(名称未設定)"), "name={name:?}");
    }

    // Control: a visible character alongside Cf is a real name and must not
    // be reported as unnamed.
    let mut named = login(
        "cf-visible-name",
        "\u{200b}GitHub",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    );
    named.revision_date = NOW;
    let report = report_of(vec![named]);
    assert!(
        !report.items.iter().any(|item| item.id == "cf-visible-name"),
        "a name with visible text is not unnamed: {:?}",
        report.items
    );
}

#[test]
fn cc_only_names_use_the_unnamed_finding_and_placeholder() {
    // The Cf-only sibling covers format characters. Cc (NUL, DEL, C1 controls)
    // is not whitespace either, so `trim()` alone leaves such a name looking
    // present. `is_visually_empty` also tests `char::is_control`, so these must
    // take the same Unnamed + placeholder path (health.rs:799, 769).
    for (index, name) in [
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
        let id = format!("cc-name-{index}");
        let mut item = login(
            &id,
            name,
            "vT7#kQm2!zR9wP4$xL8@",
            "https://a.example",
            "GEZDGNBVGY3TQOJQ",
        );
        item.revision_date = NOW;
        let report = report_of(vec![item]);
        let reported = report
            .items
            .iter()
            .find(|entry| entry.id == id)
            .expect("the unnamed item must be reported");
        assert_eq!(reported.name, "(名称未設定)", "name={name:?}");
        assert!(
            reported.findings.contains(&Finding::Unnamed),
            "name={name:?}: {:?}",
            reported.findings
        );
        assert!(report.to_text().contains("(名称未設定)"), "name={name:?}");
    }

    // Control: a visible character beside a control is a real name and must
    // not be reported as unnamed (the login is otherwise clean).
    let mut named = login(
        "cc-visible-name",
        "\u{0}GitHub",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    );
    named.revision_date = NOW;
    assert!(
        !report_of(vec![named])
            .items
            .iter()
            .any(|item| item.id == "cc-visible-name"),
        "a name with visible text is not unnamed"
    );
}

// --- R2-CORE-121: numeric rendering in Finding::message ---

#[test]
fn finding_message_renders_weak_bits_and_stale_days_numbers() {
    // `Finding::message` interpolates its payload fields verbatim
    // (health.rs:88-92). Pin the exact text: the full-string comparison already
    // proves the digits and the unit suffix are present, so separate
    // `contains` checks would be implied by (and weaker than) this assertion.
    for bits in [0u32, 1, 13, 40, 41, 999, u32::MAX] {
        let message = Finding::WeakPassword { bits }.message();
        assert_eq!(message, format!("弱いパスワード（推定 {bits} bit）"));
    }
    for days in [0i64, 1, 7, 365, 400, 10_000, i64::MIN, i64::MAX] {
        let message = Finding::Stale { days }.message();
        assert_eq!(message, format!("{days} 日以上更新されていない"));
    }
    // Distinct payloads must render distinctly: no shared placeholder.
    assert_ne!(
        Finding::WeakPassword { bits: 13 }.message(),
        Finding::WeakPassword { bits: 31 }.message()
    );
    assert_ne!(
        Finding::Stale { days: 400 }.message(),
        Finding::Stale { days: 40 }.message()
    );
}

#[test]
fn report_text_renders_finding_numbers() {
    // End-to-end: `to_text` renders each finding through `message`
    // (health.rs:278-280), so the values observed in the report must be the
    // same numbers carried by the finding variants.
    let mut item = login("1", "StaleWeak", "1234", "https://a.example", "SECRET");
    item.revision_date = NOW - 400 * 86_400;
    let report = report_of(vec![item]);
    assert!(report.items[0]
        .findings
        .contains(&Finding::WeakPassword { bits: 13 }));
    assert!(report.items[0]
        .findings
        .contains(&Finding::Stale { days: 400 }));

    let text = report.to_text();
    assert!(text.contains("推定 13 bit"), "{text}");
    assert!(text.contains("400 日以上更新されていない"), "{text}");
}

#[test]
fn to_text_uses_a_question_mark_for_an_item_without_findings() {
    // `ItemReport::worst` (health.rs:171-173) returns None for an empty
    // finding list and `Report::to_text` renders that as "?" instead of a
    // severity label. `audit` skips clean items, so only a hand-built Report
    // (as the UI/tests also construct) reaches this arm.
    let clean = ItemReport {
        id: "clean".into(),
        name: "Clean".into(),
        kind: ItemKind::Login,
        findings: Vec::new(),
    };
    assert_eq!(clean.worst(), None);
    let report = Report {
        examined: 1,
        items: vec![clean],
        ..Report::default()
    };
    let text = report.to_text();
    assert!(text.contains("[?] Clean (ログイン)\n"), "{text}");
    assert!(!text.contains("  - "), "{text}");
}

#[test]
fn to_text_renders_uninspectable_finding_lines() {
    use crate::vault_sync::UNDECRYPTABLE_URI;

    // The three "検査対象外" findings are informational, not weak/security
    // failures. Every one must still get its own `to_text` line so a reader
    // knows which check could not run (health.rs:278-280).
    let report = report_of(vec![login(
        "uninspectable",
        "Uninspectable",
        UNDECRYPTABLE_PASSWORD,
        UNDECRYPTABLE_URI,
        UNDECRYPTABLE_TOTP,
    )]);
    let item = &report.items[0];
    assert_eq!(
        item.findings,
        vec![
            Finding::PasswordUninspectable,
            Finding::TotpUninspectable,
            Finding::UriUninspectable,
        ],
        "{item:?}"
    );
    assert_eq!(item.worst(), Some(Severity::Low));

    let text = report.to_text();
    assert!(text.contains("[低] Uninspectable (ログイン)\n"), "{text}");
    for line in [
        "  - パスワード検査対象外（復号できませんでした）\n",
        "  - TOTP 検査対象外（復号できませんでした）\n",
        "  - URI 検査対象外（復号できませんでした）\n",
    ] {
        assert!(text.contains(line), "missing {line:?}: {text}");
    }
    // The password exclusion is also part of the summary and its own line.
    assert!(text.contains("パスワード検査対象外: 1 件\n"), "{text}");
}
