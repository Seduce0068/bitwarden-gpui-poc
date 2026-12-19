use super::*;

#[test]
fn mixed_case_single_character_runs_get_the_all_same_penalty() {
    // The all-same check folds case first: `aAaAaA` is one repeated
    // character, not six independent draws from a mixed-case pool. Testing
    // the original code points let it keep a positive score.
    for password in ["aAaAaA", "AaAaAa", "aAaAaA1", "AaAaAa42"] {
        assert_eq!(estimate_entropy(password), 0, "{password}");
    }
    // A genuine mixed run still scores from the character pool, and the
    // separate word + trailing-digit discount is untouched by the folded
    // all-same check.
    assert!(estimate_entropy("aAbBcC") > 0);
    assert!(estimate_entropy("sunflower42") > estimate_entropy("sunflower"));
}

#[test]
fn longer_and_wider_passwords_score_higher() {
    let short = estimate_entropy("aB3!");
    let long = estimate_entropy("aB3!aB3!aB3!aB3!");
    assert!(long > short, "{long} vs {short}");
    let narrow = estimate_entropy("abcdefghijklmnop");
    let wide = estimate_entropy("aB3!aB3!aB3!aB3!");
    assert!(wide > narrow, "{wide} vs {narrow}");
}

#[test]
fn strength_buckets_follow_the_estimate() {
    let (bits, strength) = password_strength("1234");
    assert!(bits < 50);
    assert_eq!(strength, Strength::Weak);
    let (bits, strength) = password_strength("vT7#kQm2!zR9wP4$xL8@");
    assert!(bits >= 90, "{bits}");
    assert_eq!(strength, Strength::Strong);
}

#[test]
fn weak_and_reused_passwords_are_reported() {
    let report = report_of(vec![
        login("1", "A", "1234", "https://a.example", "SECRET"),
        login("2", "B", "1234", "https://b.example", "SECRET"),
    ]);
    assert_eq!(report.examined, 2);
    assert_eq!(report.logins, 2);
    assert_eq!(report.with_totp, 2);
    assert!((report.totp_coverage() - 1.0).abs() < 1e-6);
    assert_eq!(report.affected(), 2);
    // Each item: weak + reused = 2 findings.
    assert_eq!(report.total_findings(), 4);
    assert_eq!(report.count_of(Severity::High), 2);
    assert_eq!(report.count_of(Severity::Medium), 2);
    for item in &report.items {
        assert!(item
            .findings
            .contains(&Finding::ReusedPassword { count: 2 }));
        assert!(item.findings.contains(&Finding::WeakPassword { bits: 13 }));
    }
}

#[test]
fn a_password_used_once_is_not_reuse() {
    let report = report_of(vec![login(
        "1",
        "A",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        "S",
    )]);
    assert!(!report
        .items
        .iter()
        .flat_map(|item| item.findings.iter())
        .any(|finding| matches!(finding, Finding::ReusedPassword { .. })));
}

#[test]
fn reused_passwords_compare_exactly() {
    let report = report_of(vec![
        login("1", "A", "same", "https://a.example", "S"),
        login("2", "B", "same", "https://b.example", "S"),
        login("3", "C", "Same", "https://c.example", "S"),
    ]);
    let reused: Vec<usize> = report
        .items
        .iter()
        .flat_map(|item| item.findings.iter())
        .filter_map(|finding| match finding {
            Finding::ReusedPassword { count } => Some(*count),
            _ => None,
        })
        .collect();
    assert_eq!(reused, vec![2, 2]);
}

#[test]
fn a_password_shared_by_three_logins_reports_a_count_of_three() {
    // `audit_item` reports the whole group size (health.rs:827-831), not a
    // fixed "2 件". A strong shared password keeps WeakPassword out of the
    // way so only the reuse finding carries the count.
    const SHARED: &str = "vT7#kQm2!zR9wP4$xL8@";
    let report = report_of(vec![
        login("1", "A", SHARED, "https://a.example", "GEZDGNBVGY3TQOJQ"),
        login("2", "B", SHARED, "https://b.example", "GEZDGNBVGY3TQOJQ"),
        login("3", "C", SHARED, "https://c.example", "GEZDGNBVGY3TQOJQ"),
    ]);
    let counts: Vec<usize> = report
        .items
        .iter()
        .flat_map(|item| item.findings.iter())
        .filter_map(|finding| match finding {
            Finding::ReusedPassword { count } => Some(*count),
            _ => None,
        })
        .collect();
    assert_eq!(counts, vec![3, 3, 3]);
    assert_eq!(report.examined, 3);
    assert_eq!(report.logins, 3);
    assert_eq!(report.affected(), 3);
    let message = (Finding::ReusedPassword { count: 3 }).message();
    assert!(message.contains("3 件"), "{message}");
    assert!(!message.contains("2 件"), "{message}");
}

#[test]
fn findings_sort_and_summarize() {
    let report = report_of(vec![login("1", "Weak", "1234", "http://a.example", "")]);
    assert_eq!(report.items[0].worst(), Some(Severity::High));
    let summary = report.summary();
    assert!(summary.contains("1 件を検査"), "{summary}");
    assert!(summary.contains("高 1"), "{summary}");
    let text = report.to_text();
    assert!(text.contains("Vault 健全性レポート"));
    assert!(text.contains("Weak"));
    assert!(text.contains("弱いパスワード"));
}

#[test]
fn a_clean_vault_reports_no_problems() {
    let mut item = login(
        "1",
        "Clean",
        "vT7#kQm2!zR9wP4$xL8@bN6",
        "https://clean.example",
        "GEZDGNBVGY3TQOJQ",
    );
    item.revision_date = NOW;
    let report = report_of(vec![item]);
    assert!(report.items.is_empty());
    assert_eq!(report.total_findings(), 0);
    assert_eq!(report.affected(), 0);
    assert!(report.summary().contains("問題は見つかりませんでした"));
    assert_eq!(report.totp_coverage(), 1.0);
}

#[test]
fn cards_without_a_number_are_flagged_and_notes_are_not() {
    let mut card = VaultItem::new("1", "Visa", ItemData::Card(CardData::default()));
    card.revision_date = NOW;
    let mut note = VaultItem::new("2", "Note", ItemData::SecureNote { text: "hi".into() });
    note.revision_date = NOW;
    note.folder_id = Some("f".into());
    let report = report_of(vec![card, note]);
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].id, "1");
    assert!(report.items[0].findings.contains(&Finding::NoCardNumber));
    assert!(!report.items[0].findings.contains(&Finding::NoUri));
    assert!(
        !report.items.iter().any(|item| item.id == "2"),
        "a note inside a folder must not be flagged"
    );
}

#[test]
fn severity_labels_and_ordering() {
    assert!(Severity::High > Severity::Medium);
    assert!(Severity::Medium > Severity::Low);
    assert_eq!(Severity::Low.label(), "低");
    assert!(Finding::NoTotp.message().contains("TOTP"));
    assert!(Finding::NoUri.message().contains("URI"));
    assert!(Finding::NoCardNumber.message().contains("カード番号"));
    assert!(Finding::Unnamed.message().contains("名前"));
}

#[test]
fn findings_within_an_item_are_sorted_by_severity() {
    // The audit sorts each item's findings worst-first (health.rs:766-768).
    // One item collects all three severities: reuse + insecure URI (High),
    // weak password + stale (Medium) and a missing TOTP (Low).
    let mut primary = login("1", "Primary", "1234", "http://a.example", "");
    primary.revision_date = NOW - 400 * 86_400;
    let second = login("2", "Second", "1234", "https://b.example", "SECRET");
    let report = report_of(vec![primary, second]);
    let item = report
        .items
        .iter()
        .find(|item| item.id == "1")
        .expect("the item has findings");

    let severities: Vec<Severity> = item.findings.iter().map(Finding::severity).collect();
    assert_eq!(
        severities,
        vec![
            Severity::High,
            Severity::High,
            Severity::Medium,
            Severity::Medium,
            Severity::Low,
        ],
        "{item:?}"
    );
    assert!(matches!(
        item.findings[0],
        Finding::ReusedPassword { count: 2 }
    ));
    assert!(matches!(item.findings[1], Finding::InsecureUri { .. }));
    assert!(matches!(item.findings[2], Finding::WeakPassword { .. }));
    assert!(matches!(item.findings[3], Finding::Stale { .. }));
    assert_eq!(item.findings[4], Finding::NoTotp);
    assert_eq!(item.worst(), Some(Severity::High));
}

#[test]
fn every_finding_variant_has_a_documented_severity() {
    // `Finding::severity` (health.rs:116-130) partitions all 13 variants into
    // High/Medium/Low. This table pins every current arm, so adding a finding
    // variant is an explicit, reviewed change to this expectation as well.
    let cases = [
        (Finding::WeakPassword { bits: 10 }, Severity::Medium),
        (Finding::ReusedPassword { count: 2 }, Severity::High),
        (Finding::Stale { days: 400 }, Severity::Medium),
        (
            Finding::InsecureUri {
                uri: "http://example.com".into(),
            },
            Severity::High,
        ),
        (Finding::NoTotp, Severity::Low),
        (Finding::TotpUninspectable, Severity::Low),
        (Finding::PasswordUninspectable, Severity::Low),
        (Finding::NoUri, Severity::Low),
        (Finding::UriUninspectable, Severity::Low),
        (Finding::NoCardNumber, Severity::Medium),
        (
            Finding::SshFingerprintMismatch {
                computed: "SHA256:AAAA".into(),
            },
            Severity::High,
        ),
        (Finding::SshFingerprintInvalid, Severity::Low),
        (Finding::Unnamed, Severity::Low),
    ];
    assert_eq!(cases.len(), 13);
    for (finding, expected) in cases {
        assert_eq!(finding.severity(), expected, "{finding:?}");
    }
}

#[test]
fn empty_passwords_are_reported_as_weak() {
    let report = report_of(vec![
        login("1", "Empty", "", "https://a.example", "SECRET"),
        login("2", "Another", "", "https://b.example", "SECRET"),
    ]);
    assert_eq!(report.items.len(), 2);
    for item in &report.items {
        assert!(
            item.findings.contains(&Finding::WeakPassword { bits: 0 }),
            "{item:?}"
        );
        // Two empty passwords are not a reused password: they carry no
        // guessable value to share.
        assert!(!item
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::ReusedPassword { .. })));
    }
}

#[test]
fn visually_empty_passwords_are_not_registered_as_reused() {
    // The reuse map in `audit` now shares the model's `is_visually_empty` rule
    // with the name/card/URI/TOTP checks (health.rs:741-751). Whitespace, Cc
    // controls and Unicode `Cf` render nothing, so two logins carrying such a
    // password must not be reported as sharing one. They still take the
    // WeakPassword path, so the exclusion is not a blanket skip.
    for blank in [
        " ",
        "  \t  ",
        "\u{200b}",             // ZERO WIDTH SPACE (Cf)
        "\u{feff}\u{200d}",     // BOM + ZWJ (Cf)
        " \u{200b}\t\u{2060} ", // Cf mixed with whitespace
        "\u{0}\u{9f}",          // NUL + C1 control (Cc)
    ] {
        let report = report_of(vec![
            login("1", "A", blank, "https://a.example", "GEZDGNBVGY3TQOJQ"),
            login("2", "B", blank, "https://b.example", "GEZDGNBVGY3TQOJQ"),
        ]);
        assert_eq!(report.items.len(), 2, "password {blank:?}");
        for item in &report.items {
            assert!(
                item.findings
                    .iter()
                    .any(|finding| matches!(finding, Finding::WeakPassword { .. })),
                "password {blank:?}: {item:?}"
            );
            assert!(
                !item
                    .findings
                    .iter()
                    .any(|finding| matches!(finding, Finding::ReusedPassword { .. })),
                "blank password {blank:?} must not be a reuse match: {item:?}"
            );
        }
    }

    // Control: a real shared password is still counted, so the exclusion above
    // is about visible content rather than a disabled reuse check.
    const SHARED: &str = "vT7#kQm2!zR9wP4$xL8@";
    let report = report_of(vec![
        login("1", "A", SHARED, "https://a.example", "GEZDGNBVGY3TQOJQ"),
        login("2", "B", SHARED, "https://b.example", "GEZDGNBVGY3TQOJQ"),
    ]);
    assert_eq!(report.items.len(), 2);
    for item in &report.items {
        assert!(
            item.findings
                .contains(&Finding::ReusedPassword { count: 2 }),
            "{item:?}"
        );
    }

    // A blank-looking pair beside the real pair must not form its own reuse
    // group either: only the two real logins carry a ReusedPassword finding.
    // Under the old `!password.is_empty()` check these two Cf-only entries
    // passed the map gate and produced two extra count-2 findings.
    let mixed = report_of(vec![
        login("1", "A", SHARED, "https://a.example", "GEZDGNBVGY3TQOJQ"),
        login("2", "B", SHARED, "https://b.example", "GEZDGNBVGY3TQOJQ"),
        login(
            "3",
            "C",
            "\u{200b}",
            "https://c.example",
            "GEZDGNBVGY3TQOJQ",
        ),
        login(
            "4",
            "D",
            "\u{200b}",
            "https://d.example",
            "GEZDGNBVGY3TQOJQ",
        ),
    ]);
    let counts: Vec<usize> = mixed
        .items
        .iter()
        .flat_map(|item| item.findings.iter())
        .filter_map(|finding| match finding {
            Finding::ReusedPassword { count } => Some(*count),
            _ => None,
        })
        .collect();
    assert_eq!(counts, vec![2, 2], "{mixed:?}");
}

#[test]
fn undecryptable_passwords_are_excluded_from_checks_and_counted_in_summary() {
    // Two identical status markers must not be mistaken for a reused password,
    // and a marker must never be scored against a real password.
    let first = login(
        "1",
        "Undecryptable A",
        UNDECRYPTABLE_PASSWORD,
        "https://a.example",
        "SECRET",
    );
    let second = login(
        "2",
        "Undecryptable B",
        UNDECRYPTABLE_PASSWORD,
        "https://b.example",
        "SECRET",
    );
    let weak = login("3", "Weak", "1234", "https://c.example", "SECRET");
    let report = report_of(vec![first, second, weak]);

    assert_eq!(report.password_uninspectable(), 2);
    for id in ["1", "2"] {
        let item = report.items.iter().find(|item| item.id == id).unwrap();
        assert!(item.findings.contains(&Finding::PasswordUninspectable));
        assert!(
            !item.findings.iter().any(|finding| matches!(
                finding,
                Finding::WeakPassword { .. } | Finding::ReusedPassword { .. }
            )),
            "an undecryptable password must not be scored: {item:?}"
        );
    }
    let weak_item = report.items.iter().find(|item| item.id == "3").unwrap();
    assert!(
        !weak_item
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::ReusedPassword { .. })),
        "the status marker must not create a false reuse match: {weak_item:?}"
    );

    let summary = report.summary();
    assert!(summary.contains("パスワード検査対象外: 2 件"), "{summary}");
    let text = report.to_text();
    assert!(text.contains("パスワード検査対象外: 2 件"), "{text}");
    // The marker is still a password field value in the model, so the helper
    // must be the single source of truth for detecting it.
    assert!(is_undecryptable_password(UNDECRYPTABLE_PASSWORD));
    assert!(!is_undecryptable_password("1234"));
    assert!(!is_undecryptable_password(""));
}

#[test]
fn generator_and_audit_share_the_weak_boundary() {
    let weak = Thresholds::default().weak_bits;
    assert_eq!(weak, crate::generator::WEAK_BITS);
    let bits = f64::from(weak);
    assert_eq!(Strength::from_bits(bits - 0.1), Strength::Weak);
    assert_eq!(Strength::from_bits(bits), Strength::Fair);
}

#[test]
fn ssh_fingerprint_checks_are_wired_into_the_audit() {
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMVYTn6DgHoRS29obD0RhrnbKgHhM1eqLvmbTWMGwSmR fp-test@example";
    const FP: &str = "SHA256:rU5/Ssu4iQF+Dh5DRCbEpCjexkxaSKWYzYW9pUPi7R0";
    let ssh = |id: &str, public_key: &str, fingerprint: &str| {
        VaultItem::new(
            id,
            id,
            ItemData::SshKey(SshKeyData {
                public_key: public_key.into(),
                private_key: String::new().into(),
                fingerprint: fingerprint.into(),
            }),
        )
    };
    let vault = Vault {
        items: vec![
            ssh("ssh-good", KEY, FP),
            ssh(
                "ssh-bad",
                KEY,
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            ssh("ssh-invalid", "not a key", FP),
        ],
        folders: Vec::new(),
    };
    let report = audit(&vault, Thresholds::default(), NOW);
    assert!(
        !report.items.iter().any(|item| item.id == "ssh-good"),
        "a valid fingerprint must not create a finding"
    );
    let bad = report
        .items
        .iter()
        .find(|item| item.id == "ssh-bad")
        .expect("mismatch must be reported");
    assert!(bad
        .findings
        .iter()
        .any(|finding| matches!(finding, Finding::SshFingerprintMismatch { .. })));
    assert_eq!(bad.worst(), Some(Severity::High));
    let invalid = report
        .items
        .iter()
        .find(|item| item.id == "ssh-invalid")
        .expect("invalid key must be reported");
    assert!(invalid.findings.contains(&Finding::SshFingerprintInvalid));
}

#[test]
fn whitespace_only_card_numbers_are_flagged_as_no_card_number() {
    for number in ["", " ", "  \t  ", "\n", "\u{3000}"] {
        let card = VaultItem::new(
            "card-blank",
            "Card",
            ItemData::Card(CardData {
                number: number.into(),
                ..CardData::default()
            }),
        );
        let report = report_of(vec![card]);
        let item = report
            .items
            .iter()
            .find(|item| item.id == "card-blank")
            .unwrap_or_else(|| panic!("a blank card number must be flagged: {number:?}"));
        assert!(
            item.findings.contains(&Finding::NoCardNumber),
            "number {number:?}: {:?}",
            item.findings
        );
    }

    // A real number is not flagged, so this is not a blanket rule for cards.
    let filled = VaultItem::new(
        "card-filled",
        "Card",
        ItemData::Card(CardData {
            number: "4111 1111 1111 1234".into(),
            ..CardData::default()
        }),
    );
    assert!(report_of(vec![filled]).items.is_empty());
}

#[test]
fn severity_labels_cover_medium_and_high() {
    // health.rs:144-152 maps all three severities to Japanese labels; the
    // sibling test already pins Low, so pin the other two here.
    assert_eq!(Severity::Low.label(), "低");
    assert_eq!(Severity::Medium.label(), "中");
    assert_eq!(Severity::High.label(), "高");
}

#[test]
fn trailing_symbols_do_not_hide_a_repeated_character_run() {
    // Regression: the all-same body only stripped trailing ASCII digits, so
    // `aaaaaaaaaa!` kept a non-uniform last code point and escaped the
    // zero-entropy penalty despite being no harder to guess than `aaaaaaaaaa`.
    // Trailing non-alphanumeric decoration is now ignored in either order
    // relative to a digit run; case folding still happens first.
    for password in [
        "aaaaaaaaaa!",
        "AAAAAAAAAA!",
        "aaaaaaaaaa!!!",
        "aaaaaaaaaa!1",
        "aaaaaaaaaa1!",
        "aAaAaA!",
        "zzzz!",
        "あああああ！",
    ] {
        assert_eq!(estimate_entropy(password), 0, "{password}");
    }

    // Only the trailing edge is decoration: an interior symbol keeps the body
    // varied, and a genuinely mixed run still scores from the character pool.
    assert!(estimate_entropy("a!aaaa") > 0);
    assert!(estimate_entropy("aB3!aB3!aB3!") > 0);
    assert!(estimate_entropy("!@#$%^&*!@#$%^&*") > 0);

    // The two contracts named in the change stay intact: mixed-case folds to
    // one character, and only digits earn the word-suffix discount.
    assert_eq!(estimate_entropy("aAaAaA"), 0);
    assert_eq!(estimate_entropy("aAaAaA1"), 0);
    let plain = estimate_entropy("sunflower");
    let digits = estimate_entropy("sunflower42");
    assert!(digits > plain, "{digits} vs {plain}");
    assert!(
        digits < estimate_entropy("sunflower!!"),
        "only digits get the suffix discount"
    );

    // The audit path must surface the zero estimate as a WeakPassword finding.
    let bits = estimate_entropy("aaaaaaaaaa!");
    let report = report_of(vec![login(
        "symbol-repeat",
        "SymbolRepeat",
        "aaaaaaaaaa!",
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(
        report.items[0]
            .findings
            .contains(&Finding::WeakPassword { bits }),
        "{report:?}"
    );
}

#[test]
fn steam_and_otpauth_secrets_count_toward_audit_coverage() {
    // The audit counts a login as configured when `is_valid_secret` accepts
    // its field. openwarden supports `steam://`, `otpauth://` and bare base32;
    // cover the two URI forms here so coverage cannot silently shrink to the
    // bare form only.
    const STEAM: &str = "steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const OTPAUTH: &str =
        "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQ&issuer=Example";

    let steam = login(
        "steam",
        "Steam",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        STEAM,
    );
    let otpauth = login(
        "otpauth",
        "Otpauth",
        "wU8$kRl3#aS0yM7&tD2!",
        "https://b.example",
        OTPAUTH,
    );
    let missing = login(
        "missing",
        "Missing",
        "tQ8#wLr1!eZ5vKp3$sM7@",
        "https://c.example",
        "",
    );

    assert!(crate::totp::is_valid_secret(STEAM));
    assert!(crate::totp::is_valid_secret(OTPAUTH));
    assert!(has_totp_field(&steam));
    assert!(has_totp_field(&otpauth));
    assert!(has_usable_totp(&steam));
    assert!(has_usable_totp(&otpauth));

    let report = report_of(vec![steam, otpauth, missing]);
    assert_eq!(report.logins, 3);
    assert_eq!(report.with_totp, 2);
    assert!((report.totp_coverage() - 2.0 / 3.0).abs() < 1e-6);
    for id in ["steam", "otpauth"] {
        assert!(
            !report.items.iter().any(|item| item.id == id),
            "a login with a usable {id} secret must be clean: {:?}",
            report.items
        );
    }
    let missing_report = report
        .items
        .iter()
        .find(|item| item.id == "missing")
        .expect("the unset login must be reported");
    assert!(
        missing_report.findings.contains(&Finding::NoTotp),
        "{missing_report:?}"
    );
}

#[test]
fn invisible_only_card_numbers_are_flagged_as_no_card_number() {
    // `audit_item` now shares the model's `is_visually_empty` rule with the
    // name/TOTP/search paths (health.rs:841). `trim()` alone kept NUL, DEL, C1
    // controls and zero-width spaces, so such a number looked present.
    for number in [
        "\u{200b}",
        "\u{0}",
        "\u{1f}",
        "\u{7f}",
        "\u{80}",
        "\u{9f}",
        " \u{200b}\u{0}\t",
    ] {
        let card = VaultItem::new(
            "card-invisible",
            "Card",
            ItemData::Card(CardData {
                number: number.into(),
                ..CardData::default()
            }),
        );
        let report = report_of(vec![card]);
        let item = report
            .items
            .iter()
            .find(|item| item.id == "card-invisible")
            .unwrap_or_else(|| panic!("an invisible number must be flagged: {number:?}"));
        assert!(
            item.findings.contains(&Finding::NoCardNumber),
            "number {number:?}: {:?}",
            item.findings
        );
    }

    // A visible character next to a control keeps the number present.
    let present = VaultItem::new(
        "card-present",
        "Card",
        ItemData::Card(CardData {
            number: "\u{0}4111 1111 1111 1234".into(),
            ..CardData::default()
        }),
    );
    assert!(!report_of(vec![present])
        .items
        .iter()
        .any(|item| item.findings.contains(&Finding::NoCardNumber)));
}

#[test]
fn custom_weak_bits_changes_the_audit_not_the_generated_strength() {
    // Known constraint documented on `password_strength`: the generated bucket
    // uses the fixed `WEAK_BITS` boundary, while the audit uses the caller's
    // `Thresholds::weak_bits`. A custom threshold can therefore flag a password
    // the generator still labels Fair. Pin both halves so they are not silently
    // collapsed into one scale.
    const CANDIDATE: &str = "123456789012"; // 12 digits -> exactly 40 bits
    let bits = estimate_entropy(CANDIDATE);
    assert_eq!(bits, 40);
    assert_eq!(Thresholds::default().weak_bits, crate::generator::WEAK_BITS);
    assert_eq!(password_strength(CANDIDATE), (bits, Strength::Fair));

    let mut item = login(
        "custom",
        "Custom",
        CANDIDATE,
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    );
    item.revision_date = NOW;
    let vault = Vault {
        items: vec![item],
        folders: Vec::new(),
    };

    // At the default threshold 40 is not *below* 40, so no WeakPassword.
    let default_report = audit(&vault, Thresholds::default(), NOW);
    assert!(
        !default_report.items.iter().any(|item| item
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::WeakPassword { .. }))),
        "{default_report:?}"
    );

    // At a custom threshold of 100 the same estimate fails the audit, but the
    // generated Strength is unchanged: the two scales are independent.
    let strict = audit(
        &vault,
        Thresholds {
            weak_bits: 100,
            ..Thresholds::default()
        },
        NOW,
    );
    assert!(strict.items[0]
        .findings
        .contains(&Finding::WeakPassword { bits }));
    assert_eq!(password_strength(CANDIDATE).1, Strength::Fair);

    // Equality with the threshold is still accepted (the audit compares `<`).
    let boundary = audit(
        &vault,
        Thresholds {
            weak_bits: bits,
            ..Thresholds::default()
        },
        NOW,
    );
    assert!(boundary.items.is_empty(), "{boundary:?}");
}

#[test]
fn controls_and_spaces_are_not_charged_as_symbols() {
    // The SYMBOLS pool is for *visible* ASCII punctuation. An ASCII control
    // (Cc) or the space separator used to satisfy `!is_ascii_alphanumeric()`
    // and add SYMBOLS.len() to the pool, while the wide-pool path already
    // dropped non-ASCII Cc/Cf. Both sides must now use the same rule.
    let lower_pool = LOWERCASE.len();
    let symbol_pool = lower_pool + SYMBOLS.len();

    // Five letters with one invisible ASCII character between them: only the
    // lowercase class contributes to the pool.
    for invisible in [' ', '\u{0000}', '\u{0009}', '\u{007f}'] {
        let password = format!("ab{invisible}cd");
        assert_eq!(password.chars().count(), 5);
        assert_eq!(
            estimate_entropy(&password),
            entropy_bits(lower_pool, 5).round() as u32,
            "{password:?}"
        );
    }

    // A real ASCII symbol still selects the SYMBOLS pool, so this is not a
    // blanket removal of the symbol class.
    assert_eq!(
        estimate_entropy("ab!cd"),
        entropy_bits(symbol_pool, 5).round() as u32
    );
    assert_eq!(
        estimate_entropy("!@#$%^&*!@#$%^&*"),
        entropy_bits(SYMBOLS.len(), 16).round() as u32
    );

    // Whitespace-padded dictionary guesses keep the plain dictionary estimate
    // instead of gaining a symbol class from the padding.
    assert_eq!(estimate_entropy("password "), estimate_entropy("password"));
}
