use super::*;

#[test]
fn stale_items_use_the_threshold_and_skip_unknown_dates() {
    let mut old = login("1", "Old", "vT7#kQm2!zR9wP4$xL8@", "https://a.example", "S");
    old.revision_date = NOW - 400 * 86_400;
    let mut unknown = login(
        "2",
        "Unknown",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://b.example",
        "S",
    );
    unknown.revision_date = 0;
    let mut fresh = login(
        "3",
        "Fresh",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://c.example",
        "S",
    );
    fresh.revision_date = NOW - 10 * 86_400;

    let report = report_of(vec![old, unknown, fresh]);
    let stale: Vec<&ItemReport> = report
        .items
        .iter()
        .filter(|item| {
            item.findings
                .iter()
                .any(|f| matches!(f, Finding::Stale { .. }))
        })
        .collect();
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0].id, "1");
    assert!(stale[0].findings.contains(&Finding::Stale { days: 400 }));
}

#[test]
fn unnamed_items_are_reported() {
    let report = report_of(vec![login(
        "1",
        "  ",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        "S",
    )]);
    assert!(report.items[0].findings.contains(&Finding::Unnamed));
    // The report must show the same placeholder it uses for a truly empty
    // name: an invisible whitespace-only value is still an unnamed item.
    assert_eq!(report.items[0].name, "(名称未設定)");
}

#[test]
fn reports_are_ordered_worst_first_then_by_name() {
    let mut high = login("1", "Zebra", "1234", "http://a.example", "");
    high.revision_date = NOW;
    let mut low = login(
        "2",
        "Apple",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://b.example",
        "",
    );
    low.revision_date = NOW;
    let report = report_of(vec![low, high]);
    assert_eq!(report.items[0].id, "1");
    assert_eq!(report.items[1].id, "2");
}

#[test]
fn stale_boundary_is_inclusive_at_the_threshold() {
    let mut d364 = login(
        "364",
        "D364",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        "SECRET",
    );
    d364.revision_date = NOW - 364 * 86_400;
    let mut d365 = login(
        "365",
        "D365",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://b.example",
        "SECRET",
    );
    d365.revision_date = NOW - 365 * 86_400;
    let mut d366 = login(
        "366",
        "D366",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://c.example",
        "SECRET",
    );
    d366.revision_date = NOW - 366 * 86_400;
    let report = report_of(vec![d364, d365, d366]);
    let stale: Vec<&str> = report
        .items
        .iter()
        .filter(|item| {
            item.findings
                .iter()
                .any(|finding| matches!(finding, Finding::Stale { .. }))
        })
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(stale, vec!["365", "366"]);
    assert!(report
        .items
        .iter()
        .find(|item| item.id == "365")
        .unwrap()
        .findings
        .contains(&Finding::Stale { days: 365 }));
    assert!(report
        .items
        .iter()
        .find(|item| item.id == "366")
        .unwrap()
        .findings
        .contains(&Finding::Stale { days: 366 }));
}

#[test]
fn custom_thresholds_change_the_findings() {
    let mut item = login("1", "Custom", "vT7#kQm2!zR9", "https://a.example", "SECRET");
    item.revision_date = NOW - 20 * 86_400;
    let vault = Vault {
        items: vec![item],
        folders: Vec::new(),
    };

    let loose = audit(&vault, Thresholds::default(), NOW);
    assert!(!loose.items.iter().any(|report| {
        report.findings.iter().any(|finding| {
            matches!(
                finding,
                Finding::WeakPassword { .. } | Finding::Stale { .. }
            )
        })
    }));

    let strict = audit(
        &vault,
        Thresholds {
            weak_bits: 100,
            stale_days: 10,
        },
        NOW,
    );
    assert_eq!(strict.items.len(), 1);
    let findings = &strict.items[0].findings;
    assert!(findings
        .iter()
        .any(|finding| matches!(finding, Finding::WeakPassword { .. })));
    assert!(findings.contains(&Finding::Stale { days: 20 }));
}

#[test]
fn audit_report_ties_break_by_lowercased_name_then_id() {
    // `audit` sorts worst-first, then by lowercased name and id
    // (health.rs:607-612). Every item carries the same findings (a reused
    // password and NoTotp), so only the two tiebreakers decide the order.
    let item = |id: &str, name: &str| {
        let mut value = login(id, name, "vT7#kQm2!zR9wP4$xL8@", "https://a.example", "");
        value.revision_date = NOW;
        value
    };
    let report = report_of(vec![
        item("b-lower", "Alpha"),
        item("a-upper", "alpha"),
        item("d-lower", "beta"),
        item("c-upper", "Beta"),
    ]);

    let ids: Vec<&str> = report.items.iter().map(|entry| entry.id.as_str()).collect();
    assert_eq!(ids, vec!["a-upper", "b-lower", "c-upper", "d-lower"]);
    for entry in &report.items {
        assert_eq!(entry.worst(), Some(Severity::High));
        assert!(entry.findings.contains(&Finding::NoTotp));
    }
}

#[test]
fn future_revision_never_produces_a_stale_finding() {
    let mut future = login(
        "1",
        "Future",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        "S",
    );
    // A clock-skewed or forged future revision must not stay fresh forever;
    // the guard at health.rs:727 skips it instead of computing a negative age.
    future.revision_date = NOW + 86_400;
    let mut vault = Vault::new();
    vault.items = vec![future];
    let report = audit(
        &vault,
        Thresholds {
            stale_days: 0,
            ..Thresholds::default()
        },
        NOW,
    );
    assert!(
        report.items[0]
            .findings
            .iter()
            .all(|finding| !matches!(finding, Finding::Stale { .. })),
        "{report:?}"
    );

    // A past revision with the same threshold does produce Stale, so the
    // assertion above is testing the future-date guard and not a silent skip.
    let mut past = login(
        "1",
        "Past",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        "S",
    );
    past.revision_date = NOW - 86_400;
    let mut vault = Vault::new();
    vault.items = vec![past];
    let report = audit(
        &vault,
        Thresholds {
            stale_days: 0,
            ..Thresholds::default()
        },
        NOW,
    );
    assert!(
        report.items[0]
            .findings
            .contains(&Finding::Stale { days: 1 }),
        "{report:?}"
    );
}

#[test]
fn extreme_revision_dates_do_not_overflow_the_stale_check() {
    // `revision_date` is a public i64, so both extremes can reach `audit()`.
    // Runtime Proof: the `revision_date > UNKNOWN_REVISION(0)` guard at
    // health.rs:1039 rejects i64::MIN before any subtraction, while the
    // `now > revision_date` guard rejects i64::MAX. With both guards the age
    // difference is always in 1..=now, so saturating_sub is defensive only.
    // This pins that neither extreme panics nor produces a bogus Stale.
    let mut min = login(
        "min",
        "Min",
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        "S",
    );
    min.revision_date = i64::MIN;
    let mut max = login(
        "max",
        "Max",
        "qB5@nM3!kV7pR2#wT9$",
        "https://b.example",
        "S",
    );
    max.revision_date = i64::MAX;
    let mut vault = Vault::new();
    vault.items = vec![min, max];
    let report = audit(&vault, Thresholds::default(), NOW);

    // i64::MIN is not a usable revision: the unknown-sentinel guard skips the
    // stale check instead of computing an impossibly large age.
    let min_report = report
        .items
        .iter()
        .find(|item| item.id == "min")
        .expect("the i64::MIN item must still be reported");
    assert!(
        min_report
            .findings
            .iter()
            .all(|finding| !matches!(finding, Finding::Stale { .. })),
        "{report:?}"
    );
    // i64::MAX is a future revision: the existing `now > revision_date`
    // guard must still skip it, so no Stale finding appears for that item.
    assert!(
        report
            .items
            .iter()
            .filter(|item| item.id == "max")
            .all(|item| !item
                .findings
                .iter()
                .any(|finding| matches!(finding, Finding::Stale { .. }))),
        "{report:?}"
    );
}

#[test]
fn non_login_items_still_get_unnamed_and_stale_findings() {
    // `audit_item` runs the name and revision checks for every item, not just
    // logins (health.rs:772-781, 866-871). A nameless, old card must therefore
    // carry both findings while none of the login-only checks apply.
    let mut card = VaultItem::new(
        "old-card",
        "  ",
        ItemData::Card(CardData {
            number: "4111 1111 1111 1234".into(),
            ..CardData::default()
        }),
    );
    card.revision_date = NOW - 400 * 86_400;
    let report = report_of(vec![card]);

    assert_eq!(report.examined, 1);
    assert_eq!(report.logins, 0);
    assert_eq!(report.with_totp, 0);
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].id, "old-card");
    assert_eq!(
        report.items[0].findings,
        vec![Finding::Stale { days: 400 }, Finding::Unnamed]
    );
    assert_eq!(report.items[0].worst(), Some(Severity::Medium));
    for finding in &report.items[0].findings {
        assert!(
            !matches!(
                finding,
                Finding::WeakPassword { .. }
                    | Finding::ReusedPassword { .. }
                    | Finding::NoTotp
                    | Finding::NoUri
                    | Finding::UriUninspectable
            ),
            "login-only finding on a card: {finding:?}"
        );
    }
    // The same two findings apply to a note, so this is not card-specific.
    let mut note = VaultItem::new("old-note", "", ItemData::SecureNote { text: "x".into() });
    note.revision_date = NOW - 365 * 86_400;
    let note_report = report_of(vec![note]);
    assert_eq!(
        note_report.items[0].findings,
        vec![Finding::Stale { days: 365 }, Finding::Unnamed]
    );
}

// --- R2-CORE-149: model-aligned name and reuse rules ---

#[test]
fn mark_only_names_are_reported_as_unnamed() {
    // The audit now uses the model's `has_no_visible_identity` (model.rs:139-149)
    // instead of the narrower `is_visually_empty`: a name made only of combining
    // marks has no base glyph and must be just as unnamed as an empty one. A
    // visible base letter followed by a mark stays a real name.
    const MARKS: &str = "\u{0300}\u{0301}\u{0302}";
    const BASE_AND_MARK: &str = "Cafe\u{0301}";
    assert!(!crate::model::credential_is_blank(MARKS));
    assert!(crate::model::has_no_visible_identity(MARKS));
    assert!(!crate::model::has_no_visible_identity(BASE_AND_MARK));

    let report = report_of(vec![login(
        "mark-name",
        MARKS,
        "vT7#kQm2!zR9wP4$xL8@",
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(
        report.items[0].findings.contains(&Finding::Unnamed),
        "{report:?}"
    );
    assert_eq!(report.items[0].name, "(名称未設定)");

    let clean = report_of(vec![login(
        "base-and-mark",
        BASE_AND_MARK,
        "vT7#kQm2!zR9wP4$xL8@",
        "https://b.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(clean.items.is_empty(), "{clean:?}");
}
