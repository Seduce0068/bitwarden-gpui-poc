use super::*;

#[test]
fn empty_password_has_no_entropy() {
    assert_eq!(estimate_entropy(""), 0);
    assert_eq!(estimate_entropy("aaaaaaaa"), 0);
}

#[test]
fn non_ascii_passwords_use_the_wide_pool() {
    let japanese = estimate_entropy("あいうえおかきくけこ");
    let ascii_same_length = estimate_entropy("abcdefghij");
    assert!(
        japanese > ascii_same_length,
        "{japanese} vs {ascii_same_length}"
    );
    // The same non-ASCII character repeated has no entropy.
    assert_eq!(estimate_entropy("あああああ"), 0);
}

#[test]
fn entropy_pool_matches_the_generator_classes() {
    // The estimator must not inflate a symbol-only password with a generic
    // 33-symbol pool: the generator's SYMBOLS has exactly eight characters.
    let symbols = "!@#$%^&*!@#$%^&*";
    assert_eq!(
        estimate_entropy(symbols),
        entropy_bits(SYMBOLS.len(), 16).round() as u32
    );
    let lower = "abcdefghijklmnop";
    assert_eq!(
        estimate_entropy(lower),
        entropy_bits(LOWERCASE.len(), 16).round() as u32
    );
    let upper = "ABCDEFGHIJKLMNOP";
    assert_eq!(
        estimate_entropy(upper),
        entropy_bits(UPPERCASE.len(), 16).round() as u32
    );
    let mixed = "aB3!aB3!aB3!aB3!";
    let pool = LOWERCASE.len() + UPPERCASE.len() + DIGITS.len() + SYMBOLS.len();
    assert_eq!(
        estimate_entropy(mixed),
        entropy_bits(pool, 16).round() as u32
    );
}

#[test]
fn invisible_characters_do_not_hide_an_insecure_uri() {
    for raw in [
        "\u{200b}http://example.com",
        "\u{200b} http://example.com",
        "http\u{200b}://example.com",
        "\u{202e}http://example.com",
    ] {
        let item = VaultItem::new(
            "insecure-cf",
            "Login",
            ItemData::Login {
                username: "u".into(),
                password: Zeroizing::new("s3cret".into()),
                totp: Zeroizing::new(String::new()),
                uris: vec![LoginUri {
                    uri: raw.into(),
                    match_type: None,
                }],
            },
        );
        let report = report_of(vec![item]);
        let finding = report.items[0]
            .findings
            .iter()
            .find(|finding| matches!(finding, Finding::InsecureUri { .. }))
            .unwrap_or_else(|| panic!("insecure URI hidden in {raw:?}"));
        let Finding::InsecureUri { uri } = finding else {
            unreachable!()
        };
        assert_eq!(uri, "http://example.com", "raw: {raw:?}");
        assert!(finding.message().contains("http://example.com"));
    }
}

#[test]
fn non_ascii_digit_only_passwords_keep_the_wide_pool_constraint() {
    // health.rs:327,331,336,349-350: `has_digit` uses `is_ascii_digit`, so
    // fullwidth / Arabic-Indic / Devanagari digits only set `has_wide` and add
    // WIDE_POOL (100) to the pool. The PIN short-circuit at health.rs:359-362
    // is ASCII-only too, so they are not charged the 10-digit pool. Pin this
    // known overestimate instead of claiming PIN-equivalent scoring.
    let ascii_pin = estimate_entropy("1234");
    assert_eq!(ascii_pin, entropy_bits(10, 4).round() as u32);
    for password in ["１２３４", "١٢٣٤", "१२३४"] {
        let wide = estimate_entropy(password);
        assert_eq!(
            wide,
            entropy_bits(100, password.chars().count()).round() as u32,
            "{password}"
        );
        assert!(wide > ascii_pin, "{password}: {wide} vs {ascii_pin}");
    }
    // A mix of ASCII and non-ASCII digits stays on the wide-pool path: the
    // presence of one ASCII digit does not trigger the all-digits PIN rule.
    let mixed = estimate_entropy("12３４");
    assert_eq!(mixed, entropy_bits(100, 4).round() as u32);
    assert!(mixed > ascii_pin, "{mixed} vs {ascii_pin}");
}

#[test]
fn entropy_estimates_are_clamped_to_1000_bits_on_both_paths() {
    use crate::words::WORDS;

    // health.rs:395 clamps the character-pool estimate before it becomes the
    // u32 in Finding::WeakPassword / password_strength. An unbounded value
    // would wrap or report an absurd strength for a very long input.
    let long = "aB3!".repeat(300); // 1200 chars, all four ASCII classes
    assert_eq!(long.chars().count(), 1200);
    let pool = LOWERCASE.len() + UPPERCASE.len() + DIGITS.len() + SYMBOLS.len();
    assert!(entropy_bits(pool, long.chars().count()) > 1000.0);
    assert_eq!(estimate_entropy(&long), 1000);
    assert_eq!(password_strength(&long), (1000, Strength::Strong));

    // The generated-passphrase path has its own clamp (health.rs:454).
    let many_words = vec![WORDS[0]; 200].join("-");
    assert!(entropy_bits(WORDS.len(), 200) > 1000.0);
    assert_eq!(super::passphrase_estimate(&many_words), Some(1000));
    assert_eq!(estimate_entropy(&many_words), 1000);
}

#[test]
fn repeated_symbol_runs_take_the_zero_entropy_branch() {
    // `estimate_entropy` returns zero for a bare run of one repeated code
    // point before charging any character-pool entropy. A symbol run is no
    // exception: eight `!` are one repeated draw, not eight draws from SYMBOLS.
    for password in [
        "!!!!!!!!",
        "@@@@@@@@",
        "##########",
        "********",
        "！！！！！！",
    ] {
        assert_eq!(estimate_entropy(password), 0, "{password}");
    }
    // Decoration at the end must not hide the run, just as for a repeated
    // letter (health.rs:521-547).
    for password in ["!!!!!!!!1", "!!!!!!!!!", "!!!!!!!!!1!", "@@@@@@@1"] {
        assert_eq!(estimate_entropy(password), 0, "{password}");
    }
    assert_eq!(password_strength("!!!!!!!!").1, Strength::Weak);

    // A *varied* symbol run still scores from the generator's eight-symbol
    // pool, so this is a uniform-run penalty and not a blanket symbol rule.
    let mixed = "!@#$%^&*!@#$%^&*";
    assert_eq!(
        estimate_entropy(mixed),
        entropy_bits(SYMBOLS.len(), 16).round() as u32
    );
    assert!(estimate_entropy(mixed) > 0);
}

#[test]
fn invisible_characters_do_not_add_the_wide_pool() {
    // Unicode `Cf` (zero-width space, ZWJ, word joiner) and non-ASCII `Cc`
    // (C1 controls) render no glyph. They must not select the 100-character
    // WIDE_POOL allowance (health.rs:333-341); a value made only of them scores
    // zero instead of `entropy_bits(100, 4)`.
    let invisible = "\u{200b}\u{200d}\u{2060}\u{9f}";
    assert_eq!(invisible.chars().count(), 4);
    assert_eq!(
        estimate_entropy(invisible),
        entropy_bits(0, invisible.chars().count()).round() as u32
    );
    assert_eq!(estimate_entropy(invisible), 0);

    // A visible multi-byte character still selects WIDE_POOL even when the
    // value also carries invisible characters: the filter in
    // `visible_lowercase` keeps kana but drops the Cf/Cc decoration.
    let mixed = "\u{200b}あい\u{9f}";
    assert_eq!(mixed.chars().count(), 4);
    assert_eq!(
        estimate_entropy(mixed),
        entropy_bits(100, mixed.chars().count()).round() as u32,
        "{mixed:?}"
    );
    // Control: the same visible characters keep their pre-existing wide-pool
    // score, which is higher than an ASCII value of the same length.
    let visible = "あい";
    assert!(estimate_entropy(visible) > estimate_entropy("ab"));

    // The audit surfaces the invisible-only estimate as a WeakPassword finding.
    let bits = estimate_entropy(invisible);
    let report = report_of(vec![login(
        "invisible-pool",
        "Invisible",
        invisible,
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
fn ascii_symbols_outside_the_generator_pool_are_charged_the_fixed_symbol_pool() {
    // `has_symbol` charges `SYMBOLS.len()` for *any* visible ASCII
    // non-alphanumeric character, not only the eight the generator emits.
    // Pin that weighting for punctuation outside `SYMBOLS`: such a password
    // gets the fixed eight-symbol pool -- neither zero nor the ~32 visible
    // ASCII punctuation characters.
    const OUTSIDE: &str = "()[]{};:?~|_-+=";
    assert!(OUTSIDE.chars().all(|c| c.is_ascii()
        && !c.is_ascii_alphanumeric()
        && !c.is_control()
        && !c.is_whitespace()
        && !SYMBOLS.contains(c)));
    let len = OUTSIDE.chars().count();
    assert_eq!(len, 15);
    assert_eq!(
        estimate_entropy(OUTSIDE),
        entropy_bits(SYMBOLS.len(), len).round() as u32
    );
    // An in-pool string of the same length scores identically: the pool size
    // is fixed and does not depend on which punctuation was used.
    let inside = format!("{SYMBOLS}{}", "!".repeat(len - SYMBOLS.len()));
    assert_eq!(estimate_entropy(&inside), estimate_entropy(OUTSIDE));

    // One out-of-pool symbol adds exactly the same class as one in-pool symbol,
    // and a mixed-class value keeps the combined four-class pool.
    assert_eq!(estimate_entropy("ab(cd"), estimate_entropy("ab!cd"));
    let mixed = "aB3()[]{}";
    let pool = LOWERCASE.len() + UPPERCASE.len() + DIGITS.len() + SYMBOLS.len();
    assert_eq!(
        estimate_entropy(mixed),
        entropy_bits(pool, mixed.chars().count()).round() as u32,
        "{mixed}"
    );
}

#[test]
fn combining_marks_survive_visible_chars_but_invisible_characters_do_not() {
    // Test oracle: the Cc/Cf/Zs filter is the only thing `visible_chars` does,
    // so marks must come through unchanged while the invisible classes do not.
    const MN: &str = "\u{0301}"; // COMBINING ACUTE ACCENT (Mn)
    const MC: &str = "\u{093e}"; // DEVANAGARI VOWEL SIGN AA (Mc)
    const ME: &str = "\u{20dd}"; // COMBINING ENCLOSING CIRCLE (Me)
    for mark in [MN, MC, ME] {
        let ch = mark.chars().next().expect("one mark per fixture");
        assert!(
            unicode_normalization::char::is_combining_mark(ch),
            "{mark:?}"
        );
        assert!(!ch.is_control() && !ch.is_whitespace(), "{mark:?}");
        assert!(!crate::limits::is_format_character(ch), "{mark:?}");
        assert_eq!(super::visible_chars(mark).as_str(), mark, "{mark:?}");
        assert_eq!(super::visible_lowercase(mark).as_str(), mark, "{mark:?}");
    }
    assert_eq!(
        super::visible_chars(COMBINING_MARKS).as_str(),
        COMBINING_MARKS
    );

    // The invisible characters the filter was built for are still removed,
    // including when they sit between marks.
    assert_eq!(super::visible_chars("\u{200b}\u{9f}\u{00a0}").as_str(), "");
    let mixed = format!("\u{200b}{MN}\u{9f}{MC}\u{00a0}{ME}");
    assert_eq!(
        super::visible_chars(&mixed).as_str(),
        format!("{MN}{MC}{ME}")
    );

    // A mark-only value is not "visually empty" for the reuse map, even though
    // search/duplicate detection say it has no visible identity. Both halves
    // of that distinction matter for the audit assertions below. Use the Mn
    // subset for the identity rule so the premise needs no NFKD decomposition
    // of the Mc/Me fixtures.
    assert!(!crate::model::credential_is_blank(COMBINING_MARKS));
    assert!(crate::model::has_no_visible_identity(
        "\u{0300}\u{0301}\u{0302}"
    ));
}

#[test]
fn combining_marks_select_the_wide_pool_in_the_entropy_estimate() {
    // Coverage item: `has_wide` at health.rs:370-375. A distinct Mn/Mc/Me run
    // selects WIDE_POOL (100) even though the value has no standalone glyph.
    assert_eq!(COMBINING_MARKS.chars().count(), 7);
    assert!(COMBINING_MARKS
        .chars()
        .all(unicode_normalization::char::is_combining_mark));
    assert_eq!(
        estimate_entropy(COMBINING_MARKS),
        entropy_bits(100, 7).round() as u32,
        "a mark-only run must use the wide pool"
    );

    // A single mark beside the four ASCII classes adds WIDE_POOL on top of
    // them; a Cf at the same position is filtered and adds nothing, even though
    // both strings have the same five-character length. This isolates the pool
    // decision from the length term.
    const ASCII: &str = "aB3!";
    let ascii_pool = LOWERCASE.len() + UPPERCASE.len() + DIGITS.len() + SYMBOLS.len();
    let with_mark = format!("{ASCII}\u{0301}");
    let with_cf = format!("{ASCII}\u{200b}");
    assert_eq!(with_mark.chars().count(), 5);
    assert_eq!(with_cf.chars().count(), 5);
    assert_eq!(
        estimate_entropy(&with_mark),
        entropy_bits(ascii_pool + 100, 5).round() as u32,
        "{with_mark:?}"
    );
    assert_eq!(
        estimate_entropy(&with_cf),
        entropy_bits(ascii_pool, 5).round() as u32,
        "{with_cf:?}"
    );
    assert!(estimate_entropy(&with_mark) > estimate_entropy(&with_cf));
}

#[test]
fn combining_mark_passwords_are_judged_by_the_audit_from_the_wide_pool_estimate() {
    // Coverage item: the audit calls `estimate_entropy` (health.rs:937-940),
    // so both sides of the weak threshold must see the mark-inclusive value.
    const SHORT_MARKS: &str = "\u{0300}\u{0301}\u{0302}";
    assert_eq!(SHORT_MARKS.chars().count(), 3);
    let short_bits = estimate_entropy(SHORT_MARKS);
    assert_eq!(short_bits, entropy_bits(100, 3).round() as u32);
    assert!(short_bits < Thresholds::default().weak_bits, "{short_bits}");
    let short = report_of(vec![login(
        "marks-short",
        "MarksShort",
        SHORT_MARKS,
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert_eq!(
        short.items[0].findings,
        vec![Finding::WeakPassword { bits: short_bits }],
        "{short:?}"
    );

    // Characterization: seven marks clear the 40-bit threshold solely through
    // WIDE_POOL, so the login is clean. Valid TOTP/HTTPS/name/revision keep
    // every other finding out of the report.
    let wide_bits = estimate_entropy(COMBINING_MARKS);
    assert!(wide_bits >= Thresholds::default().weak_bits, "{wide_bits}");
    let wide = report_of(vec![login(
        "marks-wide",
        "MarksWide",
        COMBINING_MARKS,
        "https://b.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert!(wide.items.is_empty(), "{wide:?}");

    // Reuse still registers marks: unlike Cf/Cc/Zs, `is_visually_empty` does
    // not fold them, so two logins sharing a mark-only password form a group.
    let reused = report_of(vec![
        login(
            "marks-one",
            "One",
            SHORT_MARKS,
            "https://c.example",
            "GEZDGNBVGY3TQOJQ",
        ),
        login(
            "marks-two",
            "Two",
            SHORT_MARKS,
            "https://d.example",
            "GEZDGNBVGY3TQOJQ",
        ),
    ]);
    assert_eq!(reused.items.len(), 2, "{reused:?}");
    for item in &reused.items {
        assert!(
            item.findings
                .contains(&Finding::ReusedPassword { count: 2 }),
            "{item:?}"
        );
    }
}

#[test]
fn passwords_differing_only_by_invisible_characters_share_a_reuse_group() {
    // The reuse map keys on `limits::visible_key`: the model's rule that Cc,
    // Cf and whitespace render nothing, without its case fold. Two spellings
    // that render the same password must form one reuse group, while `Same`
    // and `same` stay distinct (pinned by `reused_passwords_compare_exactly`).
    const CORE: &str = "vT7#kQm2!zR9wP4$xL8@";
    const VALID_TOTP: &str = "GEZDGNBVGY3TQOJQ";
    let variants = [
        "vT7#kQm2!\u{200b}zR9wP4$xL8@", // ZERO WIDTH SPACE (Cf)
        "vT7#kQm2!\u{202e}zR9wP4$xL8@", // RIGHT-TO-LEFT OVERRIDE (Cf)
        "vT7#kQm2!\u{00a0}zR9wP4$xL8@", // NO-BREAK SPACE (Zs)
        "vT7#kQm2!\u{0}zR9wP4$xL8@",    // NUL (Cc)
    ];
    for (index, variant) in variants.iter().enumerate() {
        assert_eq!(crate::limits::visible_key(variant), CORE, "{variant:?}");
        let report = report_of(vec![
            login("1", "A", CORE, "https://a.example", VALID_TOTP),
            login("2", "B", variant, "https://b.example", VALID_TOTP),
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
        assert_eq!(counts, vec![2, 2], "variant {index}: {report:?}");
        for item in &report.items {
            assert!(
                !item
                    .findings
                    .iter()
                    .any(|finding| matches!(finding, Finding::WeakPassword { .. })),
                "the decorated spelling must not become weak: variant {index}: {item:?}"
            );
        }
    }
}
