use super::*;

#[test]
fn passphrase_estimate_matches_the_generator_model() {
    use crate::generator::{passphrase_entropy, PassphraseSettings};

    for settings in [
        PassphraseSettings::default(),
        PassphraseSettings {
            capitalize: false,
            include_number: true,
            ..PassphraseSettings::default()
        },
    ] {
        let phrase = settings.generate().expect("passphrase should generate");
        let expected = passphrase_entropy(&settings);
        let actual = estimate_entropy(&phrase);
        assert!(
            (f64::from(actual) - expected).abs() <= 1.0,
            "{phrase}: {actual} vs {expected}"
        );
        assert_eq!(
            password_strength(&phrase).1,
            Strength::from_bits(expected),
            "{phrase}"
        );
    }
}

#[test]
fn passphrase_with_an_unknown_word_uses_the_character_pool() {
    use crate::words::WORDS;

    const UNKNOWN: &str = "zzznotaword";
    assert!(!WORDS.contains(&UNKNOWN), "pick a genuinely unknown word");
    let phrase = format!("{}-{UNKNOWN}", WORDS[0]);
    // One unknown word makes `passphrase_estimate` return None, so the
    // estimator falls back to the same character-pool model as any password.
    let pool = LOWERCASE.len() + SYMBOLS.len();
    let expected = entropy_bits(pool, phrase.chars().count()).round() as u32;
    assert_eq!(estimate_entropy(&phrase), expected);

    // A real two-word passphrase is scored with the word-list model instead.
    let genuine = format!("{}-{}", WORDS[0], WORDS[1]);
    assert_ne!(
        estimate_entropy(&genuine),
        expected,
        "a known passphrase must not use the character-pool fallback"
    );
}

#[test]
fn empty_separator_passphrases_are_scored_with_the_word_list() {
    use crate::generator::{passphrase_entropy, PassphraseSettings};
    use crate::words::WORDS;

    // The generator explicitly allows an empty separator and relies on the
    // prefix-free list for unambiguous boundaries (generator.rs:169). The
    // audit used to find no "non-alphanumeric separator" and fell back to the
    // character-pool model, overestimating a two-word draw by ~20 bits.
    let plain: String = WORDS[..4].iter().copied().collect();
    let word_bits = passphrase_entropy(&PassphraseSettings {
        words: 4,
        separator: String::new(),
        capitalize: false,
        include_number: false,
    });
    let char_pool_bits = entropy_bits(LOWERCASE.len(), plain.chars().count()).round() as u32;
    assert!(
        char_pool_bits > word_bits.round() as u32 + 5,
        "the fallback must be clearly higher for this to test the bug: {char_pool_bits} vs {word_bits}"
    );
    assert!((f64::from(estimate_entropy(&plain)) - word_bits).abs() <= 1.0);

    for settings in [
        PassphraseSettings {
            words: 4,
            separator: String::new(),
            capitalize: false,
            include_number: false,
        },
        PassphraseSettings {
            words: 4,
            separator: String::new(),
            capitalize: true,
            include_number: true,
        },
        PassphraseSettings {
            words: 5,
            separator: String::new(),
            capitalize: false,
            include_number: true,
        },
    ] {
        let phrase = settings.generate().expect("passphrase should generate");
        let expected = passphrase_entropy(&settings);
        let actual = estimate_entropy(&phrase);
        assert!(
            (f64::from(actual) - expected).abs() <= 1.0,
            "{phrase}: {actual} vs {expected}"
        );
        assert_eq!(
            password_strength(&phrase).1,
            Strength::from_bits(expected),
            "{phrase}"
        );
    }

    // Recognizer contract: a real concatenated draw is accepted, while a
    // single word or a plain lowercase string is not treated as generated.
    assert!(super::passphrase_estimate(&plain).is_some());
    assert!(super::passphrase_estimate(WORDS[0]).is_none());
    assert!(super::passphrase_estimate("abcdefghij").is_none());
}

#[test]
fn passphrase_estimate_rejects_mixed_separators() {
    // The generator emits one repeated non-alphanumeric separator (or none).
    // A phrase joining list words with different separators is not a possible
    // generator output, so the recognizer must return None and let the caller
    // fall back to the character-pool estimate. There is no separate
    // separator-consistency branch: `split` on the first non-alphanumeric
    // character leaves the other separator inside a part, and that part is
    // not a shared-list word, so the existing `WORDS.contains` check rejects
    // it (passphrase_estimate in health.rs).
    let repeated = format!("{}-{}-{}", WORDS[0], WORDS[1], WORDS[2]);
    let mixed = format!("{}-{}_{}", WORDS[0], WORDS[1], WORDS[2]);
    assert!(
        super::passphrase_estimate(&repeated).is_some(),
        "{repeated}"
    );
    // Premise of that mechanism: the residual part really is not a word.
    let residual = format!("{}_{}", WORDS[1], WORDS[2]);
    assert!(!WORDS.contains(&residual.as_str()), "{residual}");
    assert_eq!(super::passphrase_estimate(&mixed), None, "{mixed}");
    assert_eq!(
        super::passphrase_estimate(&format!("{mixed}7")),
        None,
        "a trailing number must not hide a mixed separator"
    );
    // The reverse order is rejected the same way: the first separator is now
    // `_`, so the `-` stays inside the second part.
    let reversed = format!("{}_{}-{}", WORDS[0], WORDS[1], WORDS[2]);
    let reversed_residual = format!("{}-{}", WORDS[1], WORDS[2]);
    assert!(!WORDS.contains(&reversed_residual.as_str()));
    assert_eq!(super::passphrase_estimate(&reversed), None, "{reversed}");

    // A single separator that is not `-` is still accepted.
    let underscored = format!("{}_{}", WORDS[0], WORDS[1]);
    assert!(super::passphrase_estimate(&underscored).is_some());
}

#[test]
fn separator_free_words_reject_invalid_capitalization() {
    use crate::words::WORDS;

    let lower = WORDS[0];
    let other = WORDS[1];
    let plain = format!("{lower}{other}");
    let capitalized = format!("{}{other}", upper_first(lower));
    assert_eq!(
        super::words_without_separator(&plain),
        Some((vec![lower, other], false)),
        "{plain}"
    );
    assert_eq!(
        super::words_without_separator(&capitalized),
        Some((vec![lower, other], true)),
        "{capitalized}"
    );

    // Only an ASCII-uppercase first letter with an otherwise lowercase tail
    // is accepted. A capital inside a word, an all-caps word and a mismatched
    // tail all fail instead of being silently folded (health.rs:453-459).
    let inner_caps = format!("{}{}", upper_second(lower), other);
    let all_caps = format!("{}{}", lower.to_ascii_uppercase(), other);
    let wrong_tail = format!(
        "{}{}{}",
        &lower[..1],
        lower[1..].to_ascii_uppercase(),
        other
    );
    for bad in [inner_caps, all_caps, wrong_tail] {
        assert_eq!(
            super::words_without_separator(&bad),
            None,
            "invalid capitalization must be rejected: {bad}"
        );
    }
    // A single word is never scored as a generated passphrase.
    assert_eq!(super::words_without_separator(lower), None);
}

#[test]
fn separated_passphrases_reject_invalid_capitalization() {
    use crate::words::WORDS;

    let first = WORDS[0];
    let second = WORDS[1];
    let plain = format!("{first}-{second}");
    let capitalized = format!("{}-{second}", upper_first(first));
    assert!(super::passphrase_estimate(&plain).is_some(), "{plain}");
    assert!(
        super::passphrase_estimate(&capitalized).is_some(),
        "{capitalized}"
    );

    // The separator-free path already rejects these spellings; the separated
    // path must now honour the same contract (health.rs:394-433).
    let all_caps = format!("{}-{second}", first.to_ascii_uppercase());
    let inner_caps = format!("{}-{second}", upper_second(first));
    let wrong_tail = format!(
        "{}{}-{second}",
        &first[..1],
        first[1..].to_ascii_uppercase()
    );
    for bad in [&all_caps, &inner_caps, &wrong_tail] {
        assert_eq!(super::passphrase_estimate(bad), None, "{bad}");
        assert_eq!(
            super::passphrase_estimate(&format!("{bad}7")),
            None,
            "a trailing number must not hide invalid capitalization: {bad}"
        );
    }

    // Rejection falls back to the character-pool estimate rather than silently
    // crediting a two-word generator draw.
    assert!(estimate_entropy(&all_caps) > estimate_entropy(&plain));

    assert_eq!(super::word_capitalization(first, first), Some(false));
    assert_eq!(
        super::word_capitalization(&upper_first(first), first),
        Some(true)
    );
    assert_eq!(
        super::word_capitalization(&first.to_ascii_uppercase(), first),
        None
    );
    assert_eq!(
        super::word_capitalization(&upper_second(first), first),
        None
    );
    assert_eq!(super::word_capitalization("", first), None);
}

#[test]
fn non_ascii_uppercase_passphrases_are_rejected() {
    use crate::words::WORDS;

    let kite = "kite";
    let second = WORDS[0]; // "able"
    assert!(WORDS.contains(&kite));

    // The generator emits only ASCII capitals. U+212A KELVIN SIGN lowercases to
    // ASCII `k`, so the word-list lookup succeeds, but `word_capitalization`
    // must still reject the word because `is_ascii_uppercase()` is false
    // (health.rs:468-488). The ASCII-capitalized control is accepted.
    let kelvin = format!("\u{212a}ite-{second}");
    let ascii_capitalized = format!("Kite-{second}");
    assert_eq!(super::word_capitalization("\u{212a}ite", kite), None);
    assert_eq!(super::word_capitalization("Kite", kite), Some(true));
    assert_eq!(super::passphrase_estimate(&kelvin), None, "{kelvin}");
    assert!(
        super::passphrase_estimate(&ascii_capitalized).is_some(),
        "{ascii_capitalized}"
    );
    assert!(
        estimate_entropy(&kelvin) > estimate_entropy(&ascii_capitalized),
        "a rejected passphrase must fall back to the wider character pool"
    );

    // A full-width capital does not even fold to an ASCII word, so the
    // recognizer rejects it before the capitalization check. The
    // separator-free recognizer rejects the Kelvin form too: it folds with
    // `to_ascii_lowercase`, which leaves U+212A untouched.
    let fullwidth = format!("\u{ff21}ble-{second}");
    assert_eq!(super::passphrase_estimate(&fullwidth), None, "{fullwidth}");
    assert_eq!(
        super::words_without_separator(&format!("\u{212a}ite{second}")),
        None
    );
}

#[test]
fn mixed_capitalization_adds_the_passphrase_bonus_only_once() {
    use crate::words::WORDS;

    let words = [WORDS[0], WORDS[1], WORDS[2]];
    assert!(
        words
            .iter()
            .all(|word| word.chars().all(|ch| ch.is_ascii_lowercase())),
        "fixture words must be lowercase ASCII"
    );

    // `capitalized` is a single bool OR-ed across every word and then charged
    // `words.len()` bits once (health.rs:411-435, 449-467). Capitalizing just
    // one word must therefore score the same as capitalizing all three - not
    // one bonus per capitalized word.
    let base = format!("{}-{}-{}", words[0], words[1], words[2]);
    let mixed = format!("{}-{}-{}", upper_first(words[0]), words[1], words[2]);
    let all = format!(
        "{}-{}-{}",
        upper_first(words[0]),
        upper_first(words[1]),
        upper_first(words[2])
    );
    let word_bits = entropy_bits(WORDS.len(), words.len());
    let expected = (word_bits + words.len() as f64).round() as u32;

    assert_eq!(
        super::passphrase_estimate(&base),
        Some(word_bits.round() as u32),
        "{base}"
    );
    assert_eq!(
        super::passphrase_estimate(&mixed),
        Some(expected),
        "{mixed}"
    );
    assert_eq!(super::passphrase_estimate(&all), Some(expected), "{all}");
    assert_eq!(
        super::passphrase_estimate(&mixed),
        super::passphrase_estimate(&all),
        "the capitalization bonus must not scale with the number of capitals"
    );
    assert_eq!(
        super::passphrase_estimate(&mixed).unwrap() - super::passphrase_estimate(&base).unwrap(),
        words.len() as u32,
        "exactly one word's worth of bits is added"
    );

    // The separator-free recognizer ORs the same flag, so a single capitalized
    // word gets the identical one-shot bonus on that path too.
    let flat_base: String = words.concat();
    let flat_mixed = format!("{}{}{}", upper_first(words[0]), words[1], words[2]);
    let flat_all = format!(
        "{}{}{}",
        upper_first(words[0]),
        upper_first(words[1]),
        upper_first(words[2])
    );
    assert_eq!(
        super::passphrase_estimate(&flat_base),
        Some(word_bits.round() as u32),
        "{flat_base}"
    );
    assert_eq!(
        super::passphrase_estimate(&flat_mixed),
        Some(expected),
        "{flat_mixed}"
    );
    assert_eq!(
        super::passphrase_estimate(&flat_all),
        Some(expected),
        "{flat_all}"
    );

    // The public estimator forwards the same number to the strength meter.
    assert_eq!(estimate_entropy(&mixed), expected);
    assert_eq!(estimate_entropy(&flat_mixed), expected);
}

#[test]
fn passphrase_estimate_accepts_a_non_ascii_single_separator() {
    use crate::generator::{passphrase_entropy, PassphraseSettings};
    use crate::words::WORDS;

    let first = WORDS[0];
    let second = WORDS[1];
    let base = PassphraseSettings {
        words: 2,
        separator: "。".into(),
        capitalize: false,
        include_number: false,
    };

    // `。` (U+3002 IDEOGRAPHIC FULL STOP) is non-alphanumeric, so it is found
    // by the generator-recognizer's separator scan and the word parts are
    // still ordinary shared-list words (health.rs:425-466).
    let plain = format!("{first}。{second}");
    let expected = passphrase_entropy(&base).round() as u32;
    assert_eq!(
        super::passphrase_estimate(&plain),
        Some(expected),
        "{plain}"
    );
    assert_eq!(estimate_entropy(&plain), expected, "{plain}");

    // A trailing digit and ASCII capitalization work with a multi-byte
    // separator too: the byte-level digit check sees only the final ASCII byte.
    let numbered = format!("{first}。{second}7");
    let numbered_expected = passphrase_entropy(&PassphraseSettings {
        include_number: true,
        ..base.clone()
    })
    .round() as u32;
    assert_eq!(
        super::passphrase_estimate(&numbered),
        Some(numbered_expected),
        "{numbered}"
    );
    let capitalized = format!("{}。{second}", upper_first(first));
    let capitalized_expected = passphrase_entropy(&PassphraseSettings {
        capitalize: true,
        ..base
    })
    .round() as u32;
    assert_eq!(
        super::passphrase_estimate(&capitalized),
        Some(capitalized_expected),
        "{capitalized}"
    );
    assert!(capitalized_expected > expected);
    assert!(numbered_expected > expected);

    // Control: a non-ASCII *alphanumeric* character is not a separator, so the
    // value is not a generated passphrase and falls back to the character pool.
    let alphanumeric_join = format!("{first}あ{second}");
    assert_eq!(super::passphrase_estimate(&alphanumeric_join), None);
}

#[test]
fn passphrase_estimate_folds_invisible_characters_inside_words() {
    use crate::generator::{passphrase_entropy, PassphraseSettings};
    use crate::words::WORDS;

    let first = WORDS[0]; // "able"
    let second = WORDS[1]; // "above"
    let base = PassphraseSettings {
        words: 2,
        separator: "-".into(),
        capitalize: false,
        include_number: false,
    };
    let plain = format!("{first}-{second}");
    let expected = passphrase_entropy(&base).round() as u32;

    // A ZWSP inside a word used to be picked up as the separator, leaving two
    // parts that are not word-list entries; a Cc or bidi control did the same.
    // All of them must fold away before the word-list check, giving the same
    // ~22-bit score as the plain two-word passphrase instead of the much higher
    // character-pool estimate.
    for padded in [
        format!("a\u{200b}ble-{second}"),
        format!("{first}-\u{202e}{second}"),
        format!("ab\u{0}ove-{first}"),
        format!("{first}-\u{9f}{second}"),
        format!("\u{feff}{first}-{second}\u{200d}"),
    ] {
        assert_eq!(
            super::passphrase_estimate(&padded),
            Some(expected),
            "{padded:?}"
        );
        assert_eq!(estimate_entropy(&padded), expected, "{padded:?}");
    }
    assert_eq!(super::passphrase_estimate(&plain), Some(expected));
    assert_eq!(estimate_entropy(&plain), expected);

    // The same folding applies to the separator-free recognizer: the prefix-
    // free word list must parse the word boundaries after the ZWSP is removed.
    let joined_base = PassphraseSettings {
        separator: String::new(),
        ..base.clone()
    };
    let joined_expected = passphrase_entropy(&joined_base).round() as u32;
    assert_eq!(
        joined_expected, expected,
        "the separator carries no entropy"
    );
    for padded in [
        format!("a\u{200b}ble{second}"),
        format!("{first}ab\u{0}ove"),
    ] {
        assert_eq!(
            super::passphrase_estimate(&padded),
            Some(joined_expected),
            "{padded:?}"
        );
        assert_eq!(estimate_entropy(&padded), joined_expected, "{padded:?}");
    }

    // Folding keeps the case, so the generator's capitalization and trailing-
    // digit bonuses still apply and are still credited to the word-list model.
    let numbered = format!("a\u{200b}ble-{second}7");
    assert_eq!(
        super::passphrase_estimate(&numbered),
        Some(
            passphrase_entropy(&PassphraseSettings {
                include_number: true,
                ..base.clone()
            })
            .round() as u32
        ),
        "{numbered:?}"
    );
    let capitalized = format!("A\u{200b}ble-{second}");
    assert_eq!(
        super::passphrase_estimate(&capitalized),
        Some(
            passphrase_entropy(&PassphraseSettings {
                capitalize: true,
                ..base
            })
            .round() as u32
        ),
        "{capitalized:?}"
    );

    // End to end: the folded 2-word value is weak and reaches the report with
    // the word-list bit count, not a character-pool score.
    let padded = format!("a\u{200b}ble-{second}");
    let bits = estimate_entropy(&padded);
    let report = report_of(vec![login(
        "cf-passphrase",
        "CfPassphrase",
        &padded,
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
fn unicode_space_separators_do_not_hide_a_dictionary_password() {
    // `visible_chars` used to fold only `Cc`/`Cf`. Unicode space separators
    // (`Zs`: NBSP U+00A0, figure space U+2007, narrow NBSP U+202F,
    // ideographic space U+3000, …) are neither controls nor format characters,
    // so an inserted Zs survived the fold, defeated `starts_with("password")`
    // and let an ~11-bit dictionary guess escape the weak-password threshold.
    let weak_bits = Thresholds::default().weak_bits;
    let baseline = estimate_entropy("password123");
    assert!(baseline < weak_bits, "{baseline}");

    for (padded, plain) in [
        ("pass\u{00a0}word123", "password123"),
        ("password\u{2007}123", "password123"),
        ("pass\u{202f}word123", "password123"),
        ("pass\u{3000}word123", "password123"),
        ("\u{00a0}password123", "password123"),
        ("qwerty\u{00a0}123", "qwerty123"),
    ] {
        assert!(
            padded
                .chars()
                .any(|ch| ch.is_whitespace() && !ch.is_control()),
            "fixture must contain a Zs: {padded:?}"
        );
        assert_eq!(super::visible_chars(padded).as_str(), plain, "{padded:?}");
        assert!(
            super::is_common_password(&padded.to_lowercase()),
            "{padded:?}"
        );
        assert_eq!(
            estimate_entropy(padded),
            estimate_entropy(plain),
            "{padded:?} vs {plain}"
        );
    }

    // Folding Zs must not widen the prefix cap indiscriminately: a long value
    // that merely starts with a dictionary word keeps its real estimate.
    let long = format!("password{}", "Vt7#kQm2!zR9wP4$xL8@");
    let decorated = format!("pass\u{00a0}word{}", "Vt7#kQm2!zR9wP4$xL8@");
    assert_eq!(super::visible_chars(&decorated).as_str(), long);
    assert!(!super::is_common_password(&decorated.to_lowercase()));
    assert!(estimate_entropy(&decorated) >= weak_bits, "{decorated:?}");

    // End to end: the padded guess reaches the report as WeakPassword with the
    // same bit count as its plain spelling.
    let padded = "pass\u{00a0}word123";
    let bits = estimate_entropy(padded);
    let report = report_of(vec![login(
        "zs-dictionary",
        "ZsDictionary",
        padded,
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

// --- R2-CORE-137: Unicode Zs must not select WIDE_POOL ---

#[test]
fn unicode_space_separators_do_not_add_the_wide_pool() {
    // `has_wide` used to filter only non-ASCII `Cc`/`Cf`. Unicode space
    // separators (`Zs`: NBSP U+00A0, OGHAM SPACE MARK U+1680, FIGURE SPACE
    // U+2007, NARROW NBSP U+202F, IDEOGRAPHIC SPACE U+3000, …) are neither,
    // so a run of them added WIDE_POOL (100) to the pool. Unlike the Cf-only
    // case in `invisible_characters_do_not_add_the_wide_pool`, distinct code
    // points are required here: one repeated Zs would already score zero via
    // the all-same branch and hide the pool regression.
    const ZS: &str = "\u{00a0}\u{1680}\u{2007}\u{202f}\u{205f}\u{3000}";
    assert!(ZS.chars().all(|ch| !ch.is_ascii()
        && ch.is_whitespace()
        && !ch.is_control()
        && !crate::limits::is_format_character(ch)));
    let len = ZS.chars().count();
    assert_eq!(len, 6);
    assert_eq!(estimate_entropy(ZS), entropy_bits(0, len).round() as u32);
    assert_eq!(estimate_entropy(ZS), 0);

    // `Zl`/`Zp` are whitespace too, so the same `is_whitespace()` branch must
    // drop them; the old filter counted them as wide glyphs as well.
    let line_and_paragraph = "\u{2028}\u{2029}";
    assert_eq!(estimate_entropy(line_and_paragraph), 0);

    // A visible multi-byte character keeps the wide allowance even when Zs
    // characters sit beside it: the filter removes only the invisible ones,
    // matching the Cf/Cc mixed case already pinned in health_tests.rs.
    let mixed = "あ\u{3000}い\u{00a0}";
    assert_eq!(mixed.chars().count(), 4);
    assert_eq!(
        estimate_entropy(mixed),
        entropy_bits(100, 4).round() as u32,
        "{mixed:?}"
    );
    assert_eq!(
        estimate_entropy(mixed),
        estimate_entropy("\u{200b}あい\u{9f}")
    );

    // End to end: a Zs-only password is weak with a zero-bit estimate, not a
    // high-entropy wide-string. The reuse map excludes it as visually empty.
    let bits = estimate_entropy(ZS);
    let report = report_of(vec![login(
        "zs-pool",
        "ZsPool",
        ZS,
        "https://a.example",
        "GEZDGNBVGY3TQOJQ",
    )]);
    assert_eq!(bits, 0);
    assert!(
        report.items[0]
            .findings
            .contains(&Finding::WeakPassword { bits }),
        "{report:?}"
    );
}

#[test]
fn unicode_space_separator_passwords_are_excluded_from_reuse() {
    // `Zs` is whitespace, so `model::is_visually_empty` must keep a Zs-only
    // password out of the reuse map even when two items carry the identical
    // value. A visible pair beside it must still form its own reuse group so
    // the "no reuse" assertion below is not vacuous.
    const ZS_PASSWORD: &str = "\u{00a0}\u{2007}\u{202f}\u{3000}";
    assert!(ZS_PASSWORD.chars().all(char::is_whitespace));

    let report = report_of(vec![
        login(
            "zs-one",
            "ZsOne",
            ZS_PASSWORD,
            "https://a.example",
            "GEZDGNBVGY3TQOJQ",
        ),
        login(
            "zs-two",
            "ZsTwo",
            ZS_PASSWORD,
            "https://b.example",
            "GEZDGNBVGY3TQOJQ",
        ),
        login(
            "visible-one",
            "VisibleOne",
            "VisibleSecret42!",
            "https://c.example",
            "GEZDGNBVGY3TQOJQ",
        ),
        login(
            "visible-two",
            "VisibleTwo",
            "VisibleSecret42!",
            "https://d.example",
            "GEZDGNBVGY3TQOJQ",
        ),
    ]);

    let reused: Vec<&str> = report
        .items
        .iter()
        .filter(|item| {
            item.findings
                .iter()
                .any(|finding| matches!(finding, Finding::ReusedPassword { .. }))
        })
        .map(|item| item.id.as_str())
        .collect();
    assert!(
        !reused.contains(&"zs-one") && !reused.contains(&"zs-two"),
        "a Zs-only password must not register as reused: {reused:?}"
    );
    assert!(
        reused.contains(&"visible-one") && reused.contains(&"visible-two"),
        "the visible pair must still be reused: {reused:?}"
    );
    assert_eq!(reused.len(), 2, "{reused:?}");
    assert!(
        report.items.iter().any(|item| {
            item.id == "visible-one"
                && item
                    .findings
                    .contains(&Finding::ReusedPassword { count: 2 })
        }),
        "{report:?}"
    );
}
