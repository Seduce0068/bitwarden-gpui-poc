use super::*;

#[test]
fn revision_dates_convert_to_unix_seconds() {
    assert_eq!(parse_revision(Some("1970-01-01T00:00:00Z")), Some(0));
    // The time-of-day is now part of the epoch value.
    assert_eq!(
        parse_revision(Some("2023-11-14T22:13:20Z")),
        Some(1_700_000_000)
    );
    assert_eq!(parse_revision(Some("not-a-date")), None);
    assert_eq!(parse_revision(None), None);
    // Out-of-range month/day and too-short strings are rejected.
    assert_eq!(parse_revision(Some("2023-13-01T00:00:00Z")), None);
    assert_eq!(parse_revision(Some("2023-01-32T00:00:00Z")), None);
    assert_eq!(parse_revision(Some("2023-1-01")), None);
}

#[test]
fn revision_dates_validate_days_in_month_and_leap_years() {
    // Leap-day rules: divisible by 4, except centuries not divisible by 400.
    assert_eq!(
        parse_revision(Some("2024-02-29T00:00:00Z")),
        Some(1_709_164_800)
    );
    assert_eq!(parse_revision(Some("2024-02-30T00:00:00Z")), None);
    assert_eq!(parse_revision(Some("2023-02-29T00:00:00Z")), None);
    assert_eq!(
        parse_revision(Some("2000-02-29T00:00:00Z")),
        Some(951_782_400)
    );
    assert_eq!(parse_revision(Some("1900-02-29T00:00:00Z")), None);

    // 30-day months and the boundaries of every month length.
    assert_eq!(parse_revision(Some("2024-04-31T00:00:00Z")), None);
    assert_eq!(parse_revision(Some("2024-06-31T00:00:00Z")), None);
    assert_eq!(parse_revision(Some("2024-09-31T00:00:00Z")), None);
    assert_eq!(parse_revision(Some("2024-11-31T00:00:00Z")), None);
    assert_eq!(
        parse_revision(Some("2024-01-31T00:00:00Z")),
        Some(1_706_659_200)
    );
    assert_eq!(
        parse_revision(Some("2024-04-30T00:00:00Z")),
        Some(1_714_435_200)
    );
    assert_eq!(parse_revision(Some("2024-00-01T00:00:00Z")), None);
    assert_eq!(parse_revision(Some("2024-01-00T00:00:00Z")), None);
}

#[test]
fn revision_dates_apply_rfc3339_offsets() {
    // Z / z and lower-case t are all valid RFC 3339 spellings.
    assert_eq!(parse_revision(Some("1970-01-01t00:00:00z")), Some(0));
    // 09:00 at +09:00 and 19:00 on the previous day at -05:00 are both UTC
    // midnight, i.e. epoch 0.
    assert_eq!(parse_revision(Some("1970-01-01T09:00:00+09:00")), Some(0));
    assert_eq!(parse_revision(Some("1969-12-31T19:00:00-05:00")), Some(0));
    // All three spellings below denote the same instant.
    let expected = Some(1_700_000_000);
    for value in [
        "2023-11-14T22:13:20Z",
        "2023-11-15T07:13:20+09:00",
        "2023-11-14T17:13:20-05:00",
        "2023-11-14T22:13:20.999Z",
        "2023-11-14T22:13:20,999Z",
    ] {
        assert_eq!(parse_revision(Some(value)), expected, "{value}");
    }
    // Offsets take the date across a month/year boundary.
    assert_eq!(
        parse_revision(Some("2024-01-01T01:00:00+09:00")),
        parse_revision(Some("2023-12-31T16:00:00Z"))
    );
}

#[test]
fn revision_dates_reject_malformed_timestamps() {
    for value in [
        "2023-11-14",                 // no time or offset
        "2023-11-14 22:13:20Z",       // space instead of T
        "2023-11-14T22:13:20",        // no offset
        "2023-11-14T22:13:20+0900",   // offset without colon
        "2023-11-14T22:13:20+24:00",  // offset hour out of range
        "2023-11-14T22:13:20+09:60",  // offset minute out of range
        "2023-11-14T22:13:20.Z",      // empty fractional part
        "2023-11-14T24:00:00Z",       // hour out of range
        "2023-11-14T22:60:00Z",       // minute out of range
        "2023-11-14T22:13:60Z",       // second out of range
        "2023-11-14T22:13:20Zjunk",   // trailing bytes
        "2023-11-14T22:13:20+09:00x", // trailing bytes after offset
    ] {
        assert_eq!(parse_revision(Some(value)), None, "{value}");
    }
}

#[test]
fn revision_dates_reject_shorthand_numeric_offsets() {
    // RFC 3339 requires the full `±HH:MM` form. `parse_revision` reads exactly
    // two hour digits, expects ':' at offset+3 and two minute digits, so a
    // shorthand offset is rejected at that check instead of being padded.
    let utc = parse_revision(Some("2023-11-14T22:13:20Z")).unwrap();
    for value in [
        "2023-11-14T22:13:20+09",     // hour only
        "2023-11-14T22:13:20-05",     // hour only, negative sign
        "2023-11-14T22:13:20+0900",   // no colon
        "2023-11-14T22:13:20+9:00",   // one hour digit
        "2023-11-14T22:13:20+09:0",   // one minute digit
        "2023-11-14T22:13:20+09:000", // extra minute digit
    ] {
        assert_eq!(parse_revision(Some(value)), None, "{value}");
    }
    // The full spelling of the same instant is still accepted, so the
    // assertions above are about shorthand rather than a disabled parser.
    assert_eq!(parse_revision(Some("2023-11-15T07:13:20+09:00")), Some(utc));
}

#[test]
fn revision_dates_accept_the_maximum_numeric_utc_offsets() {
    // parse_revision validates the offset with `offset_hour > 23` and
    // `offset_minute > 59` (vault_sync.rs:563-565), so +23:59 and -23:59 are
    // the last accepted spellings on either side of UTC.
    let utc = parse_revision(Some("2024-01-01T00:00:00Z")).unwrap();
    let plus = parse_revision(Some("2024-01-01T00:00:00+23:59"));
    let minus = parse_revision(Some("2024-01-01T00:00:00-23:59"));

    // 23 * 3600 + 59 * 60 = 86_340 seconds.
    assert_eq!(plus, Some(utc - 86_340));
    assert_eq!(minus, Some(utc + 86_340));
    // Cross-check against the equivalent UTC calendar spellings.
    assert_eq!(plus, parse_revision(Some("2023-12-31T00:01:00Z")));
    assert_eq!(minus, parse_revision(Some("2024-01-01T23:59:00Z")));
    let plus = plus.unwrap();
    let minus = minus.unwrap();
    assert!(plus < utc && utc < minus, "{plus} < {utc} < {minus}");

    // One minute/hour past either boundary is still rejected.
    for value in [
        "2024-01-01T00:00:00+24:00",
        "2024-01-01T00:00:00-24:00",
        "2024-01-01T00:00:00+23:60",
        "2024-01-01T00:00:00-23:60",
    ] {
        assert_eq!(parse_revision(Some(value)), None, "{value}");
    }
}

#[test]
fn days_from_civil_matches_known_dates() {
    assert_eq!(days_from_civil(1970, 1, 1), Some(0));
    assert_eq!(days_from_civil(2000, 2, 29), Some(11_016));
    assert_eq!(days_from_civil(2023, 11, 14), Some(19_675));
    // Checked arithmetic must fail instead of wrapping on extreme inputs.
    assert_eq!(days_from_civil(i64::MAX, 1, 1), None);
    assert_eq!(days_from_civil(i64::MIN, 1, 1), None);
}

#[test]
fn missing_and_invalid_revision_dates_fall_back_to_unknown_revision() {
    // Both the import item (vault_sync.rs:476-483) and the audit entry
    // (vault_sync.rs:746-750) use the same fallback when `revisionDate` is
    // absent or unparsable. `unlocked_vault_raw` keeps the rows as supplied.
    let mut missing = cipher("no-revision", "2024-01-01T00:00:00Z");
    missing
        .as_object_mut()
        .expect("cipher is an object")
        .remove("revisionDate");
    let invalid = cipher("bad-revision", "not-a-date");
    let vault = unlocked_vault_raw(&[missing, invalid]);

    let (model, audit) = import_logins_with_audit(&vault).expect("import should succeed");
    assert_eq!(model.items.len(), 2);
    for id in ["no-revision", "bad-revision"] {
        assert_eq!(
            model.item(id).expect("imported item").revision_date,
            crate::model::UNKNOWN_REVISION,
            "{id}"
        );
    }
    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: "no-revision".to_string(),
                revision: crate::model::UNKNOWN_REVISION,
            },
            ImportAudit::Added {
                id: "bad-revision".to_string(),
                revision: crate::model::UNKNOWN_REVISION,
            },
        ]
    );
}

#[test]
fn revision_dates_combine_fractional_seconds_with_numeric_offsets() {
    // `parse_revision` reads the optional fraction before the numeric offset
    // (vault_sync.rs:510-590). A fraction must not hide the offset, and the
    // offset must still be subtracted from the local wall-clock time.
    let utc = Some(1_700_000_000);
    for value in [
        "2023-11-15T07:13:20.000+09:00",
        "2023-11-15T07:13:20,123456+09:00",
        "2023-11-14T17:13:20.999-05:00",
        "2023-11-14T17:13:20,1-05:00",
    ] {
        assert_eq!(parse_revision(Some(value)), utc, "{value}");
    }
    // A valid fraction cannot rescue an out-of-range offset.
    assert_eq!(parse_revision(Some("2023-11-15T07:13:20.5+24:00")), None);
    assert_eq!(parse_revision(Some("2023-11-15T07:13:20.5+09:60")), None);
    // Nor can a valid offset rescue an empty fraction or trailing bytes.
    assert_eq!(parse_revision(Some("2023-11-15T07:13:20.+09:00")), None);
    assert_eq!(parse_revision(Some("2023-11-15T07:13:20.1+09:00x")), None);
}

#[test]
fn revision_dates_accept_zero_utc_offsets_in_both_signs() {
    // RFC 3339 allows both `+00:00` and `-00:00`. The sign is applied to a zero
    // magnitude, so both spellings must produce the exact same epoch value as
    // `Z` (vault_sync.rs:553-577).
    let utc = parse_revision(Some("2023-11-14T22:13:20Z")).unwrap();
    assert_eq!(parse_revision(Some("2023-11-14T22:13:20+00:00")), Some(utc));
    assert_eq!(parse_revision(Some("2023-11-14T22:13:20-00:00")), Some(utc));
    assert_eq!(parse_revision(Some("1970-01-01T00:00:00+00:00")), Some(0));
    assert_eq!(parse_revision(Some("1970-01-01T00:00:00-00:00")), Some(0));
    // A fractional second in front of a zero offset is still the same instant.
    assert_eq!(
        parse_revision(Some("2023-11-14T22:13:20.999-00:00")),
        Some(utc)
    );
}

#[test]
fn revision_dates_accept_the_four_digit_year_boundaries() {
    // `parse_revision` reads exactly four year digits (vault_sync.rs,
    // `parse_revision`) and applies checked arithmetic, so 0000 and 9999 are
    // the accepted extremes.
    let min = parse_revision(Some("0000-01-01T00:00:00Z")).expect("year 0000 must parse");
    let max = parse_revision(Some("9999-12-31T23:59:59Z")).expect("year 9999 must parse");
    assert!(min < 0, "{min}");
    assert!(max > 0, "{max}");
    assert!(max > min);

    // Both boundary years keep their full calendar range: the first and last
    // instants of each year are distinct and ordered.
    let min_end = parse_revision(Some("0000-12-31T23:59:59Z")).unwrap();
    let max_start = parse_revision(Some("9999-01-01T00:00:00Z")).unwrap();
    assert!(min_end > min);
    assert!(max > max_start);
    // Year 0 is a leap year in the proleptic Gregorian calendar used by
    // `days_from_civil`; year 9999 is not.
    let year_one = parse_revision(Some("0001-01-01T00:00:00Z")).unwrap();
    assert_eq!(year_one - min, 366 * 86_400);
    let year_9998_end = parse_revision(Some("9998-12-31T23:59:59Z")).unwrap();
    assert_eq!(max - year_9998_end, 365 * 86_400);

    // The largest numeric offset still subtracts without overflowing at the
    // upper boundary, and the negative one still adds at the lower boundary.
    assert_eq!(
        max - parse_revision(Some("9999-12-31T23:59:59+23:59")).unwrap(),
        86_340
    );
    assert_eq!(
        parse_revision(Some("0000-01-01T00:00:00-23:59")).unwrap() - min,
        86_340
    );

    // A fifth digit or an explicit sign cannot fit the fixed four-digit field
    // and is rejected rather than silently truncated.
    for value in [
        "10000-01-01T00:00:00Z",
        "09999-12-31T23:59:59Z",
        "-001-01-01T00:00:00Z",
        "+9999-12-31T23:59:59Z",
    ] {
        assert_eq!(parse_revision(Some(value)), None, "{value}");
    }
}

#[test]
fn revision_dates_reject_non_rfc3339_date_and_time_separators() {
    // `parse_revision` (vault_sync.rs:510-537) reads fixed-width fields at
    // exact byte offsets: `-` between date parts, `T`/`t` before the time,
    // `:` between time parts and `:` inside a numeric offset. Replacing any
    // one of them with another separator must fail rather than being parsed
    // leniently as a valid revision.
    for value in [
        "2024/01/01T00:00:00Z",      // slash date separator
        "2024.01.01T00:00:00Z",      // dot date separator
        "2024-01/01T00:00:00Z",      // one slash in the date
        "2024-01-01 00:00:00Z",      // space instead of T
        "2024-01-01T00-00-00Z",      // dashes in the time
        "2024-01-01T00.00.00Z",      // dots in the time
        "2024-01-01T00:00:00+0900",  // offset without colon
        "2024-01-01T00:00:00+09-00", // dash in the offset
        "2024-01-01T00:00:00Zx",     // trailing garbage
    ] {
        assert_eq!(parse_revision(Some(value)), None, "{value}");
    }
    // The canonical spelling and lowercase `t` still parse, so the assertions
    // above are about separators rather than a disabled parser.
    let utc = parse_revision(Some("2024-01-01T00:00:00Z")).unwrap();
    assert_eq!(parse_revision(Some("2024-01-01t00:00:00Z")), Some(utc));
}

#[test]
fn updated_branch_replaces_only_the_item_with_the_matching_id() {
    // The `Updated` branch finds the row to replace by id
    // (`items.iter_mut().find(...)`, vault_sync.rs:742-744). With several ids
    // in the same vault, only the duplicated id may be refreshed: siblings
    // keep their own revision, decrypted fields and position in the model.
    let target = "updated-target";
    let mut old = encrypted_login(target, "OLD_TARGET_PASSWORD", REAL_TOTP);
    old["revisionDate"] = serde_json::json!("2024-01-01T00:00:00Z");
    let mut newer = encrypted_login(target, "NEW_TARGET_PASSWORD", REAL_TOTP);
    newer["revisionDate"] = serde_json::json!("2024-03-01T00:00:00Z");
    let mut before = encrypted_login("before-keep", "BEFORE_PASSWORD", REAL_TOTP);
    before["revisionDate"] = serde_json::json!("2024-02-01T00:00:00Z");
    let mut after = encrypted_login("after-keep", "AFTER_PASSWORD", REAL_TOTP);
    after["revisionDate"] = serde_json::json!("2024-04-01T00:00:00Z");

    // Raw rows bypass `parse_sync`'s pre-dedup so the `Updated` branch is
    // actually reached; field readers still resolve by id to the first row.
    let vault = unlocked_vault_raw(&[before, old, newer, after]);
    let (mut model, audit) = import_logins_with_audit(&vault).expect("import should succeed");

    assert_eq!(model.items.len(), 3, "only the duplicate id collapses");
    let ids: Vec<&str> = model.items.iter().map(|item| item.id.as_str()).collect();
    assert_eq!(ids, vec!["before-keep", target, "after-keep"]);

    let older_rev = parse_revision(Some("2024-01-01T00:00:00Z")).unwrap();
    let newer_rev = parse_revision(Some("2024-03-01T00:00:00Z")).unwrap();
    let before_rev = parse_revision(Some("2024-02-01T00:00:00Z")).unwrap();
    let after_rev = parse_revision(Some("2024-04-01T00:00:00Z")).unwrap();
    for (id, revision) in [
        ("before-keep", before_rev),
        (target, newer_rev),
        ("after-keep", after_rev),
    ] {
        assert_eq!(
            model.item(id).expect("imported item").revision_date,
            revision,
            "{id} kept the wrong revision"
        );
    }
    assert_eq!(
        model.item("before-keep").unwrap().password(),
        Some("BEFORE_PASSWORD")
    );
    assert_eq!(
        model.item(target).unwrap().password(),
        Some("OLD_TARGET_PASSWORD"),
        "raw duplicates resolve fields by id to the first row"
    );
    assert_eq!(
        model.item("after-keep").unwrap().password(),
        Some("AFTER_PASSWORD")
    );

    assert_eq!(
        audit,
        vec![
            ImportAudit::Added {
                id: "before-keep".into(),
                revision: before_rev,
            },
            ImportAudit::Added {
                id: target.into(),
                revision: older_rev,
            },
            ImportAudit::Updated {
                id: target.into(),
                old_revision: older_rev,
                new_revision: newer_rev,
            },
            ImportAudit::Added {
                id: "after-keep".into(),
                revision: after_rev,
            },
        ]
    );

    // Removing the refreshed id leaves exactly the two siblings behind.
    assert!(model.remove(target));
    let remaining: Vec<&str> = model.items.iter().map(|item| item.id.as_str()).collect();
    assert_eq!(remaining, vec!["before-keep", "after-keep"]);
}

#[test]
fn revision_dates_reject_fullwidth_digits() {
    // `read_digits` (vault_sync.rs:597-607) requires `is_ascii_digit` for every
    // fixed-width field and for the numeric offset. Full-width U+FF10..U+FF19
    // digits are three UTF-8 bytes each, so the byte-indexed parser must reject
    // them instead of reading a truncated prefix as a plausible timestamp.
    let expected = Some(1_700_000_000);
    assert_eq!(parse_revision(Some("2023-11-14T22:13:20Z")), expected);
    for value in [
        "２０２３-11-14T22:13:20Z",           // full-width year
        "2023-１２-14T22:13:20Z",             // full-width month
        "2023-11-１５T22:13:20Z",             // full-width day
        "2023-11-14T２２:13:20Z",             // full-width hour
        "2023-11-14T22:１２:20Z",             // full-width minute
        "2023-11-14T22:13:２０Z",             // full-width second
        "２０２３-１１-１４T２２:１３:２０Z", // every field full-width
        "2023-11-14T22:13:20.１２３Z",        // full-width fraction
        "2023-11-14T22:13:20+０９:00",        // full-width offset hour
        "2023-11-14T22:13:20+09:００",        // full-width offset minute
    ] {
        assert_eq!(parse_revision(Some(value)), None, "{value}");
    }
}

#[test]
fn revision_dates_combine_lowercase_t_z_with_fractions_and_numeric_offsets() {
    // `parse_revision` accepts lowercase `t` as the date/time separator and
    // lowercase `z` as UTC (vault_sync.rs:531,564-565). Those spellings must
    // compose with the fractional-second and numeric-offset branches rather
    // than stopping the parser early.
    let utc = Some(1_700_000_000);

    // Lowercase `t` + fraction + numeric offset.
    for value in [
        "2023-11-15t07:13:20.000+09:00",
        "2023-11-15t07:13:20,123456+09:00",
        "2023-11-14t17:13:20.999-05:00",
        "2023-11-14t17:13:20,1-05:00",
    ] {
        assert_eq!(parse_revision(Some(value)), utc, "{value}");
    }

    // Lowercase `z` is a UTC terminator, so it combines with the fraction but
    // not with a numeric offset. Mixed-case t/Z and T/z pairs agree.
    for value in [
        "2023-11-14t22:13:20.000z",
        "2023-11-14T22:13:20,123456z",
        "2023-11-14t22:13:20.999Z",
        "2023-11-14T22:13:20.5z",
    ] {
        assert_eq!(parse_revision(Some(value)), utc, "{value}");
    }

    // Invalid combinations stay invalid with lowercase separators: an empty
    // fraction, an out-of-range offset, trailing bytes and a `z` stacked after
    // a numeric offset must all be rejected as a whole (vault_sync.rs:589-592).
    for value in [
        "2023-11-15t07:13:20.+09:00",
        "2023-11-15t07:13:20.5+24:00",
        "2023-11-15t07:13:20.1+09:00x",
        "2023-11-15t07:13:20.1+09:00z",
        "2023-11-15t07:13:20.1z+09:00",
    ] {
        assert_eq!(parse_revision(Some(value)), None, "{value}");
    }
}

#[test]
fn revision_dates_reject_a_valid_fraction_without_a_terminator() {
    // `parse_revision` consumes a valid fractional second (vault_sync.rs:553-562)
    // but then requires `Z`/`z` or a `±HH:MM` offset at the cursor
    // (vault_sync.rs:564-588). A well-formed fraction that runs into
    // end-of-input, whitespace or an unrelated byte must not be accepted as a
    // timestamp on its own.
    let utc = parse_revision(Some("2023-11-14T22:13:20Z")).unwrap();
    for value in [
        "2023-11-14T22:13:20.999",
        "2023-11-14t22:13:20,1",
        "2023-11-14T22:13:20.999 ",
        "2023-11-14T22:13:20.999x",
        "2023-11-14T22:13:20.999+",
    ] {
        assert_eq!(parse_revision(Some(value)), None, "{value}");
    }

    // Control: the same fractions followed by a terminator parse to the exact
    // same instant, so the rejections above are about the missing terminator,
    // not about the fraction's digits.
    for value in ["2023-11-14T22:13:20.999Z", "2023-11-14t22:13:20,1z"] {
        assert_eq!(parse_revision(Some(value)), Some(utc), "{value}");
    }
}
