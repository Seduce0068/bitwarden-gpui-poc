use super::*;

#[test]
fn sorting_is_stable_and_deterministic() {
    let vault = sample();
    let asc: Vec<&str> = vault
        .view(&Filter::All, "", SortKey::NameAsc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(asc, vec!["1", "2", "3"]);
    let desc: Vec<&str> = vault
        .view(&Filter::All, "", SortKey::NameDesc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(desc, vec!["3", "2", "1"]);
    let recent: Vec<&str> = vault
        .view(&Filter::All, "", SortKey::RecentlyModified)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(recent, vec!["2", "1", "3"]);
}

#[test]
fn name_sort_id_tiebreak_is_reversed_only_for_name_desc() {
    let vault = Vault {
        items: vec![
            login("a", "Same", "u", "p", "https://a.example"),
            login("b", "Same", "u", "p", "https://b.example"),
        ],
        folders: Vec::new(),
    };
    let ids = |sort| -> Vec<&str> {
        vault
            .view(&Filter::All, "", sort)
            .iter()
            .map(|item| item.id.as_str())
            .collect()
    };

    // `compare` builds `name.cmp().then(id.cmp())` and reverses the whole
    // ordering for NameDesc, so the id tiebreak flips with the name direction.
    assert_eq!(ids(SortKey::NameAsc), vec!["a", "b"]);
    assert_eq!(ids(SortKey::NameDesc), vec!["b", "a"]);
    // Other keys reuse the un-reversed name+id ordering as their tiebreak.
    assert_eq!(ids(SortKey::RecentlyModified), vec!["a", "b"]);
    assert_eq!(ids(SortKey::Kind), vec!["a", "b"]);
}

#[test]
fn duplicate_names_group_case_insensitively() {
    let mut vault = sample();
    vault
        .items
        .push(login("4", "github", "bob", "pw", "https://github.com"));
    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].0, "github");
    assert_eq!(groups[0].1, vec!["1".to_string(), "4".to_string()]);
}

#[test]
fn duplicate_names_ignore_rows_with_the_same_id() {
    // The ids in a group are deduplicated (model.rs:1156-1180), so two raw
    // rows with one id cannot masquerade as a name collision. A group of two
    // *distinct* ids with the same name must still be reported.
    let mut vault = Vault::new();
    vault
        .items
        .push(login("same", "shared", "a", "pw", "https://a.example"));
    vault
        .items
        .push(login("same", "SHARED", "b", "pw", "https://b.example"));
    assert!(
        vault.duplicate_names().is_empty(),
        "one id is not a duplicate name: {:?}",
        vault.duplicate_names()
    );

    vault
        .items
        .push(login("other", "Shared", "c", "pw", "https://c.example"));
    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].0, "shared");
    assert_eq!(groups[0].1, vec!["same".to_string(), "other".to_string()]);
}

#[test]
fn search_and_duplicates_share_the_folded_key() {
    let mut vault = Vault::new();
    vault
        .items
        .push(login("1", "Straße", "u", "p", "https://a.example"));
    vault
        .items
        .push(login("2", "STRASSE", "u", "p", "https://b.example"));
    assert_eq!(
        vault.view(&Filter::All, "strasse", SortKey::NameAsc).len(),
        2
    );
    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].1, vec!["1".to_string(), "2".to_string()]);
}

#[test]
fn duplicate_names_normalize_forms_and_skip_blanks() {
    let mut vault = Vault::new();
    vault
        .items
        .push(login("1", "Caf\u{e9}", "u", "p", "https://a.example"));
    vault
        .items
        .push(login("2", "Cafe\u{301}", "u", "p", "https://b.example"));
    vault.items.push(login(
        "3",
        "\u{ff21}\u{ff42}\u{ff43}",
        "u",
        "p",
        "https://c.example",
    ));
    vault
        .items
        .push(login("4", "abc", "u", "p", "https://d.example"));
    // Blank names (empty, ASCII spaces, ideographic space) must not be
    // reported as duplicates of each other.
    vault
        .items
        .push(login("5", "", "u", "p", "https://e.example"));
    vault
        .items
        .push(login("6", "   ", "u", "p", "https://f.example"));
    vault
        .items
        .push(login("7", "\u{3000}", "u", "p", "https://g.example"));

    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 2, "{groups:?}");
    let keys: Vec<&str> = groups.iter().map(|(key, _)| key.as_str()).collect();
    assert!(keys.contains(&"cafe\u{301}"), "{keys:?}");
    assert!(keys.contains(&"abc"), "{keys:?}");
    for (_, ids) in &groups {
        assert_eq!(ids.len(), 2, "{groups:?}");
    }
}

#[test]
fn sort_key_next_cycles_through_all_four_variants() {
    // All four branches of `SortKey::next` (model.rs:881-888) must form one
    // closed cycle; a missing branch would leave the UI sort button stuck.
    assert_eq!(SortKey::NameAsc.next(), SortKey::NameDesc);
    assert_eq!(SortKey::NameDesc.next(), SortKey::RecentlyModified);
    assert_eq!(SortKey::RecentlyModified.next(), SortKey::Kind);
    assert_eq!(SortKey::Kind.next(), SortKey::NameAsc);

    let mut key = SortKey::NameAsc;
    for _ in 0..4 {
        key = key.next();
    }
    assert_eq!(key, SortKey::NameAsc);
}

#[test]
fn view_sorting_uses_comparison_keys_for_names() {
    // `compare()` normalizes both names with `comparison_key` before ordering
    // (model.rs:1174-1184), and `Vault::view` normalizes the query the same way
    // (model.rs:1039-1041). NFD/uppercase spellings must therefore sort and
    // search identically to their precomposed/lowercase counterparts.
    let mut vault = Vault::new();
    vault
        .items
        .push(login("1", "cafe\u{301}", "u", "p", "https://a.example"));
    vault
        .items
        .push(login("2", "Café", "u", "p", "https://b.example"));
    assert_eq!(
        vault
            .view(&Filter::All, "CAFE\u{301}", SortKey::NameAsc)
            .len(),
        2
    );
    let ids: Vec<&str> = vault
        .view(&Filter::All, "", SortKey::NameAsc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(ids, vec!["1", "2"]);
    let desc: Vec<&str> = vault
        .view(&Filter::All, "", SortKey::NameDesc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(desc, vec!["2", "1"]);
    // The comparison keys themselves remain equal across the two spellings.
    assert_eq!(comparison_key("cafe\u{301}"), comparison_key("Caf\u{e9}"));
}

#[test]
fn sort_key_kind_orders_by_wire_number_then_name_and_has_a_label() {
    let mut vault = Vault::new();
    // Inserted out of kind order; names alone would sort differently.
    vault.items.push(VaultItem::new(
        "card-z",
        "Zebra",
        ItemData::Card(CardData::default()),
    ));
    vault
        .items
        .push(login("login-y", "Yankee", "u", "p", "https://y.example"));
    vault.items.push(VaultItem::new(
        "note-b",
        "Bravo",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    ));
    vault
        .items
        .push(login("login-a", "Alpha", "u", "p", "https://a.example"));
    vault.items.push(VaultItem::new(
        "identity-m",
        "Mike",
        ItemData::Identity(IdentityData::default()),
    ));
    vault.items.push(VaultItem::new(
        "ssh-s",
        "Sierra",
        ItemData::SshKey(SshKeyData::default()),
    ));

    let ids: Vec<&str> = vault
        .view(&Filter::All, "", SortKey::Kind)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    // Login(1), SecureNote(2), Card(3), Identity(4), SshKey(5); ties by name.
    assert_eq!(
        ids,
        vec![
            "login-a",
            "login-y",
            "note-b",
            "card-z",
            "identity-m",
            "ssh-s"
        ]
    );

    assert_eq!(SortKey::Kind.label(), "種類");
    assert_eq!(SortKey::NameAsc.label(), "名前 ↑");
    assert_eq!(SortKey::NameDesc.label(), "名前 ↓");
    assert_eq!(SortKey::RecentlyModified.label(), "更新が新しい順");
}

#[test]
fn kind_and_recently_modified_tiebreaks_use_unicode_comparison_keys() {
    // Once the primary key ties (same kind, or same revision), `compare`
    // reuses the folded name + id ordering. Full-width and ASCII spellings
    // must order by their NFKD/lowercase key, not by raw UTF-8 bytes.
    let mut vault = Vault::new();
    let item = |id: &str, name: &str, revision: i64| {
        let mut value = login(id, name, "u", "p", "https://example.test");
        value.revision_date = revision;
        value
    };
    vault.items = vec![
        item("id-1", "Ｚ", 100), // full-width Z -> key "z"
        item("id-2", "A", 100),
        item("id-3", "ａ", 100), // full-width a -> key "a"
        item("id-4", "a", 100),
    ];

    // Guard the premise: raw byte order would be A < a < Ｚ < ａ, which is not
    // the stored order and not the folded-key order asserted below.
    let raw: Vec<&str> = vault.items.iter().map(|item| item.name.as_str()).collect();
    let mut raw_sorted = raw.clone();
    raw_sorted.sort_unstable();
    assert_ne!(raw_sorted, raw, "fixture must distinguish raw from folded");

    let ids = |sort| -> Vec<&str> {
        vault
            .view(&Filter::All, "", sort)
            .iter()
            .map(|item| item.id.as_str())
            .collect()
    };
    // All four items are logins and share one revision, so both keys reduce
    // to the same folded-name + id tiebreak.
    let expected = vec!["id-2", "id-3", "id-4", "id-1"];
    assert_eq!(ids(SortKey::Kind), expected, "{:?}", raw_sorted);
    assert_eq!(ids(SortKey::RecentlyModified), expected, "{:?}", raw_sorted);
}

#[test]
fn name_sort_uses_the_same_nfkd_key_as_search() {
    let mut vault = Vault::new();
    // Full-width "A" and a decomposed "A" must sort like plain "A".
    vault.items.push(VaultItem::new(
        "a-full",
        "Ａ",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    ));
    vault.items.push(VaultItem::new(
        "a-decomposed",
        "A\u{0301}",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    ));
    vault.items.push(VaultItem::new(
        "b-plain",
        "B",
        ItemData::SecureNote {
            text: String::new().into(),
        },
    ));

    let sorted = vault.view(&Filter::All, "", SortKey::NameAsc);
    let ids: Vec<&str> = sorted.iter().map(|item| item.id.as_str()).collect();
    assert_eq!(ids, vec!["a-full", "a-decomposed", "b-plain"]);
}

#[test]
fn duplicate_names_ignore_surrounding_whitespace_differences() {
    // `duplicate_names` uses the shared `comparison_key(&item.name)`, which
    // trims leading/trailing whitespace itself (model.rs:92-103), so padding a
    // name with ASCII or Unicode whitespace must not split it into a separate
    // group -- sort and page order fold the same key.
    let mut vault = Vault::new();
    vault
        .items
        .push(login("1", "  GitHub  ", "u", "p", "https://a.example"));
    vault
        .items
        .push(login("2", "GitHub", "u", "p", "https://b.example"));
    vault.items.push(login(
        "3",
        "\u{3000}github\u{3000}",
        "u",
        "p",
        "https://c.example",
    ));

    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].0, "github");
    assert_eq!(
        groups[0].1,
        vec!["1".to_string(), "2".to_string(), "3".to_string()]
    );
}

#[test]
fn padded_names_share_one_key_in_duplicates_sort_and_page_order() {
    // The trim now lives in `comparison_key` (model.rs:86), the single key
    // shared by duplicate detection, `view` sorting and `matches_page`
    // ordering. Previously only `duplicate_names` trimmed, so those paths
    // disagreed about a padded name's key ("github" vs " github ").
    assert_eq!(comparison_key("  GitHub  "), comparison_key("GitHub"));
    assert_eq!(
        comparison_key("\u{3000}github\u{3000}"),
        comparison_key("GitHub")
    );

    let page = "https://example.com/settings";
    let mut padded = Vault::new();
    padded
        .items
        .push(login("padded", "  GitHub  ", "u", "p", page));
    padded.items.push(login("bare", "GitHub", "u", "p", page));

    // Duplicate detection groups them under the trimmed key.
    let groups = padded.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].0, "github");
    assert_eq!(groups[0].1, vec!["padded".to_string(), "bare".to_string()]);

    // A completely bare vault must order identically: equal keys fall back to
    // the id tiebreak, not to the surrounding whitespace.
    let mut bare = Vault::new();
    bare.items.push(login("padded", "GitHub", "u", "p", page));
    bare.items.push(login("bare", "GitHub", "u", "p", page));

    let padded_sort: Vec<&str> = padded
        .view(&Filter::All, "", SortKey::NameAsc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    let bare_sort: Vec<&str> = bare
        .view(&Filter::All, "", SortKey::NameAsc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(padded_sort, vec!["bare", "padded"]);
    assert_eq!(padded_sort, bare_sort);

    let opts = openwarden::MatchOptions::default();
    let padded_page: Vec<&str> = padded
        .matches_page(page, &opts)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    let bare_page: Vec<&str> = bare
        .matches_page(page, &opts)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(padded_page, vec!["bare", "padded"]);
    assert_eq!(padded_page, bare_page);
}

#[test]
fn upsert_replaces_only_the_first_duplicate_id_but_remove_deletes_them_all() {
    // model.rs:1032-1058: `upsert` uses `iter_mut().find(...)`, while `remove`
    // uses `retain(...)`. Pre-existing duplicate ids (possible when a caller
    // pushes directly into `items`) therefore behave asymmetrically.
    let mut vault = Vault::new();
    let first = login("dup", "First", "u", "p1", "https://one.example");
    let mut second = login("dup", "Second", "u", "p2", "https://two.example");
    second.revision_date = 7;
    vault.items.push(first);
    vault.items.push(second);
    assert_eq!(vault.len(), 2);
    assert_eq!(vault.item("dup").unwrap().name, "First");

    let mut replacement = login("dup", "Replacement", "u", "p3", "https://three.example");
    replacement.revision_date = 9;
    vault.upsert(replacement);
    assert_eq!(
        vault.len(),
        2,
        "upsert must not collapse existing duplicates"
    );
    assert_eq!(vault.item("dup").unwrap().name, "Replacement");
    let names: Vec<&str> = vault.items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, vec!["Replacement", "Second"]);
    assert_eq!(vault.items[0].revision_date, 9);
    assert_eq!(
        vault.items[1].revision_date, 7,
        "the second row is untouched"
    );

    // A zero revision on the replacement still keeps the first row's revision,
    // and the duplicate row is still present afterwards.
    let mut metadata_only = login("dup", "Metadata", "u", "p4", "https://four.example");
    metadata_only.revision_date = UNKNOWN_REVISION;
    vault.upsert(metadata_only);
    assert_eq!(vault.items[0].revision_date, 9);
    assert_eq!(vault.len(), 2);

    // `remove` is id-based and removes every matching row in one call.
    assert!(vault.remove("dup"));
    assert!(vault.items.is_empty());
    assert!(vault.item("dup").is_none());
    assert!(!vault.remove("dup"), "a second removal reports no match");
}

#[test]
fn mark_only_names_are_blank_for_duplicate_detection() {
    // Mn (combining acute / Greek ypogegrammeni) and Me (enclosing circle)
    // have no standalone glyph: with no base character they are decoration,
    // not a name. They must be skipped like Cf-only and blank names.
    let mut vault = Vault::new();
    vault
        .items
        .push(login("mark-1", "\u{0301}", "u", "p", "https://a.example"));
    vault.items.push(login(
        "mark-2",
        "\u{0345}\u{0301}",
        "u",
        "p",
        "https://b.example",
    ));
    vault
        .items
        .push(login("mark-3", "\u{20dd}", "u", "p", "https://c.example"));
    vault
        .items
        .push(login("blank", "  ", "u", "p", "https://d.example"));
    // A mark after a real base letter stays significant: NFC/NFD spellings of
    // the same name still form one duplicate group.
    vault
        .items
        .push(login("real-1", "Caf\u{e9}", "u", "p", "https://e.example"));
    vault.items.push(login(
        "real-2",
        "Cafe\u{301}",
        "u",
        "p",
        "https://f.example",
    ));

    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].0, "cafe\u{301}");
    assert_eq!(
        groups[0].1,
        vec!["real-1".to_string(), "real-2".to_string()]
    );
    for id in ["mark-1", "mark-2", "mark-3", "blank"] {
        assert!(
            !groups
                .iter()
                .any(|(_, ids)| ids.iter().any(|entry| entry == id)),
            "{id} must not be a duplicate: {groups:?}"
        );
    }
}

#[test]
fn mc_only_names_are_blank_for_duplicate_detection() {
    // Mc (spacing combining mark) is part of General_Category=Mark alongside
    // Mn/Me, so a name made only of Mc code points has no standalone glyph
    // either. `duplicate_names` uses `is_mark` (model.rs:31-33, 1156-1177)
    // and must skip these names instead of grouping them with each other.
    let mut vault = Vault::new();
    // U+0903 DEVANAGARI SIGN VISARGA and U+093E DEVANAGARI VOWEL SIGN AA are
    // both Mc; trim() leaves them intact, so only the mark rule can skip them.
    vault
        .items
        .push(login("mc-1", "\u{0903}", "u", "p", "https://a.example"));
    vault.items.push(login(
        "mc-2",
        "\u{093e}\u{0903}",
        "u",
        "p",
        "https://b.example",
    ));
    // Control: a real duplicate pair must still be reported, so the test
    // cannot pass simply because every group was suppressed.
    vault
        .items
        .push(login("name-1", "alpha", "u", "p", "https://c.example"));
    vault
        .items
        .push(login("name-2", "ALPHA", "u", "p", "https://d.example"));

    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].0, "alpha");
    assert_eq!(
        groups[0].1,
        vec!["name-1".to_string(), "name-2".to_string()]
    );
    for id in ["mc-1", "mc-2"] {
        assert!(
            !groups
                .iter()
                .any(|(_, ids)| ids.iter().any(|entry| entry == id)),
            "{id} must not be a duplicate: {groups:?}"
        );
    }

    // A mark after an ordinary base letter stays significant: two such names
    // are still a duplicate group.
    let mut with_base = Vault::new();
    with_base.items.push(login(
        "1",
        "\u{0915}\u{0903}",
        "u",
        "p",
        "https://e.example",
    ));
    with_base.items.push(login(
        "2",
        "\u{0915}\u{0903}",
        "u",
        "p",
        "https://f.example",
    ));
    let based = with_base.duplicate_names();
    assert_eq!(based.len(), 1, "{based:?}");
    assert_eq!(based[0].1, vec!["1".to_string(), "2".to_string()]);
}

#[test]
fn comparison_key_drops_format_characters_for_search_and_duplicates() {
    // Unicode Cf code points render nothing, so a name containing one must
    // compare equal to the plain spelling on every path that shares
    // `comparison_key` (model.rs:46-96). Leaving the invisible code point in
    // the key made a plain search query miss an otherwise identical name.
    for invisible in ['\u{200b}', '\u{2060}', '\u{feff}', '\u{ad}'] {
        let with_cf = format!("Git{invisible}Hub");
        assert_eq!(
            comparison_key(&with_cf),
            comparison_key("GitHub"),
            "U+{:04X} was not dropped",
            invisible as u32
        );
        assert!(!comparison_key(&with_cf).contains(invisible));
    }
    assert_eq!(comparison_key("\u{200b}"), "");
    // Idempotence still holds after the drop.
    let key = comparison_key("Git\u{200b}Hub");
    assert_eq!(comparison_key(&key), key);

    let mut vault = Vault::new();
    vault
        .items
        .push(login("1", "Git\u{200b}Hub", "u", "p", "https://a.example"));
    // A plain query must find the item whose stored name carries a Cf char.
    assert_eq!(
        vault.view(&Filter::All, "github", SortKey::NameAsc).len(),
        1
    );
    // And a query carrying Cf must find the plain name.
    let mut plain = Vault::new();
    plain
        .items
        .push(login("2", "GitHub", "u", "p", "https://b.example"));
    assert_eq!(
        plain
            .view(&Filter::All, "Git\u{200b}Hub", SortKey::NameAsc)
            .len(),
        1
    );

    // Duplicate detection groups both spellings under the plain key.
    vault
        .items
        .push(login("3", "GitHub", "u", "p", "https://c.example"));
    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].0, "github");
    assert_eq!(groups[0].1, vec!["1".to_string(), "3".to_string()]);
}

#[test]
fn cf_free_key_is_shared_by_search_duplicates_and_sort() {
    let cf_name = "Git\u{200b}Hub";
    let plain_name = "GitHub";
    assert_eq!(comparison_key(cf_name), comparison_key(plain_name));
    assert_eq!(comparison_key(cf_name), "github");
    assert!(!super::credential_is_blank(cf_name));

    let mut vault = Vault::new();
    // Insert the plain spelling first: sorting must follow the folded key and
    // its id tiebreak, not insertion order.
    vault
        .items
        .push(login("b", plain_name, "u", "p", "https://b.example"));
    vault
        .items
        .push(login("a", cf_name, "u", "p", "https://a.example"));

    // Search and the public matcher use the same Cf-free key.
    for query in ["github", "Git\u{200b}Hub", "GIT\u{2060}HUB"] {
        assert_eq!(
            vault.view(&Filter::All, query, SortKey::NameAsc).len(),
            2,
            "{query:?}"
        );
        for item in &vault.items {
            assert!(item.matches_query(query), "{query:?}");
        }
    }

    // Duplicate detection groups both spellings under that key.
    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].0, "github");
    assert_eq!(groups[0].1, vec!["b".to_string(), "a".to_string()]);

    // Sorting reuses the same key: the names tie, so the id decides; the
    // descending order reverses only that tie.
    let asc: Vec<&str> = vault
        .view(&Filter::All, "", SortKey::NameAsc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(asc, vec!["a", "b"]);
    let desc: Vec<&str> = vault
        .view(&Filter::All, "", SortKey::NameDesc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(desc, vec!["b", "a"]);
}

#[test]
fn control_only_names_and_needles_share_the_search_and_duplicate_rules() {
    // `credential_is_blank` (model.rs:110-114) includes `Cc`. The earlier Cf-only
    // suites cover search and duplicates separately; this test drives the
    // combined path with Cc-only values so the two consumers cannot drift.
    let controls = ["\u{0}", "\u{1}\u{1f}", "\u{7f}", "\u{80}", "\u{9f}"];

    let mut vault = Vault::new();
    for (index, value) in controls.iter().enumerate() {
        vault.items.push(login(
            &format!("cc-{index}"),
            value,
            "u",
            "p",
            "https://example.com",
        ));
        // Cc mixed with Cf and whitespace is invisible on the same rule.
        vault.items.push(login(
            &format!("cc-mixed-{index}"),
            &format!(" \u{200b}{value}\t"),
            "u",
            "p",
            "https://example.com",
        ));
    }
    // A real duplicate pair must still be reported in the same vault, so an
    // empty group list would not pass for the wrong reason.
    vault
        .items
        .push(login("visible-1", "Alpha", "u", "p", "https://a.example"));
    vault
        .items
        .push(login("visible-2", "alpha", "u", "p", "https://b.example"));

    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].0, "alpha");
    assert_eq!(
        groups[0].1,
        vec!["visible-1".to_string(), "visible-2".to_string()]
    );

    // Every Cc-only value is invisible to search on both public entry points.
    let item = &vault.items[0];
    for value in controls {
        assert!(!item.matches_query(value), "Cc needle matched: {value:?}");
        assert!(
            vault.view(&Filter::All, value, SortKey::NameAsc).is_empty(),
            "Cc query showed items: {value:?}"
        );
        let mixed = format!(" \u{200b}{value}\t");
        assert!(
            !item.matches_query(&mixed),
            "mixed needle matched: {mixed:?}"
        );
        assert!(
            vault
                .view(&Filter::All, &mixed, SortKey::NameAsc)
                .is_empty(),
            "mixed query showed items: {mixed:?}"
        );
    }
    // Blank queries keep the long-standing "show all" behaviour.
    assert_eq!(
        vault.view(&Filter::All, "", SortKey::NameAsc).len(),
        vault.items.len()
    );
}

#[test]
fn mark_only_names_with_internal_whitespace_are_not_duplicates() {
    // Combining marks (Mn/Mc/Me) have no standalone glyph, and whitespace
    // between them renders nothing either. `duplicate_names` must skip such
    // rows just like a contiguous mark-only name (model.rs:1145-1180). A real
    // duplicate pair in the same vault proves the rule is not simply dropping
    // every group.
    let mut vault = Vault::new();
    for (id, name) in [
        ("m-space", "\u{0301} \u{0302}"),
        ("m-tab", "\u{0301}\t\u{0302}"),
        ("m-newline", "\u{0301}\n\u{0302}"),
        ("m-padded", " \u{0301} \u{0302} "),
        ("m-with-cf", "\u{0301}\u{200b} \u{0302}"),
    ] {
        vault
            .items
            .push(login(id, name, "u", "p", "https://example.com"));
    }
    vault
        .items
        .push(login("real-1", "Alpha", "u", "p", "https://a.example"));
    vault
        .items
        .push(login("real-2", "alpha", "u", "p", "https://b.example"));

    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].0, "alpha");
    assert_eq!(
        groups[0].1,
        vec!["real-1".to_string(), "real-2".to_string()]
    );
}

#[test]
fn mark_only_queries_match_nothing_under_the_duplicate_name_rule() {
    // `duplicate_names` skips mark-only names because bare marks have no
    // visible identity. Queries now share that rule: a mark-only needle is not
    // blank, so it must match no item instead of falling through to a
    // substring match against decomposed accents or to the blank-query path.
    let mut vault = Vault::new();
    vault
        .items
        .push(login("1", "Caf\u{e9}", "u", "p", "https://a.example"));
    vault
        .items
        .push(login("2", "GitHub", "u", "p", "https://b.example"));
    // Two mark-only names must not form a duplicate group either.
    vault
        .items
        .push(login("m-1", "\u{0301}", "u", "p", "https://c.example"));
    vault.items.push(login(
        "m-2",
        " \u{0301}\u{0302} ",
        "u",
        "p",
        "https://d.example",
    ));

    for query in [
        "\u{0301}",           // a single combining acute accent
        " \u{0301}\u{0302} ", // marks with internal whitespace
        "\u{0345}",           // combining Greek ypogegrammeni
    ] {
        assert!(has_no_visible_identity(query), "{query:?}");
        for item in &vault.items {
            assert!(
                !item.matches_query(query),
                "needle {query:?} hit item {}",
                item.id
            );
        }
        assert!(
            vault.view(&Filter::All, query, SortKey::NameAsc).is_empty(),
            "needle {query:?} must not widen the view"
        );
    }

    // Controls: blank needles still keep every item visible, a real query
    // still narrows the result, and the shared rule keeps its boundary.
    assert_eq!(vault.view(&Filter::All, "", SortKey::NameAsc).len(), 4);
    assert_eq!(vault.view(&Filter::All, "   ", SortKey::NameAsc).len(), 4);
    assert_eq!(
        vault
            .view(&Filter::All, "cafe\u{301}", SortKey::NameAsc)
            .len(),
        1
    );
    assert!(has_no_visible_identity("\u{0301}\u{200b}"));
    assert!(!has_no_visible_identity("Caf\u{e9}"));
    assert!(vault.duplicate_names().is_empty());
}

// --- R2-CORE-121: stable ordering on Equal and empty SSH blob rejection ---

#[test]
fn compare_equal_keeps_the_original_row_order() {
    // Two raw rows that `compare` ranks as Equal on every sort key must keep
    // their insertion order through `Vault::view`'s stable `sort_by`
    // (model.rs:1098, 1215-1225). They differ only in fields `compare` never
    // inspects, so the notes reveal which row came first.
    let mut first = login("dup", "Same", "u", "p", "https://first.example");
    first.revision_date = 100;
    first.notes = Zeroizing::new("FIRST".to_string());
    let mut second = login("dup", "Same", "u", "p", "https://second.example");
    second.revision_date = 100;
    second.favorite = true;
    second.notes = Zeroizing::new("SECOND".to_string());

    let keys = [
        SortKey::NameAsc,
        SortKey::NameDesc,
        SortKey::RecentlyModified,
        SortKey::Kind,
    ];
    for sort in keys {
        assert_eq!(
            super::compare(&first, &second, sort),
            std::cmp::Ordering::Equal,
            "{sort:?}"
        );
    }

    let vault = Vault {
        items: vec![first, second],
        folders: Vec::new(),
    };
    for sort in keys {
        let order: Vec<&str> = vault
            .view(&Filter::All, "", sort)
            .iter()
            .map(|item| item.notes.as_str())
            .collect();
        assert_eq!(order, vec!["FIRST", "SECOND"], "{sort:?}");
    }
}

// --- R2-CORE-146: non-blank query through every sort except the default ---

#[test]
fn non_blank_query_sorts_by_name_desc_recently_modified_and_kind() {
    // The existing sorting guards use a blank query. Here the non-blank query
    // matches every item through a shared, searchable note, so each sort must
    // order the matched subset differently (model.rs:1080-1106, 1221-1231).
    // A stub that ignored `sort` cannot satisfy all four expectations at once.
    let with_marker = |mut value: VaultItem, revision: i64| {
        value.notes = Zeroizing::new("SHARED-marker".into());
        value.revision_date = revision;
        value
    };
    let vault = Vault {
        items: vec![
            with_marker(login("l-z", "Zulu", "u", "p", "https://z.example"), 100),
            with_marker(login("l-a", "Alpha", "u", "p", "https://a.example"), 300),
            with_marker(
                VaultItem::new("c-m", "Mike", ItemData::Card(CardData::default())),
                200,
            ),
            with_marker(
                VaultItem::new("n-b", "Bravo", ItemData::SecureNote { text: "x".into() }),
                400,
            ),
        ],
        folders: Vec::new(),
    };

    let ids = |sort| -> Vec<&str> {
        vault
            .view(&Filter::All, "SHARED", sort)
            .iter()
            .map(|item| item.id.as_str())
            .collect()
    };
    assert_eq!(ids(SortKey::NameAsc), vec!["l-a", "n-b", "c-m", "l-z"]);
    assert_eq!(ids(SortKey::NameDesc), vec!["l-z", "c-m", "n-b", "l-a"]);
    assert_eq!(
        ids(SortKey::RecentlyModified),
        vec!["n-b", "l-a", "c-m", "l-z"]
    );
    // Login (wire 1), SecureNote (2), Card (3); same-kind ties by name.
    assert_eq!(ids(SortKey::Kind), vec!["l-a", "l-z", "n-b", "c-m"]);
}

#[test]
fn leading_mark_names_still_fold_case_for_duplicate_detection() {
    // 先頭 mark の位置は区別しつつ、同じ位置の名前どうしは従来どおり
    // 大文字小文字を折って重複グループになる (model.rs:96-110, 1195-1218)。
    let mut vault = Vault::new();
    vault
        .items
        .push(login("upper", "\u{301}Cafe", "u", "p", "https://a.example"));
    vault
        .items
        .push(login("lower", "\u{301}cafe", "u", "p", "https://b.example"));
    // mark が末尾にある綴りは別のキーなのでグループに入らない。
    vault.items.push(login(
        "trailing",
        "Cafe\u{301}",
        "u",
        "p",
        "https://c.example",
    ));

    let groups = vault.duplicate_names();
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_eq!(groups[0].0, "\u{301}cafe");
    assert_eq!(groups[0].1, vec!["upper".to_string(), "lower".to_string()]);
}
