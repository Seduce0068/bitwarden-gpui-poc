use super::*;

#[test]
fn vault_is_empty_depends_only_on_items() {
    // `Vault::is_empty` (model.rs:922-924) delegates to the item list: folders
    // alone do not make a vault non-empty, and removal restores emptiness.
    let mut vault = Vault::new();
    assert!(vault.is_empty());
    assert_eq!(vault.len(), 0);

    vault.folders.push(Folder {
        id: "f1".into(),
        name: "仕事".into(),
    });
    assert!(vault.is_empty(), "folders are not items");

    vault
        .items
        .push(login("1", "Item", "u", "p", "https://example.com"));
    assert!(!vault.is_empty());
    assert_eq!(vault.len(), 1);

    assert!(vault.remove("1"));
    assert!(vault.is_empty());
}

#[test]
fn recently_modified_breaks_equal_revision_ties_by_name_then_id() {
    // `compare` orders `RecentlyModified` by revision descending, then reuses
    // the un-reversed `name + id` ordering (model.rs:1215-1225). With equal
    // revisions the folded name must win first and the id must break an
    // exactly equal name, regardless of insertion order.
    let mut vault = Vault::new();
    let mut z_alpha = login("z-id", "Alpha", "u", "p", "https://z.example");
    z_alpha.revision_date = 100;
    let mut a_beta = login("a-id", "Beta", "u", "p", "https://a.example");
    a_beta.revision_date = 100;
    let mut m_alpha = login("m-id", "Alpha", "u", "p", "https://m.example");
    m_alpha.revision_date = 100;
    let mut newest = login("n-id", "Zulu", "u", "p", "https://n.example");
    newest.revision_date = 200;
    // Deliberately out of sort order.
    vault.items = vec![z_alpha, a_beta, m_alpha, newest];

    let ids: Vec<&str> = vault
        .view(&Filter::All, "", SortKey::RecentlyModified)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    // The newer revision wins even though its name sorts last; among the
    // three tied items "Alpha" precedes "Beta", and the two "Alpha" rows
    // fall back to ascending ids ("m-id" < "z-id").
    assert_eq!(ids, vec!["n-id", "m-id", "z-id", "a-id"]);
}

#[test]
fn page_matching_uses_bitwarden_rules() {
    let vault = sample();
    let opts = openwarden::MatchOptions::default();
    let hits = vault.matches_page("https://github.com/settings", &opts);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, "1");
    // A lookalike domain must not match.
    assert!(vault
        .matches_page("https://github.com.evil.net/", &opts)
        .is_empty());
    // http page vs https login, strict scheme: no match.
    assert!(vault.matches_page("http://github.com/", &opts).is_empty());
}

#[test]
fn default_domain_match_covers_subdomains_but_not_lookalikes() {
    // A `LoginUri` without an explicit match type uses
    // `MatchOptions::default_match` (Domain), as in Bitwarden. A login stored
    // for a registrable domain is therefore offered on its subdomains too.
    let uri = LoginUri::new("https://example.com/login");
    assert_eq!(
        uri.match_enum(),
        None,
        "precondition: no explicit match type"
    );
    let opts = openwarden::MatchOptions::default();
    assert_eq!(opts.default_match, openwarden::UriMatch::Domain);

    assert!(uri.matches("https://www.example.com/dashboard", &opts));
    assert!(uri.matches("https://a.b.example.com/other", &opts));
    // The default strict_scheme still refuses an https login on an http page.
    assert!(!uri.matches("http://www.example.com/", &opts));
    // Neither a lookalike nor a sibling registrable domain shares the base.
    assert!(!uri.matches("https://example.com.evil.net/", &opts));
    assert!(!uri.matches("https://notexample.com/", &opts));

    // Both `matches_page` entry points reach the same default-domain rule.
    let item = VaultItem::new(
        "default-domain",
        "Example",
        ItemData::Login {
            username: "u".into(),
            password: Zeroizing::new("p".into()),
            totp: Zeroizing::new(String::new()),
            uris: vec![LoginUri::new("https://example.com/login")],
        },
    );
    assert!(item.matches_page("https://sub.example.com/dashboard", &opts));
    let vault = Vault {
        items: vec![item],
        folders: Vec::new(),
    };
    let hits = vault.matches_page("https://sub.example.com/dashboard", &opts);
    assert_eq!(hits.len(), 1, "an item must not be duplicated per URI");
    assert_eq!(hits[0].id, "default-domain");
    assert!(vault
        .matches_page("https://sub.example.com.evil.net/", &opts)
        .is_empty());
}

#[test]
fn login_only_accessors_return_none_or_empty_for_non_login_items() {
    // The `_ =>` arms of `login`/`password`/`totp_secret`/`uris`
    // (model.rs:708-742) must not panic or fall through for other kinds.
    let items = [
        VaultItem::new(
            "n",
            "note",
            ItemData::SecureNote {
                text: "text".into(),
            },
        ),
        VaultItem::new("c", "card", ItemData::Card(CardData::default())),
        VaultItem::new("i", "identity", ItemData::Identity(IdentityData::default())),
        VaultItem::new("s", "ssh", ItemData::SshKey(SshKeyData::default())),
    ];
    for item in &items {
        assert!(item.login().is_none(), "{}", item.id);
        assert_eq!(item.password(), None, "{}", item.id);
        assert_eq!(item.totp_secret(), None, "{}", item.id);
        assert!(item.uris().is_empty(), "{}", item.id);
        assert!(!item.matches_page("https://example.com", &openwarden::MatchOptions::default()));
    }
}

#[test]
fn card_numbers_are_only_searchable_by_last_four() {
    let mut vault = Vault::new();
    vault.items.push(VaultItem::new(
        "c",
        "Visa",
        ItemData::Card(CardData {
            number: "4111 1111 1111 1234".into(),
            ..CardData::default()
        }),
    ));
    assert_eq!(vault.view(&Filter::All, "1234", SortKey::NameAsc).len(), 1);
    assert_eq!(
        vault
            .view(&Filter::All, "4111 1111", SortKey::NameAsc)
            .len(),
        0
    );
}

#[test]
fn upsert_replaces_but_keeps_the_previous_revision() {
    let mut vault = sample();
    let mut edited = login(
        "1",
        "GitHub (work)",
        "alice",
        "newpass",
        "https://github.com",
    );
    edited.revision_date = 0;
    vault.upsert(edited);
    assert_eq!(vault.len(), 3);
    let stored = vault.item("1").unwrap();
    assert_eq!(stored.name, "GitHub (work)");
    assert_eq!(stored.revision_date, 100);
    assert!(stored.folder_id.is_none(), "upsert replaces the whole item");

    let mut fresh = login("9", "New", "bob", "pw", "https://new.example");
    fresh.revision_date = 42;
    vault.upsert(fresh);
    assert_eq!(vault.len(), 4);
    assert_eq!(vault.item("9").unwrap().revision_date, 42);
}

#[test]
fn search_absorbs_unicode_form_differences() {
    let mut vault = Vault::new();
    vault
        .items
        .push(login("1", "Caf\u{e9}", "user", "pw", "https://a.example"));
    // An NFD query must find an NFC name.
    assert_eq!(
        vault
            .view(&Filter::All, "cafe\u{301}", SortKey::NameAsc)
            .len(),
        1
    );
    // The NFC query must find the same item.
    assert_eq!(
        vault
            .view(&Filter::All, "caf\u{e9}", SortKey::NameAsc)
            .len(),
        1
    );

    vault
        .items
        .push(login("2", "GitHub", "user", "pw", "https://b.example"));
    // A full-width query must find the ASCII name.
    assert_eq!(
        vault
            .view(
                &Filter::All,
                "\u{ff47}\u{ff49}\u{ff54}\u{ff48}\u{ff55}\u{ff42}",
                SortKey::NameAsc,
            )
            .len(),
        1
    );
}

#[test]
fn matches_query_normalizes_a_raw_needle() {
    let item = login("1", "Café", "user", "pw", "https://example.com");
    assert!(item.matches_query("café"));
    // NFD spelling plus upper case, without going through Vault::view().
    assert!(item.matches_query("CAFE\u{301}"));
    assert!(!item.matches_query("tea"));
}

#[test]
fn match_type_numbers_map_to_the_enum() {
    let uri = LoginUri {
        uri: "https://example.com".into(),
        match_type: Some(4),
    };
    assert_eq!(
        uri.match_enum(),
        Some(openwarden::UriMatch::RegularExpression)
    );
    let bad = LoginUri {
        uri: "x".into(),
        match_type: Some(9),
    };
    assert_eq!(bad.match_enum(), None);
    // An unknown match_type falls back to Domain, and "x" parses as
    // "http://x/", whose base domain "x" differs from "example.com", so
    // the page must not match.
    assert!(!bad.matches("https://example.com/", &openwarden::MatchOptions::default()));
}

#[test]
fn kind_counts_covers_every_kind() {
    let vault = sample();
    let counts = vault.kind_counts();
    assert_eq!(counts.len(), 5);
    assert_eq!(counts[0], (ItemKind::Login, 2));
    assert_eq!(counts[1], (ItemKind::SecureNote, 1));
    // Card and Identity occupy fixed slots in the returned vector even when
    // the vault has none (model.rs:954-969).
    assert_eq!(counts[2], (ItemKind::Card, 0));
    assert_eq!(counts[3], (ItemKind::Identity, 0));
    assert_eq!(counts[4], (ItemKind::SshKey, 0));
}

#[test]
fn kind_counts_counts_card_and_identity_items() {
    // Non-zero Card/Identity counts must come from the item's `kind()`, not
    // from its name or data layout. Add a second card and an item of another
    // kind to prove each bucket counts independently.
    let mut vault = mixed_kinds();
    vault.items.push(VaultItem::new(
        "c2",
        "Second card",
        ItemData::Card(CardData::default()),
    ));
    vault.items.push(VaultItem::new(
        "s",
        "SSH key",
        ItemData::SshKey(SshKeyData::default()),
    ));

    let counts = vault.kind_counts();
    assert_eq!(counts.len(), 5);
    assert_eq!(counts[0], (ItemKind::Login, 1));
    assert_eq!(counts[1], (ItemKind::SecureNote, 0));
    assert_eq!(counts[2], (ItemKind::Card, 2), "both Card items counted");
    assert_eq!(counts[3], (ItemKind::Identity, 1));
    assert_eq!(counts[4], (ItemKind::SshKey, 1));
    assert_eq!(
        counts.iter().map(|&(_, count)| count).sum::<usize>(),
        vault.items.len()
    );

    // Removing the identity drops only its bucket.
    assert!(vault.remove("i"));
    let counts = vault.kind_counts();
    assert_eq!(counts[3], (ItemKind::Identity, 0));
    assert_eq!(counts[2], (ItemKind::Card, 2));
}

#[test]
fn notes_are_searchable_even_for_non_login_items() {
    // `haystacks` always includes `notes` (model.rs:754-759), so a free-form
    // note is findable regardless of the item's kind, including text that is
    // absent from the name and kind-specific fields.
    let mut item = VaultItem::new(
        "n-1",
        "Unrelated title",
        ItemData::SecureNote {
            text: "different body".into(),
        },
    );
    item.notes = Zeroizing::new("recovery-code-7X".to_string());
    assert!(item.matches_query("recovery-code"));
    assert!(item.matches_query("7X"));
    assert!(!item.matches_query("not-in-this-item"));

    // NFKD/case normalization applies to notes just like other fields.
    assert!(item.matches_query("RECOVERY-CODE"));
}

#[test]
fn upsert_honors_an_explicit_revision_but_preserves_zero() {
    let mut vault = Vault::new();
    let mut original = VaultItem::new(
        "u-1",
        "Original",
        ItemData::SecureNote { text: "old".into() },
    );
    original.revision_date = 1_700_000_000;
    vault.upsert(original.clone());

    let mut explicit = original.clone();
    explicit.name = "Renewed".into();
    explicit.revision_date = 1_800_000_000;
    vault.upsert(explicit);
    assert_eq!(vault.item("u-1").unwrap().name, "Renewed");
    assert_eq!(
        vault.item("u-1").unwrap().revision_date,
        1_800_000_000,
        "an explicit revision overwrites the stored one"
    );

    // A caller that leaves the revision at UNKNOWN_REVISION keeps the old one.
    let mut implicit = original.clone();
    implicit.name = "Metadata only".into();
    implicit.revision_date = UNKNOWN_REVISION;
    vault.upsert(implicit);
    assert_eq!(vault.item("u-1").unwrap().name, "Metadata only");
    assert_eq!(
        vault.item("u-1").unwrap().revision_date,
        1_800_000_000,
        "zero revision must not rewind an explicit one"
    );

    // An explicit revision is honoured in the decreasing direction too:
    // `upsert` replaces the row, it does not enforce a monotonic revision
    // clock. Only the UNKNOWN_REVISION sentinel preserves the old value.
    let mut older = original.clone();
    older.name = "Older".into();
    older.revision_date = 1_600_000_000;
    vault.upsert(older);
    assert_eq!(vault.item("u-1").unwrap().name, "Older");
    assert_eq!(
        vault.item("u-1").unwrap().revision_date,
        1_600_000_000,
        "an explicit decreasing revision overwrites the stored one"
    );
}

#[test]
fn page_matching_ties_use_the_folded_name_key_then_the_id() {
    // `matches_page` shares the `compare` tiebreak (model.rs:1109-1129,1221-1231):
    // folded names order first, and identical folded names fall back to the id
    // so the result never depends on insertion order.
    //
    // "B" and "b\u{200b}" fold to the same key (lowercasing + dropping Cf), so
    // only their ids can break the tie. Raw UTF-8 bytes order them the other
    // way ('B' = 0x42 < 'b' = 0x62), so replacing the folded comparison with
    // `a.name.cmp(&b.name)` flips `a-cf` and `b-upper` and fails this test.
    let page = "https://example.com/shared";
    let mut vault = Vault::new();
    let mut upper = login("b-upper", "B", "u", "p", page);
    upper.favorite = true;
    upper.revision_date = 10;
    let mut cf = login("a-cf", "b\u{200b}", "u", "p", page);
    cf.favorite = true;
    cf.revision_date = 10;
    let mut alpha = login("z-alpha", "Apple", "u", "p", page);
    alpha.favorite = true;
    alpha.revision_date = 10;
    // Guard the premise: the raw UTF-8 order of the two tied names disagrees
    // with the folded order asserted below, so the test really is a guard.
    assert!(upper.name < cf.name, "raw names must order differently");
    vault.items = vec![upper, cf, alpha];

    let opts = openwarden::MatchOptions::default();
    let ids: Vec<&str> = vault
        .matches_page(page, &opts)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(ids, vec!["z-alpha", "a-cf", "b-upper"]);
    assert_eq!(comparison_key("B"), comparison_key("b\u{200b}"));
}

#[test]
fn search_haystacks_cover_kind_specific_fields() {
    let note = VaultItem::new(
        "n",
        "note-title",
        ItemData::SecureNote {
            text: "needle-note".into(),
        },
    );
    assert!(note.matches_query("needle-note"));

    let card = VaultItem::new(
        "c",
        "card-title",
        ItemData::Card(CardData {
            cardholder_name: "Card Holder".into(),
            brand: "Visa".into(),
            number: "1234 5678 9012 3456".into(),
            exp_month: "01".into(),
            exp_year: "30".into(),
            code: "123".into(),
        }),
    );
    assert!(card.matches_query("card holder"));
    assert!(card.matches_query("3456"));
    assert!(
        !card.matches_query("9012"),
        "the full PAN must not be searchable"
    );

    let identity = VaultItem::new(
        "i",
        "id-title",
        ItemData::Identity(IdentityData {
            first_name: "Ada".into(),
            last_name: "Lovelace".into(),
            email: "ada@example.com".into(),
            phone: "090-1234".into(),
            address: "42 Maple Avenue".into(),
            company: "Analytical".into(),
        }),
    );
    assert!(identity.matches_query("lovelace"));
    assert!(identity.matches_query("analytical"));
    // The address is a searchable identity field too (model.rs:779-790), but
    // it stays redacted in Debug (see `debug_masks_identity_and_uri_details`).
    assert!(identity.matches_query("maple avenue"));
    assert!(identity.matches_query("MAPLE"));

    let ssh = VaultItem::new(
        "s",
        "ssh-title",
        ItemData::SshKey(SshKeyData {
            public_key: "ssh-ed25519 AAAA".into(),
            private_key: String::new().into(),
            fingerprint: "SHA256:abc".into(),
        }),
    );
    assert!(ssh.matches_query("SHA256:abc"));
}

#[test]
fn view_trims_surrounding_whitespace_from_the_query() {
    let mut vault = Vault::new();
    vault
        .items
        .push(login("1", "Café", "user", "pw", "https://example.com"));

    // `Vault::view` trims the raw query before normalizing it (model.rs:973),
    // so a pasted value with stray whitespace behaves like the bare needle.
    for query in ["Café", "  Café  ", "\tCafé\n", "  CAFE\u{301}  "] {
        assert_eq!(
            vault.view(&Filter::All, query, SortKey::NameAsc).len(),
            1,
            "{query:?}"
        );
    }
    // A whitespace-only query is the empty needle: every item stays visible.
    assert_eq!(vault.view(&Filter::All, "   ", SortKey::NameAsc).len(), 1);
    assert!(vault
        .view(&Filter::All, "   tea   ", SortKey::NameAsc)
        .is_empty());
}

#[test]
fn matches_query_trims_a_padded_needle_like_view() {
    let item = login("1", "Café", "user", "pw", "https://example.com");
    // A raw caller may copy a query with padding; `view()` trims it before
    // normalization (model.rs:972-973), so the public method must do the same.
    assert!(item.matches_query("  café \t"));
    assert!(item.matches_query(" \tCAFE\u{301}\n "));
    assert!(!item.matches_query("  tea  "));

    let mut vault = Vault::new();
    vault.items.push(item);
    // The normalized needle that view() passes in must survive a second
    // normalization without regaining the trimmed whitespace.
    assert_eq!(
        vault.view(&Filter::All, "  café  ", SortKey::NameAsc).len(),
        1
    );
}

#[test]
fn empty_and_whitespace_needles_match_every_item() {
    let item = login("1", "Café", "user", "pw", "https://example.com");
    // `matches_query` trims the raw needle before folding it (model.rs:805-810).
    // An empty needle is contained in every haystack, so a public caller that
    // bypasses `Vault::view` still sees every item for blank input.
    for needle in ["", " ", "   ", "\t", "\n", "\u{3000}", " \t\u{3000}\n "] {
        assert!(item.matches_query(needle), "needle {needle:?}");
    }

    let vault = Vault {
        items: vec![item],
        folders: Vec::new(),
    };
    // `Vault::view` short-circuits on the same empty needle instead of calling
    // `matches_query`; both paths must keep every item visible (model.rs:972-982).
    for needle in ["", "   ", "\u{3000}"] {
        assert_eq!(
            vault.view(&Filter::All, needle, SortKey::NameAsc).len(),
            1,
            "needle {needle:?}"
        );
    }
    // A non-blank needle still narrows the result, so this is not a blanket
    // "always true" branch.
    assert!(vault.view(&Filter::All, "tea", SortKey::NameAsc).is_empty());
}

#[test]
fn card_haystack_needs_four_ascii_digits_and_ignores_fullwidth_digits() {
    let card_item = |number: &str| {
        VaultItem::new(
            "c",
            "Card",
            ItemData::Card(CardData {
                number: number.into(),
                ..CardData::default()
            }),
        )
    };

    // Fewer than four ASCII digits never contributes a searchable tail.
    for number in ["", "12", "1 2 3", "A1B2C3"] {
        assert!(!card_item(number).matches_query("123"), "{number:?}");
    }
    assert!(card_item("A1B2C3D4").matches_query("1234"));

    // Full-width digits are not ASCII digits: the filter skips them, so an
    // NFKD-foldable full-width PAN cannot be fished out through search.
    let wide = card_item("４１１１１１１１１１１１１２３４");
    assert!(
        !wide.matches_query("1234"),
        "a full-width PAN must not expose a searchable last four"
    );
    assert!(!wide.matches_query("４１２３"));

    // A mixed number exposes only the ASCII last four.
    let mixed = card_item("4111 ３３３３ 1234");
    assert!(mixed.matches_query("1234"));
    assert!(
        !mixed.matches_query("3333"),
        "full-width middle stays private"
    );
}

#[test]
fn item_data_rejects_an_unknown_or_missing_type_tag() {
    // `ItemData` is internally tagged with `type` (model.rs:576-578), so both
    // an unknown tag and a missing tag must be rejected instead of falling
    // back to a variant with default fields.
    for body in [
        r#"{"type":"unknown","text":"x"}"#,
        r#"{"type":"Login","username":"a","password":"p","totp":"","uris":[]}"#,
        r#"{"text":"x"}"#,
        r#"{}"#,
    ] {
        assert!(
            serde_json::from_str::<ItemData>(body).is_err(),
            "unexpectedly accepted {body}"
        );
    }
    // A known tag with the right payload still loads, so the rejection above
    // is about the tag rather than all deserialization.
    let data: ItemData = serde_json::from_str(r#"{"type":"secure_note","text":"x"}"#)
        .expect("a known tag must load");
    assert_eq!(
        serde_json::to_value(&data).unwrap()["type"],
        serde_json::json!("secure_note")
    );
}

#[test]
fn zeroizing_text_derefs_and_borrows_as_str() {
    // model.rs:231-243: `Deref<Target = str>` and `AsRef<str>` are the two
    // read paths a caller gets for free; only `Debug` is masked. Pinning them
    // keeps generic helpers that accept `AsRef<str>` working on secret fields.
    let text = ZeroizingText::new("abcあ");
    let via_deref: &str = &text;
    assert_eq!(via_deref, "abcあ");
    assert_eq!(text.chars().count(), 4, "str methods work through Deref");
    assert_eq!(text.len(), 6, "str::len is byte length, not char count");
    let via_as_ref: &str = AsRef::<str>::as_ref(&text);
    assert_eq!(via_as_ref, text.as_str());

    fn char_count<T: AsRef<str>>(value: &T) -> usize {
        value.as_ref().chars().count()
    }
    assert_eq!(char_count(&text), 4);
    assert_eq!(format!("{}", text), text.as_str());
    assert_eq!(format!("{:?}", text), "[redacted]");

    // The same contract holds for the empty default and for `From<String>`.
    let empty = ZeroizingText::default();
    assert_eq!(&*empty, "");
    assert_eq!(AsRef::<str>::as_ref(&empty), "");
    let owned = ZeroizingText::from(String::from("owned"));
    assert_eq!(&*owned, "owned");
    assert_eq!(char_count(&owned), 5);
}

#[test]
fn identity_email_phone_and_card_brand_are_in_the_search_haystack() {
    // `haystacks` (model.rs:784-795) pushes the identity email/phone and the
    // card brand verbatim. The neighbouring `search_haystacks_cover_kind_specific_fields`
    // test never named those three fields, so pin them directly here.
    let identity = VaultItem::new(
        "i-hay",
        "Id",
        ItemData::Identity(IdentityData {
            first_name: "Ada".into(),
            last_name: "Lovelace".into(),
            email: "ADA.IDENTITY@EXAMPLE.COM".into(),
            phone: "090-1234-5678".into(),
            ..IdentityData::default()
        }),
    );
    let fields: Vec<String> = identity
        .haystacks()
        .iter()
        .map(|field| field.to_string())
        .collect();
    for expected in ["ADA.IDENTITY@EXAMPLE.COM", "090-1234-5678"] {
        assert!(
            fields.iter().any(|field| field == expected),
            "missing {expected:?} from haystack: {fields:?}"
        );
    }
    // The public search path folds case, so the lower-cased email still hits.
    assert!(identity.matches_query("ada.identity@example.com"));
    assert!(identity.matches_query("1234-5678"));

    let card = VaultItem::new(
        "c-hay",
        "Card",
        ItemData::Card(CardData {
            brand: "Mastercard".into(),
            number: "4111111111111234".into(),
            ..CardData::default()
        }),
    );
    let fields: Vec<String> = card
        .haystacks()
        .iter()
        .map(|field| field.to_string())
        .collect();
    assert!(
        fields.iter().any(|field| field == "Mastercard"),
        "card brand missing from haystack: {fields:?}"
    );
    assert!(card.matches_query("mastercard"));
    // The brand is searchable without widening the PAN rule.
    assert!(card.matches_query("1234"));
    assert!(!card.matches_query("411111111111"));
}

#[test]
fn known_type_tags_with_missing_or_malformed_payloads_are_rejected() {
    // `ItemData` is internally tagged `type` (model.rs:581-611). A known tag
    // alone must not be enough: every payload field of every variant is
    // required and typed, so dropping any one or replacing it with a wrong
    // scalar must fail to load. The table below covers all five variants.
    let valid: Vec<serde_json::Value> = vec![
        serde_json::to_value(ItemData::Login {
            username: "alice".into(),
            password: Zeroizing::new("pw".into()),
            totp: Zeroizing::new(String::new()),
            uris: vec![],
        })
        .unwrap(),
        serde_json::to_value(ItemData::SecureNote {
            text: "note".into(),
        })
        .unwrap(),
        serde_json::to_value(ItemData::Card(CardData {
            cardholder_name: "Ada".into(),
            brand: "Visa".into(),
            number: "4111111111111234".into(),
            exp_month: "01".into(),
            exp_year: "30".into(),
            code: "123".into(),
        }))
        .unwrap(),
        serde_json::to_value(ItemData::Identity(IdentityData {
            first_name: "Ada".into(),
            email: "ada@example.com".into(),
            ..IdentityData::default()
        }))
        .unwrap(),
        serde_json::to_value(ItemData::SshKey(SshKeyData {
            public_key: "ssh-ed25519 AQ== fp".into(),
            private_key: String::new().into(),
            fingerprint: "SHA256:fp".into(),
        }))
        .unwrap(),
    ];
    // Sanity: the untouched wire forms all load, so the failures below are
    // caused by the mutation rather than by an invalid base fixture.
    for value in &valid {
        assert!(
            serde_json::from_value::<ItemData>(value.clone()).is_ok(),
            "valid payload must load: {value}"
        );
    }

    // Every payload field of every variant is listed here. The key-set check
    // below makes a newly added field fail this test until it is added to the
    // table, so "all fields" cannot silently become "one field per variant".
    for (tag, fields) in [
        ("login", &["username", "password", "totp", "uris"][..]),
        ("secure_note", &["text"][..]),
        (
            "card",
            &[
                "cardholder_name",
                "brand",
                "number",
                "exp_month",
                "exp_year",
                "code",
            ][..],
        ),
        (
            "identity",
            &[
                "first_name",
                "last_name",
                "email",
                "phone",
                "address",
                "company",
            ][..],
        ),
        ("ssh_key", &["public_key", "private_key", "fingerprint"][..]),
    ] {
        let base = valid
            .iter()
            .find(|value| value["type"].as_str() == Some(tag))
            .unwrap_or_else(|| panic!("no valid fixture for {tag}"))
            .clone();
        assert_eq!(base["type"].as_str(), Some(tag));
        let object = base.as_object().expect("payload fixture is an object");
        let present: Vec<&str> = object
            .keys()
            .map(String::as_str)
            .filter(|key| *key != "type")
            .collect();
        assert_eq!(
            fields.len(),
            present.len(),
            "{tag}: the field table must cover every payload field: {present:?}"
        );
        for field in present {
            assert!(
                fields.contains(&field),
                "{tag}: {field} is missing from the field table"
            );
        }

        for &field in fields {
            let mut missing = base.clone();
            missing
                .as_object_mut()
                .expect("payload fixture is an object")
                .remove(field);
            assert!(
                serde_json::from_value::<ItemData>(missing.clone()).is_err(),
                "missing {field} under {tag} must be rejected: {missing}"
            );

            // `42` is the wrong scalar for every field here, including the
            // `zeroizing_*_serde` adapters and the `uris` vector.
            let mut wrong = base.clone();
            wrong[field] = serde_json::json!(42);
            assert!(
                serde_json::from_value::<ItemData>(wrong).is_err(),
                "wrong type for {field} under {tag} must be rejected"
            );
        }
    }
}

#[test]
fn vault_item_metadata_wrong_types_and_missing_fields_are_rejected() {
    // Sibling of `non_default_vault_item_metadata_survives_a_serde_round_trip`:
    // the positive case pins the wire names, this one pins that each metadata
    // field is required and typed. `notes` uses the `zeroizing_string_serde`
    // adapter, which must reject a non-string just like a plain `String`.
    let mut item = login(
        "meta-negative",
        "Metadata",
        "alice",
        "pw",
        "https://example.test",
    );
    item.folder_id = Some("folder-42".into());
    item.favorite = true;
    item.notes = Zeroizing::new("recovery-code-7X".into());
    item.revision_date = 1_700_000_123;
    let valid = serde_json::to_value(&item).unwrap();
    assert!(
        serde_json::from_value::<VaultItem>(valid.clone()).is_ok(),
        "the untouched fixture must load: {valid}"
    );

    for (field, wrong) in [
        ("id", serde_json::json!(42)),
        ("name", serde_json::json!(42)),
        ("folder_id", serde_json::json!(42)),
        ("favorite", serde_json::json!("true")),
        ("notes", serde_json::json!(42)),
        ("revision_date", serde_json::json!("1700000123")),
        // `data` is the internally tagged kind-specific payload: no default
        // and no way to coerce a scalar into an `ItemData`.
        ("data", serde_json::json!(42)),
    ] {
        let mut value = valid.clone();
        value[field] = wrong.clone();
        assert!(
            serde_json::from_value::<VaultItem>(value).is_err(),
            "wrong type for {field} must be rejected: {wrong}"
        );
    }
    // `folder_id` is an `Option<String>` and is allowed to be absent (it
    // deserializes to `None`), so it is excluded from the missing-field cases.
    // Pin that behaviour with a real assertion instead of relying on the
    // comment: this is the only metadata field serde may leave unset.
    let mut without_folder = valid.clone();
    without_folder
        .as_object_mut()
        .expect("a serialized VaultItem is an object")
        .remove("folder_id");
    let restored: VaultItem = serde_json::from_value(without_folder).unwrap();
    assert_eq!(restored.folder_id, None);
    assert_eq!(
        restored,
        VaultItem {
            folder_id: None,
            ..item.clone()
        }
    );
    // `data` is the tagged kind-specific payload with no serde default, so it
    // is required like the metadata fields above.
    for field in ["id", "name", "favorite", "notes", "revision_date", "data"] {
        let mut value = valid.clone();
        value.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<VaultItem>(value).is_err(),
            "missing {field} must be rejected"
        );
    }
}

#[test]
fn control_characters_only_values_are_visually_empty_like_auth_credentials() {
    // `credential_is_blank` (model.rs:110-114) now includes `Cc` through
    // `char::is_control`, matching `credential_is_blank` in auth. NUL, DEL and
    // the C1 controls are not whitespace, so the old whitespace + Cf rule
    // treated a Cc-only name / TOTP value as present.
    for control in ['\u{0}', '\u{1}', '\u{1f}', '\u{7f}', '\u{80}', '\u{9f}'] {
        let value = control.to_string();
        assert!(
            super::credential_is_blank(&value),
            "Cc U+{:04X} must be invisible",
            control as u32
        );
        // Cc mixed with whitespace and Cf is still invisible on the shared rule.
        let mixed = format!(" \u{200b}{control}\t");
        assert!(
            super::credential_is_blank(&mixed),
            "mixed Cc U+{:04X} must be invisible",
            control as u32
        );
        // One visible character makes the value present again.
        assert!(!super::credential_is_blank(&format!("{control}GitHub")));
    }
    // Controls: the pre-existing halves of the rule still hold.
    assert!(super::credential_is_blank(" \t\n \u{200b}"));
    assert!(!super::credential_is_blank("GitHub"));
}

#[test]
fn plain_query_finds_a_saved_name_with_surrounding_whitespace() {
    // `comparison_key` trims only the edges (model.rs:92-103), so a stored name
    // padded with whitespace still has the same key as its bare spelling and an
    // ordinary plaintext query finds it through both public search paths.
    let spaced = login(
        "spaced",
        " \t Work Mail \n",
        "alice",
        "pw",
        "https://one.example",
    );
    let bare = login("bare", "Work Mail", "bob", "pw", "https://two.example");
    let vault = Vault {
        items: vec![spaced, bare],
        folders: Vec::new(),
    };
    assert_eq!(comparison_key(" \t Work Mail \n"), "work mail");
    assert_eq!(comparison_key("Work Mail"), "work mail");

    for query in [
        "Work Mail",
        "work mail",
        "WORK MAIL",
        "  work mail  ",
        "Mail",
    ] {
        assert_eq!(
            vault.view(&Filter::All, query, SortKey::NameAsc).len(),
            2,
            "query {query:?}"
        );
        for item in &vault.items {
            assert!(
                item.matches_query(query),
                "item {} missed by query {query:?}",
                item.id
            );
        }
    }
    // Internal whitespace is part of the key, not a separator to ignore.
    assert!(!vault.items[0].matches_query("workmail"));
    assert!(vault
        .view(&Filter::All, "workmail", SortKey::NameAsc)
        .is_empty());
}

#[test]
fn model_and_auth_credential_is_blank_agree_on_real_values() {
    // The two rules are meant to be identical (model.rs:118-122 and
    // auth.rs:440-444). Call both real functions on the same inputs instead of
    // comparing their source, so a future divergence fails here.
    for value in [
        "",
        " ",
        " \t\n\u{3000}",
        "\u{200b}",
        "\u{feff}",
        "\u{ad}\u{feff}",
        "\u{0}",
        "\u{1f}",
        "\u{7f}",
        "\u{80}",
        "\u{9f}",
        " \u{200b}\u{0}\t",
        "\u{0301}",
        "GitHub",
        " a ",
        "a\u{200b}b",
        "\u{200b}p",
    ] {
        assert_eq!(
            super::credential_is_blank(value),
            crate::auth::credential_is_blank(value),
            "blank rules disagree for {value:?}"
        );
    }
}

#[test]
fn vault_item_new_pins_neutral_metadata_defaults() {
    // `VaultItem::new` (model.rs:766-776) fills only the caller's three fields;
    // every other metadata field starts neutral so a fresh item cannot inherit
    // a folder, a star, notes or a revision date.
    let item = VaultItem::new(
        "new-1",
        "New",
        ItemData::SecureNote {
            text: "body".into(),
        },
    );
    assert_eq!(item.id, "new-1");
    assert_eq!(item.name, "New");
    assert_eq!(item.kind(), ItemKind::SecureNote);
    assert_eq!(item.folder_id, None);
    assert!(!item.favorite);
    assert_eq!(item.notes.as_str(), "");
    assert_eq!(item.revision_date, UNKNOWN_REVISION);

    // The defaults agree with the empty-state filters and the audit's unknown
    // revision sentinel: a new item is "no folder", never a favorite, and has
    // no revision that could be reported as stale.
    assert!(Filter::NoFolder.accepts(&item));
    assert!(!Filter::Favorites.accepts(&item));
    assert!(!item.matches_query("absent-in-body"));
    assert!(item.matches_query("body"));
}
