use super::*;

#[test]
fn filter_and_query_narrow_the_view() {
    let vault = sample();
    assert_eq!(vault.view(&Filter::All, "", SortKey::NameAsc).len(), 3);
    assert_eq!(
        vault.view(&Filter::Favorites, "", SortKey::NameAsc).len(),
        1
    );
    assert_eq!(
        vault
            .view(&Filter::Kind(ItemKind::Login), "", SortKey::NameAsc)
            .len(),
        2
    );
    assert_eq!(
        vault
            .view(&Filter::Folder("f1".into()), "", SortKey::NameAsc)
            .len(),
        1
    );
    assert_eq!(vault.view(&Filter::NoFolder, "", SortKey::NameAsc).len(), 2);

    let hits = vault.view(&Filter::All, "ALICE", SortKey::NameAsc);
    assert_eq!(hits.len(), 2);
    let by_uri = vault.view(&Filter::All, "example.com", SortKey::NameAsc);
    assert_eq!(by_uri.len(), 1);
    assert_eq!(by_uri[0].id, "2");
}

#[test]
fn view_ands_the_filter_and_the_query() {
    // `Vault::view` (model.rs:977-987) chains two `.filter()` calls: an item
    // must pass `Filter::accepts` AND match the normalized query. With three
    // different kinds all matching "alice", the kind filter has to do real
    // work on top of the query instead of being ignored.
    let vault = mixed_kinds();
    let ids = |filter: &Filter, query: &str| -> Vec<String> {
        vault
            .view(filter, query, SortKey::NameAsc)
            .iter()
            .map(|item| item.id.clone())
            .collect()
    };

    assert_eq!(ids(&Filter::All, "alice"), vec!["c", "i", "l"]);
    assert_eq!(ids(&Filter::Kind(ItemKind::Login), "alice"), vec!["l"]);
    assert_eq!(ids(&Filter::Kind(ItemKind::Card), "alice"), vec!["c"]);
    assert_eq!(ids(&Filter::Kind(ItemKind::Identity), "alice"), vec!["i"]);
    assert!(ids(&Filter::Kind(ItemKind::SshKey), "alice").is_empty());

    // A query that only the filtered-out kinds can answer must produce no
    // hits: the last four digits are searchable on the card, not the login.
    assert_eq!(ids(&Filter::All, "1234"), vec!["c"]);
    assert!(ids(&Filter::Kind(ItemKind::Login), "1234").is_empty());
    assert!(
        ids(&Filter::Favorites, "alice").is_empty(),
        "no favorites here"
    );

    // The same AND rule holds for the folder and no-folder filters, and the
    // query alone must still be able to find every item.
    let mut folder_vault = mixed_kinds();
    folder_vault.items[0].folder_id = Some("f1".into());
    let ids = |filter: &Filter, query: &str| -> Vec<String> {
        folder_vault
            .view(filter, query, SortKey::NameAsc)
            .iter()
            .map(|item| item.id.clone())
            .collect()
    };
    assert_eq!(ids(&Filter::Folder("f1".into()), "alice"), vec!["l"]);
    assert_eq!(ids(&Filter::NoFolder, "alice"), vec!["c", "i"]);
    assert!(ids(&Filter::Folder("missing".into()), "alice").is_empty());
}

#[test]
fn page_matching_orders_multiple_hits_by_favorite_then_revision_then_name() {
    let mut vault = Vault::new();
    let page = "https://example.com/settings";
    let mut plain_old = login("plain-old", "Zeta", "u", "p", page);
    plain_old.revision_date = 10;
    let mut plain_new = login("plain-new", "Alpha", "u", "p", page);
    plain_new.revision_date = 20;
    let mut favorite_old = login("fav-old", "Beta", "u", "p", page);
    favorite_old.favorite = true;
    favorite_old.revision_date = 5;
    let mut favorite_new = login("fav-new", "Omega", "u", "p", page);
    favorite_new.favorite = true;
    favorite_new.revision_date = 30;
    // Same favorite/revision pair: the name is the final tiebreak.
    let mut favorite_tie_a = login("fav-tie-a", "Gamma", "u", "p", page);
    favorite_tie_a.favorite = true;
    favorite_tie_a.revision_date = 30;
    // A non-matching item must never enter the result.
    let other = login("other", "Other", "u", "p", "https://elsewhere.example.net");
    vault.items = vec![
        plain_old,
        plain_new,
        favorite_old,
        favorite_new,
        favorite_tie_a,
        other,
    ];

    let opts = openwarden::MatchOptions::default();
    let hits: Vec<&str> = vault
        .matches_page(page, &opts)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(
        hits,
        vec!["fav-tie-a", "fav-new", "fav-old", "plain-new", "plain-old"]
    );
}

#[test]
fn toggle_favorite_returns_false_when_it_turns_an_item_off() {
    // The return value is the new flag, so an item that was already a favorite
    // must yield `Some(false)` (model.rs:1012-1017) - not `None`, which is
    // reserved for an unknown id.
    let mut vault = sample();
    let target = vault
        .items
        .iter()
        .find(|item| item.favorite)
        .expect("sample() must contain a favorite")
        .id
        .clone();
    assert_eq!(vault.toggle_favorite(&target), Some(false));
    assert!(!vault.item(&target).unwrap().favorite);
    assert_eq!(vault.toggle_favorite(&target), Some(true));
    assert!(vault.item(&target).unwrap().favorite);
    assert_eq!(vault.toggle_favorite("missing"), None);
    assert_eq!(vault.toggle_favorite(""), None);
}

#[test]
fn duplicate_id_mutations_touch_only_the_first_row_and_favorite_count_follows() {
    // `item`, `toggle_favorite` and `set_folder` all resolve an id with
    // `iter().find()` (model.rs:1013-1033), so two raw rows sharing one id
    // expose only the first row to those mutations. `favorite_count`
    // (model.rs:971-974) counts rows, so it must track the first row's flag
    // after every toggle even though the duplicate stays untouched.
    let mut vault = Vault::new();
    vault.folders = vec![
        Folder {
            id: "f1".into(),
            name: "F1".into(),
        },
        Folder {
            id: "f2".into(),
            name: "F2".into(),
        },
    ];
    let mut first = login("dup", "First", "u", "p", "https://first.example");
    first.folder_id = Some("f1".into());
    let mut second = login("dup", "Second", "v", "p", "https://second.example");
    second.favorite = true;
    second.folder_id = Some("f2".into());
    // The duplicate is kept raw on purpose: the importer normally dedups by
    // id, but the model's id helpers must still behave predictably here.
    vault.items = vec![first, second];

    assert_eq!(vault.items.len(), 2);
    assert_eq!(vault.item("dup").expect("first row").name, "First");
    assert_eq!(
        vault.favorite_count(),
        1,
        "only the second row is a favorite"
    );

    assert_eq!(vault.toggle_favorite("dup"), Some(true));
    assert!(vault.items[0].favorite, "first row toggled on");
    assert!(vault.items[1].favorite, "second row is untouched");
    assert_eq!(vault.items[1].name, "Second");
    assert_eq!(vault.favorite_count(), 2, "the count follows the toggle");

    assert_eq!(vault.toggle_favorite("dup"), Some(false));
    assert!(!vault.items[0].favorite, "first row toggled off");
    assert!(vault.items[1].favorite, "second row stays untouched");
    assert_eq!(vault.favorite_count(), 1);

    assert!(vault.set_folder("dup", None));
    assert_eq!(vault.items[0].folder_id, None);
    assert_eq!(vault.items[1].folder_id.as_deref(), Some("f2"));
    assert_eq!(
        vault.folder_counts(),
        vec![("f1".to_string(), 0), ("f2".to_string(), 1)]
    );

    assert!(vault.set_folder("dup", Some("f2".into())));
    assert_eq!(vault.items[0].folder_id.as_deref(), Some("f2"));
    assert_eq!(vault.items[1].folder_id.as_deref(), Some("f2"));
    assert_eq!(
        vault.folder_counts(),
        vec![("f1".to_string(), 0), ("f2".to_string(), 2)]
    );
}

#[test]
fn filter_labels_resolve_folder_names() {
    let vault = sample();
    assert_eq!(Filter::All.label(&vault.folders), "すべてのアイテム");
    assert_eq!(Filter::Kind(ItemKind::Card).label(&vault.folders), "カード");
    assert_eq!(Filter::Folder("f1".into()).label(&vault.folders), "仕事");
    assert_eq!(
        Filter::Folder("gone".into()).label(&vault.folders),
        "(不明なフォルダ)"
    );
    assert_eq!(SortKey::Kind.next(), SortKey::NameAsc);
}

#[test]
fn filter_labels_cover_favorites_and_no_folder() {
    let vault = sample();
    // Both sidebar-only filters must have a stable label (model.rs:851-862).
    assert_eq!(Filter::Favorites.label(&vault.folders), "お気に入り");
    assert_eq!(Filter::NoFolder.label(&vault.folders), "フォルダなし");
    // Labels do not depend on folder contents when the filter is not a folder.
    assert_eq!(Filter::Favorites.label(&[]), "お気に入り");
    assert_eq!(Filter::NoFolder.label(&[]), "フォルダなし");
}

#[test]
fn filter_and_sort_key_defaults_are_all_items_name_ascending() {
    // Both enums derive `Default` by marking their first variant with
    // `#[default]` (model.rs:923-936 and 966-977). The UI's zero-argument
    // default must therefore be the widest filter and the ascending name sort,
    // not a narrower filter or a different ordering.
    assert_eq!(Filter::default(), Filter::All);
    assert_eq!(SortKey::default(), SortKey::NameAsc);
    // The explicit `Default::default()` path agrees with the inherent call.
    let filter: Filter = Default::default();
    let sort: SortKey = Default::default();
    assert_eq!(filter, Filter::All);
    assert_eq!(sort, SortKey::NameAsc);
    assert_ne!(Filter::default(), Filter::Favorites);
    assert_ne!(SortKey::default(), SortKey::NameDesc);
    // The labels pin the user-visible meaning of the two default variants.
    assert_eq!(Filter::default().label(&[]), "すべてのアイテム");
    assert_eq!(SortKey::default().label(), "名前 ↑");
}

#[test]
fn an_unknown_folder_id_is_never_counted_but_still_filters() {
    // `folder_counts` walks the declared folders (model.rs:935-947), so a
    // dangling `folder_id` is never materialised as a bucket and its item is
    // counted nowhere. `Filter::Folder`, however, compares the raw id, so the
    // item stays reachable through that filter and the label degrades
    // gracefully (model.rs:851-862).
    let mut vault = Vault::new();
    vault.folders = vec![
        Folder {
            id: "f1".into(),
            name: "仕事".into(),
        },
        Folder {
            id: "f2".into(),
            name: "私用".into(),
        },
    ];
    let mut in_f1 = login("1", "In f1", "a", "pw", "https://one.example.com");
    in_f1.folder_id = Some("f1".into());
    let mut orphan = login("2", "Orphan", "b", "pw", "https://two.example.com");
    orphan.folder_id = Some("ghost".into());
    let loose = login("3", "Loose", "c", "pw", "https://three.example.com");
    vault.items = vec![in_f1, orphan, loose];

    assert_eq!(
        vault.folder_counts(),
        vec![("f1".to_string(), 1), ("f2".to_string(), 0)]
    );
    assert_eq!(vault.folder_name("ghost"), None);
    assert_eq!(vault.len(), 3, "a dangling id must not drop the item");

    let ghost = Filter::Folder("ghost".into());
    assert!(ghost.accepts(vault.item("2").unwrap()));
    assert!(!ghost.accepts(vault.item("3").unwrap()));
    assert!(!Filter::NoFolder.accepts(vault.item("2").unwrap()));
    assert!(Filter::NoFolder.accepts(vault.item("3").unwrap()));
    assert_eq!(ghost.label(&vault.folders), "(不明なフォルダ)");

    let shown = vault.view(&ghost, "", SortKey::NameAsc);
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].id, "2");
}

#[test]
fn filter_kind_secure_note_accepts_only_notes_and_labels_them() {
    // `Filter::Kind(kind)` compares the payload-derived item kind
    // (model.rs:845-853), and `Filter::label` delegates to `ItemKind::label`
    // (model.rs:856-867). Secure notes come from fixtures/mock data rather
    // than the login-only sync importer, so pin the sidebar path explicitly.
    let vault = sample(); // one SecureNote ("3"), two Logins ("1", "2")
    let filter = Filter::Kind(ItemKind::SecureNote);

    assert!(filter.accepts(vault.item("3").unwrap()));
    assert!(!filter.accepts(vault.item("1").unwrap()));
    assert!(!filter.accepts(vault.item("2").unwrap()));
    assert_eq!(
        vault
            .view(&filter, "", SortKey::NameAsc)
            .iter()
            .map(|item| item.id.as_str())
            .collect::<Vec<_>>(),
        vec!["3"]
    );

    // The kind label does not need a folder list, and stays distinct from the
    // other kinds so a mixed-up match cannot hide behind the same string.
    assert_eq!(filter.label(&vault.folders), "メモ");
    assert_eq!(filter.label(&[]), "メモ");
    assert_eq!(Filter::Kind(ItemKind::Login).label(&[]), "ログイン");
    assert_eq!(Filter::Kind(ItemKind::Card).label(&[]), "カード");
}

#[test]
fn favorites_filter_ands_with_a_non_empty_query() {
    // `Vault::view` applies `Filter::accepts` and the normalized query as two
    // chained filters (model.rs:977-987). With favorites among both the
    // matching and the non-matching items, each half must do real work.
    let mut favorite_match = login(
        "fav-match",
        "Favorite Bank",
        "bank-user",
        "pw",
        "https://bank.example.com",
    );
    favorite_match.favorite = true;
    let mut favorite_other = login(
        "fav-other",
        "Starred Mail",
        "mail-user",
        "pw",
        "https://mail.example.net",
    );
    favorite_other.favorite = true;
    let plain_match = login(
        "plain-match",
        "Public Bank",
        "bank-user",
        "pw",
        "https://bank.other.example.com",
    );
    let mut vault = Vault::new();
    vault.items = vec![favorite_match, favorite_other, plain_match];

    // A plain helper rather than a closure: the vault is mutated below, and a
    // closure borrowing it would keep that borrow alive across the mutation.
    fn ids_of<'a>(vault: &'a Vault, filter: &Filter, query: &str) -> Vec<&'a str> {
        vault
            .view(filter, query, SortKey::NameAsc)
            .iter()
            .map(|item| item.id.as_str())
            .collect()
    }
    assert_eq!(
        ids_of(&vault, &Filter::All, "bank"),
        vec!["fav-match", "plain-match"]
    );
    assert_eq!(
        ids_of(&vault, &Filter::Favorites, ""),
        vec!["fav-match", "fav-other"]
    );
    // The AND: only the starred item that also matches "bank" survives.
    assert_eq!(
        ids_of(&vault, &Filter::Favorites, "bank"),
        vec!["fav-match"]
    );
    // A query found only on a non-favorite item produces no hits.
    assert!(ids_of(&vault, &Filter::Favorites, "Public").is_empty());
    assert!(ids_of(&vault, &Filter::Favorites, "absent").is_empty());
    // Matching on a URI works under the same intersection.
    assert_eq!(
        ids_of(&vault, &Filter::Favorites, "mail.example.net"),
        vec!["fav-other"]
    );

    // Toggling the third item's favorite flag changes the intersection, so the
    // result is not merely the precomputed "bank" hit list.
    assert_eq!(vault.toggle_favorite("plain-match"), Some(true));
    assert_eq!(
        ids_of(&vault, &Filter::Favorites, "bank"),
        vec!["fav-match", "plain-match"]
    );
    assert_eq!(
        ids_of(&vault, &Filter::Favorites, "Public"),
        vec!["plain-match"]
    );
}

#[test]
fn multiple_folder_ids_resolve_to_their_own_names_and_counts() {
    // `folder_name`, `Filter::label` and `folder_counts` each resolve ids by
    // walking the folder list (model.rs:931-952, 856-867). With several
    // folders, each id must map to its own name and count, and an unknown id
    // must degrade gracefully without materialising a bucket.
    let mut vault = Vault::new();
    vault.folders = vec![
        Folder {
            id: "f1".into(),
            name: "仕事".into(),
        },
        Folder {
            id: "f2".into(),
            name: "私用".into(),
        },
        Folder {
            id: "f3".into(),
            name: "重要".into(),
        },
    ];
    let mut first = login("1", "One", "u", "p", "https://one.example");
    first.folder_id = Some("f1".into());
    let mut second = login("2", "Two", "u", "p", "https://two.example");
    second.folder_id = Some("f2".into());
    let mut third = login("3", "Three", "u", "p", "https://three.example");
    third.folder_id = Some("f2".into());
    vault.items = vec![first, second, third];

    for (id, name) in [("f1", "仕事"), ("f2", "私用"), ("f3", "重要")] {
        assert_eq!(vault.folder_name(id), Some(name), "{id}");
        assert_eq!(
            Filter::Folder(id.into()).label(&vault.folders),
            name,
            "{id}"
        );
    }
    assert_eq!(vault.folder_name("missing"), None);
    assert_eq!(
        Filter::Folder("missing".into()).label(&vault.folders),
        "(不明なフォルダ)"
    );
    assert_eq!(
        vault.folder_counts(),
        vec![
            ("f1".to_string(), 1),
            ("f2".to_string(), 2),
            ("f3".to_string(), 0),
        ]
    );
    let shown: Vec<&str> = vault
        .view(&Filter::Folder("f2".into()), "", SortKey::NameAsc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    // NameAsc is by folded name, not by id; these fixtures place id 3 first.
    assert_eq!(shown, vec!["3", "2"]);
}

#[test]
fn empty_folder_id_is_a_present_id_for_filters() {
    // `Filter::Folder` compares the raw `Option<String>` id (model.rs:932-942),
    // so `Some("")` is a distinct, present id: it matches only an empty-string
    // folder filter and never `NoFolder`. `folder_counts` walks declared
    // folders, so the empty id gets no bucket unless a Folder declares it.
    let plain = VaultItem::new("plain", "Plain", ItemData::SecureNote { text: "x".into() });
    let mut emptied = VaultItem::new("empty", "Empty", ItemData::SecureNote { text: "x".into() });
    emptied.folder_id = Some(String::new());

    assert!(Filter::NoFolder.accepts(&plain));
    assert!(!Filter::Folder(String::new()).accepts(&plain));
    assert!(!Filter::NoFolder.accepts(&emptied));
    assert!(Filter::Folder(String::new()).accepts(&emptied));
    assert!(!Filter::Folder("f1".into()).accepts(&emptied));

    let mut vault = Vault::new();
    vault.items = vec![plain, emptied];
    assert!(vault.folder_counts().is_empty());
    assert_eq!(
        Filter::Folder(String::new()).label(&vault.folders),
        "(不明なフォルダ)"
    );

    let no_folder: Vec<&str> = vault
        .view(&Filter::NoFolder, "", SortKey::NameAsc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    let with_empty: Vec<&str> = vault
        .view(&Filter::Folder(String::new()), "", SortKey::NameAsc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(no_folder, vec!["plain"]);
    assert_eq!(with_empty, vec!["empty"]);

    // A declared folder with the empty id does get a bucket and a real label.
    vault.folders.push(Folder {
        id: String::new(),
        name: "空".into(),
    });
    assert_eq!(vault.folder_counts(), vec![(String::new(), 1)]);
    assert_eq!(Filter::Folder(String::new()).label(&vault.folders), "空");
}

#[test]
fn duplicate_folder_ids_resolve_to_the_first_folder_row() {
    // `Vault::folder_name` (model.rs:1021-1026) and `Filter::label`
    // (model.rs:945-956) both resolve an id with `iter().find()`. When two
    // folder rows carry the same id, the first row therefore wins for both;
    // reversing the rows must flip both together (the rule is positional,
    // not based on the names).
    let mut vault = Vault::new();
    vault.folders = vec![
        Folder {
            id: "dup".into(),
            name: "First".into(),
        },
        Folder {
            id: "dup".into(),
            name: "Second".into(),
        },
    ];
    assert_eq!(vault.folder_name("dup"), Some("First"));
    assert_eq!(Filter::Folder("dup".into()).label(&vault.folders), "First");

    vault.folders.reverse();
    assert_eq!(vault.folder_name("dup"), Some("Second"));
    assert_eq!(Filter::Folder("dup".into()).label(&vault.folders), "Second");
}

#[test]
fn duplicate_folder_ids_are_counted_once_per_folder_row() {
    // `folder_counts` (model.rs:1029-1041) maps over every folder row rather
    // than deduplicating ids: a duplicate id yields two entries, and each row
    // independently counts all items carrying that id. The filter still
    // accepts by id, so both rows expose the same items.
    let mut vault = Vault::new();
    vault.folders = vec![
        Folder {
            id: "dup".into(),
            name: "First".into(),
        },
        Folder {
            id: "dup".into(),
            name: "Second".into(),
        },
        Folder {
            id: "other".into(),
            name: "Other".into(),
        },
    ];
    let mut a = login("1", "A", "u", "p", "https://a.example");
    a.folder_id = Some("dup".into());
    let mut b = login("2", "B", "u", "p", "https://b.example");
    b.folder_id = Some("dup".into());
    let mut c = login("3", "C", "u", "p", "https://c.example");
    c.folder_id = Some("other".into());
    vault.items = vec![a, b, c];

    assert_eq!(
        vault.folder_counts(),
        vec![
            ("dup".to_string(), 2),
            ("dup".to_string(), 2),
            ("other".to_string(), 1),
        ]
    );
    let shown: Vec<&str> = vault
        .view(&Filter::Folder("dup".into()), "", SortKey::NameAsc)
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(shown, vec!["1", "2"]);
}

#[test]
fn non_blank_query_sort_tiebreaks_survive_filtering() {
    // With a non-blank query, `NameDesc` reverses the whole name+id key while
    // `RecentlyModified` and `Kind` reuse its un-reversed form as a tiebreak
    // (model.rs:1221-1231). A filter must narrow the set before either rule
    // runs, never reintroduce a filtered-out item through sorting.
    let with_marker = |mut value: VaultItem, revision: i64| {
        value.notes = Zeroizing::new("SHARED-marker".into());
        value.revision_date = revision;
        value
    };
    let vault = Vault {
        items: vec![
            with_marker(login("z-login", "Same", "u", "p", "https://z.example"), 100),
            with_marker(
                VaultItem::new("a-card", "Same", ItemData::Card(CardData::default())),
                100,
            ),
            with_marker(login("m-login", "Zulu", "u", "p", "https://m.example"), 900),
        ],
        folders: Vec::new(),
    };

    let ids = |filter: &Filter, query: &str, sort| -> Vec<&str> {
        vault
            .view(filter, query, sort)
            .iter()
            .map(|item| item.id.as_str())
            .collect()
    };

    // All three match: descending name flips the id tie ("z-login" before
    // "a-card"), while revision/kind ties keep ascending id order.
    assert_eq!(
        ids(&Filter::All, "SHARED", SortKey::NameDesc),
        vec!["m-login", "z-login", "a-card"]
    );
    assert_eq!(
        ids(&Filter::All, "SHARED", SortKey::RecentlyModified),
        vec!["m-login", "a-card", "z-login"]
    );
    assert_eq!(
        ids(&Filter::All, "SHARED", SortKey::Kind),
        vec!["z-login", "m-login", "a-card"]
    );

    // Narrowing to logins drops the card from every sort; the kind sort then
    // reduces to the ascending name+id tiebreak.
    for sort in [SortKey::NameDesc, SortKey::RecentlyModified] {
        assert_eq!(
            ids(&Filter::Kind(ItemKind::Login), "SHARED", sort),
            vec!["m-login", "z-login"],
            "{sort:?}"
        );
    }
    assert_eq!(
        ids(&Filter::Kind(ItemKind::Login), "SHARED", SortKey::Kind),
        vec!["z-login", "m-login"]
    );

    // A non-blank query that matches one item keeps that one item under every
    // sort; the sort order cannot widen the matched set.
    for sort in [
        SortKey::NameAsc,
        SortKey::NameDesc,
        SortKey::RecentlyModified,
        SortKey::Kind,
    ] {
        assert_eq!(ids(&Filter::All, "ZULU", sort), vec!["m-login"], "{sort:?}");
    }
}
