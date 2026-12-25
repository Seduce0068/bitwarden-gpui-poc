//! Golden semantic UI snapshot tests for `bitwarden-gpui-poc`.

use super::ui_snapshot::{assert_semantic_snapshot, capture_semantic_snapshot, VaultSnapshotInput};
use crate::model::{Filter, SortKey};
use crate::settings::Settings;
use crate::ui::mock::mock_vault;
use crate::ui::state::{Panel, Screen};

const FIXED_NOW_UNIX: u64 = 1_700_000_100;

/// Raw secrets present in `mock_vault()` that must never leak into any UI snapshot.
const MOCK_RAW_SECRETS: &[&str] = &[
    "hunter2",
    "vT7#kQm2!zR9wP4$xL8@",
    "4111 1111 1111 1234",
    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
];

fn assert_no_raw_secrets_leaked(yaml: &str) {
    for secret in MOCK_RAW_SECRETS {
        assert!(
            !yaml.contains(secret),
            "raw secret leaked into semantic UI snapshot: {secret}\n{yaml}"
        );
    }
}

#[core::prelude::v1::test]
fn semantic_snapshot_unlocked_mock_vault_login() {
    let input = VaultSnapshotInput {
        screen: Screen::Unlocked,
        requested_panel: Panel::Vault,
        vault: mock_vault(),
        filter: Filter::All,
        query: String::new(),
        sort: SortKey::NameAsc,
        searching: false,
        selected_id: Some("1".to_string()),
        settings_dirty: false,
        settings_editing: false,
        now_unix: FIXED_NOW_UNIX,
        settings: Settings::default(),
        include_audit: false,
        audit_row_selection: None,
    };

    let yaml = capture_semantic_snapshot(&input);
    assert_no_raw_secrets_leaked(&yaml);
    assert_semantic_snapshot("vault_unlocked_mock_login", &yaml);
}

#[core::prelude::v1::test]
fn semantic_snapshot_filtered_card_audit_and_dirty_settings() {
    let input = VaultSnapshotInput {
        screen: Screen::Unlocked,
        requested_panel: Panel::Audit,
        vault: mock_vault(),
        filter: Filter::All,
        query: "visa".to_string(),
        sort: SortKey::NameDesc,
        searching: false,
        selected_id: Some("5".to_string()),
        settings_dirty: true,
        settings_editing: true,
        now_unix: FIXED_NOW_UNIX,
        settings: Settings::default(),
        include_audit: true,
        audit_row_selection: Some(0),
    };

    let yaml = capture_semantic_snapshot(&input);
    assert_no_raw_secrets_leaked(&yaml);
    assert_semantic_snapshot("vault_filtered_card_and_audit", &yaml);
}

#[core::prelude::v1::test]
fn semantic_snapshot_detects_filter_masking_and_dirty_regressions() {
    let base = VaultSnapshotInput {
        screen: Screen::Unlocked,
        requested_panel: Panel::Audit,
        vault: mock_vault(),
        filter: Filter::Folder("work".to_string()),
        query: String::new(),
        sort: SortKey::NameAsc,
        searching: false,
        selected_id: Some("1".to_string()),
        settings_dirty: false,
        settings_editing: false,
        now_unix: FIXED_NOW_UNIX,
        settings: Settings::default(),
        include_audit: false,
        audit_row_selection: None,
    };
    let snap_base = capture_semantic_snapshot(&base);
    assert_no_raw_secrets_leaked(&snap_base);
    assert!(
        snap_base.contains("effective_panel: vault"),
        "missing audit report must fall back to vault panel:\n{snap_base}"
    );

    let with_dirty = VaultSnapshotInput {
        settings_dirty: true,
        ..base
    };
    let snap_dirty = capture_semantic_snapshot(&with_dirty);
    assert_ne!(snap_base, snap_dirty);
    assert!(
        snap_dirty.contains("dirty: true"),
        "settings_dirty mutation must surface in snapshot:\n{snap_dirty}"
    );

    let with_audit = VaultSnapshotInput {
        include_audit: true,
        ..with_dirty
    };
    let snap_audit = capture_semantic_snapshot(&with_audit);
    assert_ne!(snap_dirty, snap_audit);
    assert!(
        snap_audit.contains("effective_panel: audit"),
        "present audit report must activate audit panel:\n{snap_audit}"
    );
}
