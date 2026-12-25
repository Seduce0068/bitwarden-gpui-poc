//! Zero-dependency semantic UI snapshot harness for `bitwarden-gpui-poc`.
//!
//! Serializes real production UI helper outputs (vault view filtering/sorting,
//! TOTP badges, detail-row masking, audit summaries, and settings summaries)
//! into deterministic YAML without launching a GPUI window or adding crates.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::model::{Filter, ItemData, SortKey, Vault};
use crate::settings::Settings;
use crate::ui::app::formatting::{
    item_name_text, join_detail_fields, login_uri_text, password_detail_label,
    secure_note_detail_label, totp_code_text,
};
use crate::ui::logic::{
    card_last_four, compute_audit, effective_panel, format_revision_date,
    no_selection_status_for_count, required_item_index,
};
use crate::ui::panels::{
    audit_panel_detail_line, audit_panel_key_hint, audit_row_label,
    settings_generator_summary_line, settings_panel_key_hint, settings_timeout_summary_line,
    totp_badge, vault_row_keys_hint,
};
use crate::ui::state::{Panel, Screen};
use crate::ui::text::status_with_unsaved;
use crate::ui::totp_state::TotpState;
use crate::ui::vault_view::VaultViewState;

static TMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) struct VaultSnapshotInput {
    pub(super) screen: Screen,
    pub(super) requested_panel: Panel,
    pub(super) vault: Vault,
    pub(super) filter: Filter,
    pub(super) query: String,
    pub(super) sort: SortKey,
    pub(super) searching: bool,
    pub(super) selected_id: Option<String>,
    pub(super) settings_dirty: bool,
    pub(super) settings_editing: bool,
    pub(super) now_unix: u64,
    pub(super) settings: Settings,
    pub(super) include_audit: bool,
    pub(super) audit_row_selection: Option<usize>,
}

fn screen_name(screen: Screen) -> &'static str {
    match screen {
        Screen::Locked => "locked",
        Screen::Unlocked => "unlocked",
    }
}

fn panel_name(panel: Panel) -> &'static str {
    match panel {
        Panel::Vault => "vault",
        Panel::Audit => "audit",
        Panel::Generator => "generator",
        Panel::Settings => "settings",
    }
}

fn filter_name(filter: &Filter) -> String {
    match filter {
        Filter::All => "all".to_string(),
        Filter::Favorites => "favorites".to_string(),
        Filter::Kind(kind) => format!("kind:{}", kind.label()),
        Filter::Folder(id) => format!("folder:{id}"),
        Filter::NoFolder => "no_folder".to_string(),
    }
}

fn sort_name(sort: SortKey) -> &'static str {
    match sort {
        SortKey::NameAsc => "name_asc",
        SortKey::NameDesc => "name_desc",
        SortKey::RecentlyModified => "recently_modified",
        SortKey::Kind => "kind",
    }
}

fn yaml_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0000}'..='\u{001f}' | '\u{007f}'..='\u{009f}' | '\u{2028}' | '\u{2029}' => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(super) fn capture_semantic_snapshot(input: &VaultSnapshotInput) -> String {
    let mut view = VaultViewState::new();
    view.vault = input.vault.clone();
    view.filter = input.filter.clone();
    view.query = input.query.clone();
    view.sort = input.sort;
    view.searching = input.searching;
    view.selected_id = input.selected_id.clone();

    let audit_report = input.include_audit.then(|| {
        compute_audit(
            &view.vault,
            input.settings.thresholds,
            i64::try_from(input.now_unix).unwrap_or(i64::MAX),
        )
    });
    let active_panel = effective_panel(input.requested_panel, audit_report.is_some());

    let visible = view.visible_items();
    let selected_index = required_item_index(view.selected_id.as_deref(), &visible);

    let detail_line = match selected_index {
        None => status_with_unsaved(
            &no_selection_status_for_count(visible.len()),
            input.settings_dirty,
        ),
        Some(index) => {
            let item = visible[index];
            let base = format!(
                "{} | {} | 更新: {}",
                item.kind().label(),
                item_name_text(&item.name),
                format_revision_date(item.revision_date)
            );
            let mut totp_state = TotpState::new();
            let detail = match &item.data {
                ItemData::Login {
                    username,
                    password,
                    totp: secret,
                    uris,
                } => {
                    let code = totp_code_text(secret, |raw_secret| {
                        let generated = totp_state.display(raw_secret, input.now_unix);
                        let error = totp_state.error_message();
                        (generated, error)
                    });
                    let password_label = password_detail_label(password);
                    let uri = login_uri_text(uris);
                    join_detail_fields(
                        &base,
                        &[
                            username.clone(),
                            format!("パスワード: {password_label}"),
                            format!("TOTP: {code}"),
                            format!("URI: {uri}"),
                        ],
                    )
                }
                ItemData::SecureNote { text } => {
                    join_detail_fields(&base, &[secure_note_detail_label(text.as_str())])
                }
                ItemData::Card(card) => join_detail_fields(
                    &base,
                    &[
                        card.brand.clone(),
                        format!("末尾: {}", card_last_four(&card.number)),
                    ],
                ),
                ItemData::Identity(identity) => {
                    join_detail_fields(&base, std::slice::from_ref(&identity.email))
                }
                ItemData::SshKey(key) => {
                    join_detail_fields(&base, std::slice::from_ref(&key.fingerprint))
                }
            };
            status_with_unsaved(&detail, input.settings_dirty)
        }
    };

    let vault_hint = vault_row_keys_hint(visible.len(), view.searching, !view.query.is_empty());

    let mut out = String::new();
    let _ = writeln!(out, "screen: {}", screen_name(input.screen));
    let _ = writeln!(
        out,
        "requested_panel: {}",
        panel_name(input.requested_panel)
    );
    let _ = writeln!(out, "effective_panel: {}", panel_name(active_panel));
    let _ = writeln!(out, "vault:");
    let _ = writeln!(out, "  filter: {}", yaml_quote(&filter_name(&view.filter)));
    let _ = writeln!(out, "  query: {}", yaml_quote(&view.query));
    let _ = writeln!(out, "  sort: {}", sort_name(view.sort));
    let _ = writeln!(out, "  searching: {}", view.searching);
    let _ = writeln!(out, "  visible_count: {}", visible.len());
    let _ = writeln!(
        out,
        "  selected_id: {}",
        view.selected_id
            .as_deref()
            .map(yaml_quote)
            .unwrap_or_else(|| "null".to_string())
    );
    let _ = writeln!(out, "  detail_line: {}", yaml_quote(&detail_line));
    let _ = writeln!(out, "  key_hint: {}", yaml_quote(&vault_hint));
    let _ = writeln!(out, "  items:");
    for (idx, item) in visible.iter().enumerate() {
        let badge = totp_badge(item);
        let _ = writeln!(out, "    - id: {}", yaml_quote(&item.id));
        let _ = writeln!(out, "      kind: {}", yaml_quote(item.kind().label()));
        let _ = writeln!(
            out,
            "      name: {}",
            yaml_quote(item_name_text(&item.name))
        );
        let _ = writeln!(out, "      favorite: {}", item.favorite);
        let _ = writeln!(out, "      selected: {}", selected_index == Some(idx));
        let _ = writeln!(out, "      totp_badge: {}", yaml_quote(badge.label));
    }

    if let Some(report) = &audit_report {
        let _ = writeln!(out, "audit:");
        let _ = writeln!(out, "  finding_count: {}", report.items.len());
        let _ = writeln!(
            out,
            "  detail_line: {}",
            yaml_quote(&audit_panel_detail_line(report, input.settings_dirty))
        );
        let _ = writeln!(
            out,
            "  key_hint: {}",
            yaml_quote(&audit_panel_key_hint(report))
        );
        let _ = writeln!(out, "  rows:");
        for (idx, finding) in report.items.iter().enumerate() {
            let selected = input.audit_row_selection == Some(idx);
            let label = audit_row_label(
                &format!(
                    "{} ({:?}, {} findings)",
                    item_name_text(&finding.name),
                    finding.worst(),
                    finding.findings.len()
                ),
                selected,
            );
            let _ = writeln!(out, "    - {}", yaml_quote(&label));
        }
    } else {
        let _ = writeln!(out, "audit: null");
    }

    let _ = writeln!(out, "settings:");
    let _ = writeln!(out, "  dirty: {}", input.settings_dirty);
    let _ = writeln!(out, "  editing: {}", input.settings_editing);
    let _ = writeln!(
        out,
        "  generator_summary: {}",
        yaml_quote(&settings_generator_summary_line(
            input.settings.password_generator.length,
            input.settings.passphrase_generator.words,
            input.settings_editing,
        ))
    );
    let _ = writeln!(
        out,
        "  timeout_summary: {}",
        yaml_quote(&settings_timeout_summary_line(
            input.settings.idle_lock_seconds,
            input.settings.login_timeout_seconds,
            input.settings.clipboard_restore_seconds,
        ))
    );
    let _ = writeln!(
        out,
        "  key_hint: {}",
        yaml_quote(&settings_panel_key_hint(input.settings_editing))
    );

    out
}

fn validate_snapshot_name(name: &str) {
    assert!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
        "invalid snapshot name {name:?}: only [A-Za-z0-9_-] allowed"
    );
}

fn snapshot_path(name: &str) -> PathBuf {
    validate_snapshot_name(name);
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("snapshots")
        .join(format!("{name}.snap.yaml"))
}

fn atomic_write_snapshot(path: &std::path::Path, content: &str) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        assert!(
            !meta.file_type().is_symlink(),
            "refusing to overwrite symlink snapshot {}",
            path.display()
        );
    }
    let parent = path.parent().expect("snapshot parent dir");
    fs::create_dir_all(parent).expect("create snapshot directory");
    let seq = TMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".snap.tmp.{}.{seq}", std::process::id()));
    let write_res = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut file| file.write_all(content.as_bytes()));
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        panic!("write temp snapshot {}: {err}", tmp.display());
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        panic!("rename temp snapshot to {}: {err}", path.display());
    }
}

pub(super) fn assert_semantic_snapshot(name: &str, actual: &str) {
    let path = snapshot_path(name);
    if std::env::var("UPDATE_SNAPSHOTS").ok().as_deref() == Some("1") {
        assert!(
            std::env::var_os("CI").is_none(),
            "UPDATE_SNAPSHOTS=1 is forbidden when CI is set"
        );
        atomic_write_snapshot(&path, actual);
        return;
    }

    let expected = fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "missing golden snapshot {} ({err}); run with UPDATE_SNAPSHOTS=1 to generate",
            path.display()
        )
    });
    assert_eq!(
        actual, expected,
        "semantic UI snapshot mismatch for {name} (run with UPDATE_SNAPSHOTS=1 to update)"
    );
}

#[cfg(test)]
mod harness_tests {
    use super::*;

    #[test]
    fn yaml_quote_escapes_control_and_unicode_line_separators() {
        let quoted = yaml_quote("a\x00b\x1fc\u{2028}d\u{2029}e");
        assert_eq!(quoted, "\"a\\u0000b\\u001fc\\u2028d\\u2029e\"");
    }

    #[test]
    #[should_panic(expected = "invalid snapshot name")]
    fn snapshot_path_rejects_traversal() {
        let _ = snapshot_path("../escape");
    }
}
