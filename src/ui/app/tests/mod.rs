#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// `use gpui_kit::*` at module scope brings gpui's `test` attribute macro
// into this module through `use super::*`. A bare `#[test]` resolves to
// that macro instead of the built-in one and expands recursively, so
// these tests name the built-in attribute by its absolute path.
use super::audit_scroll::*;
use super::formatting::*;
use super::*;
use crate::health::Report;

use crate::model::{ItemData, VaultItem};

use crate::ui::clipboard::ClipboardState;

/// Build a vault view with `count` visible items and a caller-supplied
/// query, so the transition helper can be exercised with a real view.
fn view_with_query(count: usize, query: &str) -> VaultViewState {
    let mut view = VaultViewState::new();
    for index in 0..count {
        view.vault.items.push(VaultItem::new(
            index.to_string(),
            format!("item-{index}"),
            ItemData::SecureNote {
                text: String::new().into(),
            },
        ));
    }
    view.query = query.to_string();
    view
}

use crate::ui::state::AuthField;

use std::time::{Duration, Instant};

use zeroize::Zeroizing;

const TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

struct DirtyState {
    editing: Option<SettingsField>,
    auth: AuthState,
    view: VaultViewState,
    generator: GeneratorState,
    totp: TotpState,
    last_activity: Instant,
}

/// Every input mode left active by a lock screen, settings panel or
/// vault search before a transition.
fn dirty_state(now: Instant) -> DirtyState {
    let mut auth = AuthState::new();
    auth.set_field(Some(AuthField::MasterPassword));
    auth.push_text("secret");
    auth.set_login_failed(true);

    let mut view = VaultViewState::new();
    view.start_search();
    view.push_query("term");
    view.filter = Filter::Folder("folder".into());
    view.sort = SortKey::NameDesc;
    view.selected_id = Some("item".into());

    let generator = GeneratorState {
        last_password: Some(Zeroizing::new("generated".into())),
        last_passphrase: Some(Zeroizing::new("generated passphrase".into())),
    };

    let mut totp = TotpState::new();
    let _ = totp.display(TOTP_SECRET, 40);
    assert!(totp.has_secret());

    DirtyState {
        editing: Some(SettingsField::Email),
        auth,
        view,
        generator,
        totp,
        last_activity: now.checked_sub(Duration::from_secs(60)).unwrap_or(now),
    }
}

fn reset(state: &mut DirtyState, now: Instant) {
    apply_state_reset(
        &mut state.editing,
        &mut state.auth,
        &mut state.view,
        &mut state.generator,
        &mut state.totp,
        &mut state.last_activity,
        now,
    );
}

mod audit_and_scroll;
mod formatting_and_status;
mod state_and_transitions;
mod tests_snapshots;
mod ui_snapshot;
