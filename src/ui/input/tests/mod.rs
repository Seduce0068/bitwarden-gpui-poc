#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// `use gpui_kit::*` in the parent module brings gpui's `test` macro into
// scope via `use super::*`; refer to the built-in attribute explicitly.
use super::adjustments::*;
use super::*;
use crate::ui::keys::{classify_key, GeneratorOption, KeyContext, KeyModifiers, UiAction};
use crate::ui::state::Panel;
use crate::ui::state::Screen;

fn context(screen: Screen, panel: Panel, key: &str) -> KeyContext<'_> {
    KeyContext {
        screen,
        panel,
        key,
        key_char: None,
        modifiers: KeyModifiers::default(),
        editing_auth: false,
        searching: false,
        editing_settings: false,
        login_failed: false,
        has_audit_report: false,
        query_nonempty: false,
    }
}

/// Capture exactly as the `Edit*` / `StartSearch` branches do.
fn edit_snapshot(
    target: EditTarget,
    auth: &crate::ui::auth_state::AuthState,
    settings: &crate::settings::Settings,
    view: &crate::ui::vault_view::VaultViewState,
) -> EditSnapshot {
    EditSnapshot {
        target,
        value: capture_edit_value(target, auth, settings, view),
    }
}

mod adjustments_and_clamps;
mod edit_and_search;
mod navigation_and_actions;
