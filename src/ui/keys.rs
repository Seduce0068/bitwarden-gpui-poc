//! Pure key classification and generator key handling, free of GPUI types.

use std::borrow::Cow;

use crate::settings::Settings;
use crate::ui::state::{AuthField, Panel, Screen, SettingsField};

/// A typed generator setting change, independent of the key that triggered it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GeneratorOption {
    Lowercase,
    Uppercase,
    Digits,
    Symbols,
    AvoidAmbiguous,
    Capitalize,
    IncludeNumber,
    LengthUp,
    LengthDown,
    Separator,
}

/// Help text describing arrow/Home/End/PageUp/PageDown handling while editing text.
///
/// Editing modes deliberately do not define a `UiAction` for these keys: they
/// are classified as `UiAction::None` only so a multi-character key name is not
/// inserted as literal text. The current UI has **no real GPUI text-input
/// widget** in those modes, so caret movement is unsupported (R2-UI-128); the
/// hint must say so rather than claiming GPUI owns the caret. Adding a
/// `MoveSelection` binding here would also conflict with the list-navigation
/// meaning of Up/Down outside editing modes.
pub(super) const TEXT_EDIT_ARROW_KEYS_HINT: &str =
    "入力中: 矢印キー/Home/End/PageUp/PageDown は未対応です（GPUI のテキスト入力ウィジェットは未実装で、キャレット移動は保証されません）";

/// Guidance for the confirmed-query re-edit keys in the vault panel.
///
/// Enter/Escape only *confirms* a search; the query is kept and the
/// `query_nonempty` branches below still accept `Backspace` and typed text.
/// Command keys are matched first in the `Panel::Vault` arm, so a character
/// such as `l` or `/` keeps its vault action instead of reaching the query;
/// the hint says "コマンド文字を除く" for that reason. The status installed by
/// [`crate::ui::input::search_finished_status`] names those keys so the
/// re-edit path is discoverable; keeping the wording next to the bindings
/// makes it harder for the two to drift apart.
pub(super) const CONFIRMED_QUERY_REEDIT_HINT: &str =
    "Backspace: クエリの末尾を削除 / 文字入力（コマンド文字を除く）: クエリを再編集";

/// Apply a generator option to its settings.
///
/// `LengthUp`/`LengthDown` change **both** the password length and the
/// passphrase word count at the same time; the UI copy must say so (see
/// `ui::panels::generator_panel`).
pub(super) fn apply_generator_key(settings: &mut Settings, option: GeneratorOption) {
    use GeneratorOption::*;
    match option {
        Lowercase => settings.password_generator.lowercase = !settings.password_generator.lowercase,
        Uppercase => settings.password_generator.uppercase = !settings.password_generator.uppercase,
        Digits => settings.password_generator.digits = !settings.password_generator.digits,
        Symbols => settings.password_generator.symbols = !settings.password_generator.symbols,
        AvoidAmbiguous => {
            settings.password_generator.avoid_ambiguous =
                !settings.password_generator.avoid_ambiguous
        }
        Capitalize => {
            settings.passphrase_generator.capitalize = !settings.passphrase_generator.capitalize
        }
        IncludeNumber => {
            settings.passphrase_generator.include_number =
                !settings.passphrase_generator.include_number
        }
        LengthUp => {
            settings.password_generator.length = (settings.password_generator.length + 1).min(128);
            settings.passphrase_generator.words = (settings.passphrase_generator.words + 1).min(20);
        }
        LengthDown => {
            settings.password_generator.length =
                settings.password_generator.length.saturating_sub(1).max(4);
            settings.passphrase_generator.words =
                settings.passphrase_generator.words.saturating_sub(1).max(2);
        }
        Separator => {
            settings.passphrase_generator.separator =
                match settings.passphrase_generator.separator.as_str() {
                    "-" => ".".into(),
                    "." => "_".into(),
                    "_" => String::new(),
                    _ => "-".into(),
                };
        }
    }
}

/// Command-like modifiers relevant to key classification.
///
/// Shift is deliberately absent: it is required for uppercase letters and
/// symbols such as `+` and `_`, so treating it as a command modifier would
/// break the generator key bindings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct KeyModifiers {
    pub(super) control: bool,
    pub(super) platform: bool,
    pub(super) alt: bool,
    pub(super) function: bool,
}

impl KeyModifiers {
    /// Whether a platform-level command shortcut must be left to the OS.
    pub(super) fn has_command(self) -> bool {
        self.control || self.platform || self.function
    }

    /// Whether the modifiers are exactly the macOS AltGr equivalent.
    ///
    /// macOS reports AltGr as Ctrl+Alt, with the layout glyph in `key_char`.
    /// Any additional command-like modifier (Cmd/Windows or Fn) keeps the
    /// combination reserved for the platform, so it is not AltGr.
    pub(super) fn is_ctrl_alt(self) -> bool {
        self.control && self.alt && !self.platform && !self.function
    }
}

/// Which end of a selectable list a `Home`/`End` key targets.
///
/// Kept as a typed payload so the edge jump is a distinct `UiAction` instead of
/// an extreme `MoveSelection` delta: the shared move path interprets a missing
/// selection by the *sign* of a delta, so `End` cannot simply use `isize::MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SelectionEdge {
    First,
    Last,
}

/// A UI intent derived from a keystroke or a mouse action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum UiAction {
    Quit,
    Authenticate,
    OpenDemoVault,
    /// `r` always retries: it maps to the same `unlock_with_auth` path as
    /// `Enter`. The binding is only gated on a failed login state; once bound,
    /// the key never means anything other than "start the login over".
    RetryLogin,
    EditAuthField(AuthField),
    EditSettingsField(SettingsField),
    FinishAuthEdit,
    FinishSearch,
    FinishSettingsEdit,
    /// Discard the in-progress auth edit and leave the field without saving.
    CancelAuthEdit,
    /// Discard the in-progress search query and leave search mode.
    CancelSearch,
    /// Discard the in-progress settings edit and leave the field.
    CancelSettingsEdit,
    /// Re-read settings.json and re-display any load warning in the status.
    RecheckSettingsWarning,
    InsertAuthText(crate::model::ZeroizingText),
    InsertSearchText(String),
    /// Append printable text to an already-confirmed vault query.
    ///
    /// Unlike `InsertSearchText` this does not re-enter search mode: `/` keeps
    /// starting a fresh search and every vault command key keeps its binding.
    InsertQueryText(String),
    InsertSettingsText(String),
    BackspaceAuth,
    BackspaceSearch,
    BackspaceSettings,
    BackspaceQuery,
    SetPanel(Panel),
    Lock,
    MoveSelection(isize),
    /// Move by a whole page (`PageUp`/`PageDown`), not by a single row.
    MoveSelectionPage(isize),
    /// Jump to the first or last selectable row (`Home`/`End`).
    MoveSelectionToEdge(SelectionEdge),
    /// Select the row at a **render-position index**, not a stable item id.
    ///
    /// `ui::render` builds each row from `visible_items()` and sends the loop
    /// `index` here on click; `ui::input` forwards it unchanged to
    /// `VaultViewState::select_index`, which resolves it against the current
    /// visible list. Both sides therefore depend on the same list snapshot.
    /// Switching to a stable id is deliberately out of scope (R2-UI-94).
    SelectRow(usize),
    ToggleFavorite,
    OpenAudit,
    /// `g` was pressed in the vault panel while no report exists yet.
    ///
    /// The mouse audit tab resolves the same case locally in `ui::render`;
    /// this intent lets the keyboard path emit the identical status through
    /// `ui::input` instead of silently doing nothing.
    AuditUnavailable,
    GeneratePassword,
    GeneratePassphrase,
    CopyPassword,
    CopyPassphrase,
    CopyTotp,
    CopySelectedPassword,
    CopySelectedUsername,
    CycleFilter,
    CycleSort,
    StartSearch,
    SaveSettings,
    DiscardSettings,
    /// Move to the vault list and select the item named by an audit finding.
    ///
    /// Also carries the reserved sentinels defined below for "focus the
    /// highlighted audit row" and "quit or warn about unsaved settings".
    FocusAuditItem(String),
    AdjustThreshold(i32),
    AdjustIdleLock(i32),
    AdjustLoginTimeout(i32),
    AdjustClipboardRestore(i32),
    /// Change one typed generator option.
    Generator(GeneratorOption),
    None,
}

/// Reserved `FocusAuditItem` id meaning "the row highlighted with Up/Down".
///
/// `UiAction` is applied by a single dispatcher in `ui::input`; a reserved id
/// lets the audit panel add commands without changing that dispatcher or its
/// exhaustive match. Real vault ids are server supplied and never collide.
pub(super) const AUDIT_SELECTED_ROW_SENTINEL: &str = "__audit_selected_row__";

/// Reserved `FocusAuditItem` id meaning "leave, or warn about unsaved edits".
///
/// Resolved by `BitwardenApp::focus_audit_item`, which owns the dirty flag and
/// can therefore decide between the warning and the existing `Quit` action.
pub(super) const QUIT_OR_WARN_SENTINEL: &str = "__quit_or_warn__";

impl UiAction {
    /// Focus the audit row currently highlighted by the keyboard.
    pub(super) fn focus_selected_audit_row() -> Self {
        Self::FocusAuditItem(AUDIT_SELECTED_ROW_SENTINEL.to_string())
    }

    /// Quit, but surface the unsaved-settings warning first when dirty.
    pub(super) fn quit_or_warn() -> Self {
        Self::FocusAuditItem(QUIT_OR_WARN_SENTINEL.to_string())
    }
}

/// The state needed to classify a keystroke, without GPUI types.
#[derive(Clone, Copy, Debug)]
pub(super) struct KeyContext<'a> {
    /// Current screen.
    pub(super) screen: Screen,
    /// Active panel while unlocked.
    pub(super) panel: Panel,
    /// The pressed key (physical/ASCII equivalent).
    pub(super) key: &'a str,
    /// The text the keystroke would insert; may be multi-character with IME.
    pub(super) key_char: Option<&'a str>,
    /// Command-like modifiers held during the keystroke.
    pub(super) modifiers: KeyModifiers,
    /// A lock-screen credential field is being edited.
    pub(super) editing_auth: bool,
    /// The vault search box is active.
    pub(super) searching: bool,
    /// A settings field is being edited.
    pub(super) editing_settings: bool,
    /// The last login attempt failed.
    pub(super) login_failed: bool,
    /// A health report is available.
    pub(super) has_audit_report: bool,
    /// The search query is not empty.
    pub(super) query_nonempty: bool,
}

/// Single-character text produced by a keystroke, if any.
///
/// `key_char` is preferred because it carries IME-composed and layout-specific
/// characters; `key` is only the ASCII/physical equivalent. A glyph is accepted
/// **only when it is exactly one character**: some backends echo a key name
/// such as `F1` into `key_char`, and inserting that multi-character string into
/// a focused field was a real bug. Genuine multi-character compositions are
/// handled separately by [`composed_text`], so they are not lost.
///
/// When no glyph is reported, a single-character physical `key` (or the `space`
/// key name) is the fallback — this is what lets Alt+<letter> insert text with
/// `key_char: None`, and it is what the Alt guard in `classify_key` tests.
fn typed_text<'a>(ctx: &KeyContext<'a>) -> Option<&'a str> {
    if let Some(text) = ctx.key_char {
        let count = text.chars().count();
        if count == 1 {
            return Some(text);
        }
        // An empty `key_char` carries no glyph, so the physical key still
        // applies. A multi-character glyph is either a composition (handled by
        // `composed_text`) or an echoed key name; never fall back to the
        // physical key in that case, or `s` would shadow "日本語".
        if count > 1 {
            return None;
        }
    }
    if ctx.key == "space" {
        return Some(" ");
    }
    (ctx.key.chars().count() == 1).then_some(ctx.key)
}

/// Whether a key name denotes a control/function key that never carries text.
///
/// Function keys are the motivating case: F1 can be reported with
/// `key = "f1"` and `key_char = "F1"`. Any `f` followed by ASCII digits counts
/// as a function-key name, not just the F1..=F24 window: a backend echoing an
/// out-of-range name such as `F0` or `F25` into `key_char` would otherwise pass
/// `composed_text` and insert that literal name into a focused field. A bare
/// `f` (no digits) remains printable text. Control and navigation names are
/// kept in the same set so a backend echoing any of them cannot insert a key
/// name into a text field. `space` is deliberately absent: it is a printable
/// key.
fn is_non_text_key_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let bare = strip_arrow_prefix(&lower);
    if is_text_cursor_key(&lower) {
        return true;
    }
    if bare.strip_prefix('f').is_some_and(|number| {
        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
    }) {
        return true;
    }
    matches!(
        bare,
        "escape"
            | "esc"
            | "enter"
            | "return"
            | "backspace"
            | "tab"
            | "delete"
            | "del"
            | "insert"
            | "ins"
            | "clear"
            | "pause"
            | "print"
            | "capslock"
            | "shift"
            | "control"
            | "alt"
            | "platform"
            | "function"
    )
}

/// Multi-character committed text, if any (IME compositions and Alt fallback).
///
/// Kept separate from [`typed_text`] so that a multi-character `key_char` which
/// merely echoes a key name (for example `"F1"`) is never inserted while
/// editing, while a genuine composition such as `"日本語"` still is — including
/// the existing Alt + multi-character fallback contract.
fn composed_text<'a>(ctx: &KeyContext<'a>) -> Option<&'a str> {
    let text = ctx.key_char?;
    if text.chars().count() <= 1 || is_non_text_key_name(ctx.key) || is_non_text_key_name(text) {
        return None;
    }
    Some(text)
}

/// Any text a focused field should receive, from one glyph or a composition.
///
/// The editing modes and the Alt guard share this helper so they cannot
/// disagree about what counts as insertable text.
fn insertable_text<'a>(ctx: &KeyContext<'a>) -> Option<&'a str> {
    // A function/control key never carries text, even if a backend echoes a
    // single character into `key_char` (`F1` -> "ñ" in some layouts).
    if is_non_text_key_name(ctx.key) || ctx.key_char.is_some_and(is_non_text_key_name) {
        return None;
    }
    typed_text(ctx).or_else(|| composed_text(ctx))
}

/// The single-character glyph a keystroke reports, before any case folding.
///
/// `key_char` carries the typed glyph (including Shift and Caps Lock results);
/// `key` is GPUI's ASCII/physical equivalent. Kept separate from
/// `command_key` because the generator's `y`/`Y` pair is deliberately
/// case-sensitive: uppercase `Y` means "copy passphrase".
fn raw_command_key<'a>(ctx: &KeyContext<'a>) -> &'a str {
    ctx.key_char
        .filter(|text| text.chars().count() == 1)
        .unwrap_or(ctx.key)
}

/// Whether a key name uses GPUI's `arrow`-prefixed spelling.
///
/// Backends differ: navigation keys arrive either as `arrowup`/`arrowdown` or
/// as plain `up`/`down`. Checking the physical `ctx.key` case-insensitively
/// keeps that spelling independent of an echoed `key_char`.
fn is_arrow_prefixed(name: &str) -> bool {
    name.get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("arrow"))
}

/// Drop GPUI's `arrow` prefix so one set of command bindings covers both
/// spellings. Input must already be lowercased; see [`is_arrow_prefixed`].
fn strip_arrow_prefix(name: &str) -> &str {
    name.strip_prefix("arrow").unwrap_or(name)
}

/// Canonical command spelling for key-name aliases.
///
/// [`is_non_text_key_name`] already accepts both spellings of Escape (`escape`
/// and `esc`) and Return (`enter` and `return`) as text-free. Command matching
/// used to accept only the long spellings, so an alias was classified as a
/// non-text key yet matched no binding and silently became `UiAction::None`
/// (R2-UI-150). Folding them here, at the single choke point shared by every
/// panel arm, keeps each alias and its canonical name indistinguishable.
/// Input must already be lowercased and arrow-prefix-free.
fn canonical_command_key(name: &str) -> &str {
    match name {
        "esc" => "escape",
        "return" => "enter",
        other => other,
    }
}

/// The key name to use for command matching.
///
/// On Linux GPUI lowercases `key` and keeps Shift characters in `key_char`,
/// so `Shift+Y` must be matched through `key_char` or `Y` never fires. Caps
/// Lock puts the same uppercase glyph in `key_char` for a plain letter press,
/// which would otherwise disable every lowercase binding; folding ASCII case
/// here keeps those bindings working. The one case-sensitive binding is
/// resolved from [`raw_command_key`] before this fold, so
/// `CopyPassword`/`CopyPassphrase` stay distinct. Arrow-prefixed navigation
/// names are normalized here, so the audit and vault row matches only need the
/// plain `up`/`down`/`pageup`/`pagedown`/`home`/`end` spellings. Escape/Return
/// aliases are folded to their canonical spellings here too (R2-UI-150), so
/// every `escape`/`enter` arm answers `esc`/`return` identically.
fn command_key<'a>(ctx: &KeyContext<'a>) -> Cow<'a, str> {
    // Alias names live in `key`. Prefer it over a one-character `key_char`
    // echo (e.g. `\r` for Return), which would otherwise hide the alias and
    // drop the keystroke through to `UiAction::None` again.
    let physical = strip_arrow_prefix(ctx.key);
    let is_alias = physical.eq_ignore_ascii_case("esc") || physical.eq_ignore_ascii_case("return");
    let raw = if is_arrow_prefixed(ctx.key) || is_alias {
        ctx.key
    } else {
        raw_command_key(ctx)
    };
    if raw.bytes().all(|byte| !byte.is_ascii_uppercase()) {
        Cow::Borrowed(canonical_command_key(strip_arrow_prefix(raw)))
    } else {
        Cow::Owned(canonical_command_key(strip_arrow_prefix(&raw.to_ascii_lowercase())).to_string())
    }
}

fn text_action(text: &str, action: fn(String) -> UiAction) -> UiAction {
    action(text.to_string())
}

/// Cursor-movement key names that must stay inert while editing text.
///
/// Matching them explicitly in each editing mode guarantees `UiAction::None`
/// even if a name becomes single-character in a future GPUI version (which
/// would otherwise make `insertable_text` insert it). This is only a
/// no-op classification: there is no real text-input widget in edit mode yet,
/// so arrow/Home/End caret movement is unsupported (R2-UI-128).
fn is_text_cursor_key(key: &str) -> bool {
    matches!(
        strip_arrow_prefix(key),
        "up" | "down" | "left" | "right" | "home" | "end" | "pageup" | "pagedown"
    )
}

/// Scroll intents for the generator and settings bodies while they are idle.
///
/// Both bodies now track a `ScrollHandle` and advertise
/// `ui::panels::PANEL_SCROLL_KEYS_HINT`. Reusing the existing
/// `MoveSelection*` intents keeps the vault and audit key tables untouched:
/// `ui::input` already dispatches them and `BitwardenApp::move_selection` /
/// `move_selection_to_edge` route by the effective panel, so the same key can
/// scroll these panels without a new action or a second dispatcher. Editing
/// modes return before this helper, so a focused text field still receives no
/// scroll action from these names.
pub(super) fn panel_scroll_action(key: &str) -> Option<UiAction> {
    match key {
        "up" => Some(UiAction::MoveSelection(-1)),
        "down" => Some(UiAction::MoveSelection(1)),
        "pageup" => Some(UiAction::MoveSelectionPage(-1)),
        "pagedown" => Some(UiAction::MoveSelectionPage(1)),
        "home" => Some(UiAction::MoveSelectionToEdge(SelectionEdge::First)),
        "end" => Some(UiAction::MoveSelectionToEdge(SelectionEdge::Last)),
        _ => None,
    }
}

/// Map a keystroke to a UI intent.
///
/// Editing modes take priority so that typing `l` into a password field does
/// not lock the vault. Keybindings with command-like modifiers are ignored so
/// they can be handled by the platform (e.g. Ctrl+C).
pub(super) fn classify_key(ctx: &KeyContext<'_>) -> UiAction {
    // A confirmed vault query is an editable text context too: `InsertQueryText`
    // and `BackspaceQuery` accept text in the vault panel after Enter/Escape.
    // Leaving `query_nonempty` out of `editing_text` dropped every Alt/AltGr
    // derived glyph before the vault fallback could insert it (R2-UI-94).
    // Scope this to the unlocked vault panel: the query is kept when the user
    // navigates away, but it is not being edited in another panel, where Alt
    // must stay inert (see the guard note below).
    let editing_query =
        ctx.query_nonempty && ctx.screen == Screen::Unlocked && ctx.panel == Panel::Vault;
    let editing_text = ctx.editing_auth || ctx.searching || ctx.editing_settings || editing_query;
    // macOS reports AltGr as Ctrl+Alt. In a text field the layout character in
    // `key_char` is the intended input, so give it priority over the command
    // guard. A bare Ctrl/Cmd/Fn (or Ctrl+Alt without a generated glyph) stays
    // suppressed even while editing.
    let altgr_text = ctx.modifiers.is_ctrl_alt()
        && editing_text
        && ctx.key_char.is_some_and(|text| !text.is_empty());
    if ctx.modifiers.has_command() && !altgr_text {
        return UiAction::None;
    }
    // Alt alone may still produce a printable layout character (e.g. Option+S
    // -> "ß"), but `insertable_text` also falls back to a single-character
    // physical `key` (and the `space` name) when no glyph is reported. The real
    // contract is therefore: allow Alt only while editing text (including a
    // confirmed vault query) and only when there is insertable text — a bare
    // one-character physical key counts even with `key_char` absent, and so
    // does a genuine multi-character IME composition. Multi-character key names
    // (F1 and friends) stay inert, and in command panels every Alt+key stays
    // inert.
    if ctx.modifiers.alt && !(editing_text && insertable_text(ctx).is_some()) {
        return UiAction::None;
    }
    let raw_key = raw_command_key(ctx);
    let command = command_key(ctx);
    let key = command.as_ref();

    if ctx.screen == Screen::Locked {
        if ctx.editing_auth {
            return match key {
                // Enter confirms; Escape cancels (the two used to share one
                // "finish" action, which gave the user no way to discard a
                // half-typed credential).
                "enter" => UiAction::FinishAuthEdit,
                "escape" => UiAction::CancelAuthEdit,
                "backspace" => UiAction::BackspaceAuth,
                // Arrow/Home/End are inert while editing: no text-input widget
                // consumes them yet, so caret movement is unsupported (see
                // TEXT_EDIT_ARROW_KEYS_HINT). No list binding here either.
                _ if is_text_cursor_key(key) => UiAction::None,
                // A control/function key is never text, whatever `key_char`
                // reports (including a stray single-character glyph).
                _ if is_non_text_key_name(key) => UiAction::None,
                _ => insertable_text(ctx).map_or(UiAction::None, |text| {
                    UiAction::InsertAuthText(crate::model::ZeroizingText::from(text))
                }),
            };
        }
        return match key {
            "escape" => UiAction::quit_or_warn(),
            "enter" => UiAction::Authenticate,
            "m" => UiAction::OpenDemoVault,
            // Guidance may say "r で再試行" only where a retry can help, but
            // the key itself is unconditional once bound: `RetryLogin` and
            // `Authenticate` share one handler, so `r` always retries rather
            // than performing a different action. Deliberately no behaviour
            // change here; only the guard's meaning is documented.
            "r" if ctx.login_failed => UiAction::RetryLogin,
            "1" => UiAction::EditAuthField(AuthField::ServerUrl),
            "2" => UiAction::EditAuthField(AuthField::Email),
            "3" => UiAction::EditAuthField(AuthField::ClientId),
            "4" => UiAction::EditAuthField(AuthField::ClientSecret),
            "5" => UiAction::EditAuthField(AuthField::MasterPassword),
            _ => UiAction::None,
        };
    }

    if ctx.searching {
        return match key {
            // Enter keeps the query and confirms it; Escape drops the query.
            "enter" => UiAction::FinishSearch,
            "escape" => UiAction::CancelSearch,
            "backspace" => UiAction::BackspaceSearch,
            // No caret widget in search mode yet, so these keys stay inert;
            // Up/Down keep their MoveSelection meaning only outside editing.
            _ if is_text_cursor_key(key) => UiAction::None,
            _ if is_non_text_key_name(key) => UiAction::None,
            _ => insertable_text(ctx).map_or(UiAction::None, |text| {
                text_action(text, UiAction::InsertSearchText)
            }),
        };
    }

    match ctx.panel {
        Panel::Audit => match key {
            "escape" => UiAction::quit_or_warn(),
            // The audit rows are navigated with the same up/down intent as the
            // vault list; `BitwardenApp::move_selection` routes it by panel.
            "up" => UiAction::MoveSelection(-1),
            "down" => UiAction::MoveSelection(1),
            // Page/Home/End reuse the list-movement intent but carry their own
            // actions, so single-row Up/Down keep their existing binding and
            // `ui::input` can translate the paging into a larger move.
            "pageup" => UiAction::MoveSelectionPage(-1),
            "pagedown" => UiAction::MoveSelectionPage(1),
            "home" => UiAction::MoveSelectionToEdge(SelectionEdge::First),
            "end" => UiAction::MoveSelectionToEdge(SelectionEdge::Last),
            "enter" => UiAction::focus_selected_audit_row(),
            "g" => UiAction::SetPanel(Panel::Vault),
            "l" => UiAction::Lock,
            // Direct jumps to the other unlocked panels, using the same
            // `n`/`c` spellings as the vault list. The panel's own `g`/`l`
            // bindings above stay intact instead of being swapped for them.
            "n" => UiAction::SetPanel(Panel::Generator),
            "c" => UiAction::SetPanel(Panel::Settings),
            _ => UiAction::None,
        },
        Panel::Generator => {
            if ctx.editing_settings {
                // The generator shares the settings edit flag with the
                // settings panel. Escape cancels the field there too; every
                // other key stays inert (no generator text-input mode).
                return if key == "escape" {
                    UiAction::CancelSettingsEdit
                } else {
                    UiAction::None
                };
            }
            // The one deliberately case-sensitive binding: `Y` copies the
            // passphrase while `y` copies the password. `command_key` folds
            // ASCII case so Caps Lock cannot disable the other letter
            // commands, so settle this pair from the un-folded glyph first.
            // Both spellings stay reachable (Caps Lock inverts which physical
            // press produces `Y`).
            if raw_key == "Y" {
                return UiAction::CopyPassphrase;
            }
            // The generator body tracks a `ScrollHandle`; idle navigation keys
            // scroll it through the same intents the list panels use, instead
            // of falling through to `UiAction::None`.
            if let Some(action) = panel_scroll_action(key) {
                return action;
            }
            match key {
                "escape" => UiAction::quit_or_warn(),
                "n" => UiAction::SetPanel(Panel::Vault),
                // Direct jump using the same `c` spelling as the vault and
                // audit panels. `n` deliberately keeps its existing
                // "back to vault" meaning, so no binding is swapped here.
                "c" => UiAction::SetPanel(Panel::Settings),
                "l" => UiAction::Lock,
                "p" => UiAction::GeneratePassword,
                "h" => UiAction::GeneratePassphrase,
                "y" => UiAction::CopyPassword,
                // Fallback if case folding is ever removed: the raw uppercase
                // glyph above already covers it today.
                "Y" => UiAction::CopyPassphrase,
                "1" => UiAction::Generator(GeneratorOption::Lowercase),
                "2" => UiAction::Generator(GeneratorOption::Uppercase),
                "3" => UiAction::Generator(GeneratorOption::Digits),
                "4" => UiAction::Generator(GeneratorOption::Symbols),
                "5" => UiAction::Generator(GeneratorOption::AvoidAmbiguous),
                "6" => UiAction::Generator(GeneratorOption::Capitalize),
                "7" => UiAction::Generator(GeneratorOption::IncludeNumber),
                "+" | "=" => UiAction::Generator(GeneratorOption::LengthUp),
                "-" | "_" => UiAction::Generator(GeneratorOption::LengthDown),
                "," => UiAction::Generator(GeneratorOption::Separator),
                // Options are in-memory edits too: `w` persists them through
                // the same `save_settings` path the settings panel uses.
                "w" => UiAction::SaveSettings,
                "d" => UiAction::DiscardSettings,
                _ => UiAction::None,
            }
        }
        Panel::Settings => {
            if ctx.editing_settings {
                // Input-only mode: even `w`, `c`, `l`, `d`, `+`/`-`, `1`-`6`
                // and `i`/`u` are literal text so a URL or email can contain
                // them, and no threshold/generator setting is adjusted.
                // Saving is an explicit action available only after
                // Enter/Escape confirms the field (mirrored by the inline
                // hint in `ui::panels::settings_panel_key_hint`).
                return match key {
                    // Enter confirms the field; Escape restores its previous
                    // value. Other keys stay literal text exactly as before.
                    "enter" => UiAction::FinishSettingsEdit,
                    "escape" => UiAction::CancelSettingsEdit,
                    "backspace" => UiAction::BackspaceSettings,
                    // Same contract as auth/search editing: inert because there
                    // is no caret widget yet, so no vault-list navigation while
                    // typing.
                    _ if is_text_cursor_key(key) => UiAction::None,
                    _ if is_non_text_key_name(key) => UiAction::None,
                    _ => insertable_text(ctx).map_or(UiAction::None, |text| {
                        text_action(text, UiAction::InsertSettingsText)
                    }),
                };
            }
            // Once the field is confirmed, these keys scroll the settings body
            // (which tracks a `ScrollHandle`) instead of inserting text.
            if let Some(action) = panel_scroll_action(key) {
                return action;
            }
            match key {
                "escape" => UiAction::quit_or_warn(),
                "c" => UiAction::SetPanel(Panel::Vault),
                // Direct jump using the same `n` spelling as the vault and
                // audit panels. `c` deliberately keeps its existing
                // "back to vault" meaning, so no binding is swapped here.
                "n" => UiAction::SetPanel(Panel::Generator),
                "l" => UiAction::Lock,
                "d" => UiAction::DiscardSettings,
                "1" => UiAction::EditSettingsField(SettingsField::ServerUrl),
                "2" => UiAction::EditSettingsField(SettingsField::Email),
                // These keys are bound only in a settings-owning panel. The
                // report they recompute must not replace that panel's status
                // (see `audit_refresh_status_for_panel` in `ui::app`).
                "+" | "=" => UiAction::AdjustThreshold(1),
                "-" | "_" => UiAction::AdjustThreshold(-1),
                "i" => UiAction::AdjustIdleLock(1),
                "u" => UiAction::AdjustIdleLock(-1),
                "3" => UiAction::AdjustLoginTimeout(1),
                "4" => UiAction::AdjustLoginTimeout(-1),
                "5" => UiAction::AdjustClipboardRestore(1),
                "6" => UiAction::AdjustClipboardRestore(-1),
                "w" => UiAction::SaveSettings,
                "r" => UiAction::RecheckSettingsWarning,
                _ => UiAction::None,
            }
        }
        Panel::Vault => match key {
            "escape" => UiAction::quit_or_warn(),
            "up" => UiAction::MoveSelection(-1),
            "down" => UiAction::MoveSelection(1),
            "pageup" => UiAction::MoveSelectionPage(-1),
            "pagedown" => UiAction::MoveSelectionPage(1),
            "home" => UiAction::MoveSelectionToEdge(SelectionEdge::First),
            "end" => UiAction::MoveSelectionToEdge(SelectionEdge::Last),
            "l" => UiAction::Lock,
            "t" => UiAction::CycleFilter,
            "s" => UiAction::CycleSort,
            "f" => UiAction::ToggleFavorite,
            "y" => UiAction::CopyTotp,
            "p" => UiAction::CopySelectedPassword,
            "u" => UiAction::CopySelectedUsername,
            "g" if ctx.has_audit_report => UiAction::OpenAudit,
            // No report yet: still answer the key with the same explanation
            // the mouse audit tab gives, instead of an inert `UiAction::None`.
            "g" => UiAction::AuditUnavailable,
            "n" => UiAction::SetPanel(Panel::Generator),
            "c" => UiAction::SetPanel(Panel::Settings),
            "/" => UiAction::StartSearch,
            // These two confirmed-query branches are the keys named by
            // `CONFIRMED_QUERY_REEDIT_HINT` in the post-confirm status.
            "backspace" if ctx.query_nonempty => UiAction::BackspaceQuery,
            // A confirmed query stays editable with the same insertable-text
            // rule as the search mode. `/` is matched above, so re-pressing it
            // still starts a *fresh* search instead of appending a slash, and
            // every command key above keeps its existing vault binding: only
            // non-command characters reach the query, hence "コマンド文字を除く"
            // in `CONFIRMED_QUERY_REEDIT_HINT`.
            _ if ctx.query_nonempty => insertable_text(ctx).map_or(UiAction::None, |text| {
                text_action(text, UiAction::InsertQueryText)
            }),
            _ => UiAction::None,
        },
    }
}

#[cfg(test)]
#[path = "keys_tests/mod.rs"]
mod tests;
