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
#[path = "keys_tests.rs"]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod alt_text_tests {
    use super::*;

    fn auth_ctx<'a>(key: &'a str, key_char: Option<&'a str>, alt: bool) -> KeyContext<'a> {
        KeyContext {
            screen: Screen::Locked,
            panel: Panel::Vault,
            key,
            key_char,
            modifiers: KeyModifiers {
                alt,
                ..KeyModifiers::default()
            },
            editing_auth: true,
            searching: false,
            editing_settings: false,
            login_failed: false,
            has_audit_report: false,
            query_nonempty: false,
        }
    }

    #[::core::prelude::v1::test]
    fn alt_printable_character_is_inserted_into_the_auth_field() {
        // Option+S on a layout without `s` produces `ß` in `key_char` while
        // `key` stays the physical character. The Alt guard must let it
        // through while editing, and the auth fallback must insert the
        // composed text instead of the ASCII key.
        let ctx = auth_ctx("s", Some("ß"), true);
        assert_eq!(classify_key(&ctx), UiAction::InsertAuthText("ß".into()));

        // The same composed text without Alt follows the same insert path.
        let ctx = auth_ctx("s", Some("ß"), false);
        assert_eq!(classify_key(&ctx), UiAction::InsertAuthText("ß".into()));

        // Multi-character IME text is inserted whole while editing auth.
        let ctx = auth_ctx("unknown", Some("日本語"), true);
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertAuthText("日本語".into())
        );
    }

    #[::core::prelude::v1::test]
    fn insert_auth_text_redacts_secret_in_debug() {
        let action = UiAction::InsertAuthText("s3cr3t-pass".into());
        let rendered = format!("{action:?}");
        assert!(!rendered.contains("s3cr3t-pass"), "{rendered}");
        assert!(rendered.contains("[redacted]"), "{rendered}");
    }

    #[::core::prelude::v1::test]
    fn alt_without_printable_text_stays_inert_in_the_auth_field() {
        // These key names produce no text, so the guard keeps them inert even
        // while an auth field is focused.
        for key in ["enter", "backspace", "up", "arrowleft"] {
            let ctx = auth_ctx(key, None, true);
            assert_eq!(classify_key(&ctx), UiAction::None, "auth/{key}");
        }
    }

    #[::core::prelude::v1::test]
    fn alt_printable_text_outside_editing_does_not_reach_the_auth_insert_path() {
        // Outside editing modes Alt stays inert even with a printable glyph,
        // so the guard never leaks into command panels.
        let mut ctx = auth_ctx("s", Some("ß"), true);
        ctx.editing_auth = false;
        assert_eq!(classify_key(&ctx), UiAction::None);

        ctx.screen = Screen::Unlocked;
        ctx.panel = Panel::Generator;
        assert_eq!(classify_key(&ctx), UiAction::None);

        ctx.panel = Panel::Settings;
        assert_eq!(classify_key(&ctx), UiAction::None);
    }

    #[::core::prelude::v1::test]
    fn ctrl_alt_layout_glyph_is_inserted_in_every_editing_mode() {
        // macOS AltGr arrives as Ctrl+Alt with the composed glyph in
        // `key_char`; it must reach the same insert path as plain Alt text.
        let mut ctx = auth_ctx("s", Some("ß"), false);
        ctx.modifiers = KeyModifiers {
            control: true,
            alt: true,
            ..KeyModifiers::default()
        };
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertAuthText("ß".into()),
            "auth"
        );

        ctx.screen = Screen::Unlocked;
        ctx.editing_auth = false;
        ctx.searching = true;
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertSearchText("ß".into()),
            "search"
        );

        ctx.searching = false;
        ctx.panel = Panel::Settings;
        ctx.editing_settings = true;
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertSettingsText("ß".into()),
            "settings"
        );
    }

    #[::core::prelude::v1::test]
    fn ctrl_alt_without_a_glyph_or_outside_editing_is_inert() {
        let ctrl_alt = KeyModifiers {
            control: true,
            alt: true,
            ..KeyModifiers::default()
        };
        let mut ctx = auth_ctx("l", None, false);
        ctx.modifiers = ctrl_alt;
        assert_eq!(
            classify_key(&ctx),
            UiAction::None,
            "without key_char the physical key must not be inserted"
        );

        ctx.key_char = Some("ß");
        ctx.editing_auth = false;
        assert_eq!(classify_key(&ctx), UiAction::None, "outside editing");

        ctx.editing_auth = true;
        for extra in [
            KeyModifiers {
                platform: true,
                ..ctrl_alt
            },
            KeyModifiers {
                function: true,
                ..ctrl_alt
            },
        ] {
            ctx.modifiers = extra;
            assert_eq!(classify_key(&ctx), UiAction::None, "{extra:?}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod cursor_key_tests {
    use super::*;

    /// Every name accepted by `is_text_cursor_key`, including both the bare
    /// and the `arrow`-prefixed spellings plus Home/End/PageUp/PageDown.
    const CURSOR_KEYS: &[&str] = &[
        "up",
        "down",
        "left",
        "right",
        "arrowup",
        "arrowdown",
        "arrowleft",
        "arrowright",
        "home",
        "end",
        "pageup",
        "pagedown",
    ];

    #[::core::prelude::v1::test]
    fn is_text_cursor_key_covers_every_native_name() {
        for key in CURSOR_KEYS {
            assert!(
                is_text_cursor_key(key),
                "{key} must stay inert while editing"
            );
        }
        for key in ["enter", "escape", "backspace", "a", "", "f1"] {
            assert!(
                !is_text_cursor_key(key),
                "{key} must not be treated as a cursor key"
            );
        }
    }

    #[::core::prelude::v1::test]
    fn arrow_key_hint_states_caret_movement_is_unsupported() {
        // R2-UI-128: the old copy claimed GPUI text input owned the caret, but
        // edit mode has no real text-input widget. The hint must say "未対応"
        // instead, while keeping the shared "入力中:" prefix and the key names
        // that other modules' tests and inline hints rely on.
        let hint = TEXT_EDIT_ARROW_KEYS_HINT;
        assert!(hint.starts_with("入力中:"), "{hint}");
        assert!(hint.contains("矢印キー"), "{hint}");
        assert!(hint.contains("Home/End"), "{hint}");
        assert!(hint.contains("未対応"), "{hint}");
        assert!(
            !hint.contains("に任せています"),
            "the hint must not claim GPUI text input handles the keys: {hint}"
        );
        assert!(hint.contains("保証"), "{hint}");
    }

    #[::core::prelude::v1::test]
    fn arrow_key_hint_announces_pageup_pagedown_as_unsupported() {
        // R2-UI-139: `PageUp`/`PageDown` are already classified as inert while
        // editing (see `is_text_cursor_key` and `paging_keys_stay_unbound_in_every_editing_mode`),
        // so the user-facing hint must announce that disabling instead of
        // listing only arrows/Home/End (R2-UI-128).
        let hint = TEXT_EDIT_ARROW_KEYS_HINT;
        assert!(
            hint.contains("PageUp/PageDown"),
            "the hint must announce PageUp/PageDown as unsupported while editing: {hint}"
        );
    }

    #[::core::prelude::v1::test]
    fn every_cursor_key_stays_unbound_in_all_editing_modes() {
        // Inert classification, not caret handling: there is no text-input
        // widget in edit mode yet. A multi-character key must also never fall
        // through to `insertable_text`, which would insert e.g. "arrowup" as
        // literal text in a field.
        for key in CURSOR_KEYS {
            let mut ctx = KeyContext {
                screen: Screen::Locked,
                panel: Panel::Vault,
                key,
                key_char: None,
                modifiers: KeyModifiers::default(),
                editing_auth: true,
                searching: false,
                editing_settings: false,
                login_failed: false,
                has_audit_report: false,
                query_nonempty: false,
            };
            assert_eq!(classify_key(&ctx), UiAction::None, "auth/{key}");

            ctx.editing_auth = false;
            ctx.screen = Screen::Unlocked;
            ctx.searching = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "search/{key}");

            ctx.searching = false;
            ctx.panel = Panel::Settings;
            ctx.editing_settings = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/{key}");

            // The generator shares the settings edit flag: its early return
            // must also suppress the new scroll bindings.
            ctx.panel = Panel::Generator;
            assert_eq!(classify_key(&ctx), UiAction::None, "generator/{key}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod page_navigation_key_tests {
    use super::*;

    fn panel_ctx(panel: Panel, key: &str) -> KeyContext<'_> {
        KeyContext {
            screen: Screen::Unlocked,
            panel,
            key,
            key_char: None,
            modifiers: KeyModifiers::default(),
            editing_auth: false,
            searching: false,
            editing_settings: false,
            login_failed: false,
            has_audit_report: true,
            query_nonempty: false,
        }
    }

    #[::core::prelude::v1::test]
    fn vault_and_audit_own_page_home_and_end_keys() {
        for panel in [Panel::Vault, Panel::Audit] {
            for (key, expected) in [
                ("pageup", UiAction::MoveSelectionPage(-1)),
                ("pagedown", UiAction::MoveSelectionPage(1)),
                ("home", UiAction::MoveSelectionToEdge(SelectionEdge::First)),
                ("end", UiAction::MoveSelectionToEdge(SelectionEdge::Last)),
            ] {
                assert_eq!(
                    classify_key(&panel_ctx(panel, key)),
                    expected,
                    "{panel:?}/{key}"
                );
            }
        }
    }

    #[::core::prelude::v1::test]
    fn paging_reaches_scrollable_panels_without_changing_list_keys() {
        for panel in [Panel::Vault, Panel::Audit] {
            assert_eq!(
                classify_key(&panel_ctx(panel, "up")),
                UiAction::MoveSelection(-1),
                "{panel:?}/up"
            );
            assert_eq!(
                classify_key(&panel_ctx(panel, "down")),
                UiAction::MoveSelection(1),
                "{panel:?}/down"
            );
        }
        // The generator and settings bodies track a `ScrollHandle` too, so the
        // page/edge keys reuse the list intents to scroll them. Both key tables
        // above remain byte-for-byte unchanged.
        for panel in [Panel::Generator, Panel::Settings] {
            for (key, expected) in [
                ("up", UiAction::MoveSelection(-1)),
                ("down", UiAction::MoveSelection(1)),
                ("pageup", UiAction::MoveSelectionPage(-1)),
                ("pagedown", UiAction::MoveSelectionPage(1)),
                ("home", UiAction::MoveSelectionToEdge(SelectionEdge::First)),
                ("end", UiAction::MoveSelectionToEdge(SelectionEdge::Last)),
            ] {
                assert_eq!(
                    classify_key(&panel_ctx(panel, key)),
                    expected,
                    "{panel:?}/{key}"
                );
            }
        }
    }

    #[::core::prelude::v1::test]
    fn paging_keys_stay_unbound_in_every_editing_mode() {
        for key in ["pageup", "pagedown", "home", "end"] {
            let mut ctx = panel_ctx(Panel::Vault, key);
            ctx.searching = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "search/{key}");

            ctx.searching = false;
            ctx.panel = Panel::Settings;
            ctx.editing_settings = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/{key}");

            // The generator's editing guard returns before the scroll helper.
            ctx.panel = Panel::Generator;
            assert_eq!(classify_key(&ctx), UiAction::None, "generator/{key}");

            ctx.editing_settings = false;
            ctx.screen = Screen::Locked;
            ctx.editing_auth = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "auth/{key}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod single_character_text_tests {
    use super::*;

    fn editing_ctx<'a>(key: &'a str, key_char: Option<&'a str>) -> KeyContext<'a> {
        KeyContext {
            screen: Screen::Locked,
            panel: Panel::Vault,
            key,
            key_char,
            modifiers: KeyModifiers::default(),
            editing_auth: true,
            searching: false,
            editing_settings: false,
            login_failed: false,
            has_audit_report: false,
            query_nonempty: false,
        }
    }

    #[::core::prelude::v1::test]
    fn typed_text_accepts_only_a_single_character_glyph() {
        let ctx = editing_ctx("s", Some("ß"));
        assert_eq!(typed_text(&ctx), Some("ß"));

        // A multi-character `key_char` is never a single glyph: neither an
        // echoed function-key name nor a genuine IME commit.
        assert_eq!(typed_text(&editing_ctx("f1", Some("F1"))), None);
        assert_eq!(typed_text(&editing_ctx("unknown", Some("日本語"))), None);

        // The physical-key and `space` fallbacks are unchanged.
        assert_eq!(typed_text(&editing_ctx("x", None)), Some("x"));
        assert_eq!(typed_text(&editing_ctx("space", None)), Some(" "));
        assert_eq!(typed_text(&editing_ctx("x", Some(""))), Some("x"));
    }

    #[::core::prelude::v1::test]
    fn non_text_key_names_cover_function_and_control_keys() {
        for name in [
            "f1",
            "F1",
            "f2",
            "F12",
            "f24",
            "escape",
            "Enter",
            "backspace",
            "pageup",
            "arrowleft",
        ] {
            assert!(is_non_text_key_name(name), "{name} must carry no text");
        }
        for name in ["space", "a", "unknown", "日本語"] {
            assert!(
                !is_non_text_key_name(name),
                "{name} must not be treated as a control key"
            );
        }
    }

    #[::core::prelude::v1::test]
    fn out_of_range_function_key_names_are_non_text() {
        // The old F1..=F24 window let an echoed `F0`/`F25` reach `composed_text`
        // and be inserted as a literal into a focused field.
        for name in [
            "f0", "F0", "f25", "F25", "f30", "f35", "f99", "f000", "arrowf25",
        ] {
            assert!(is_non_text_key_name(name), "{name} must carry no text");
        }
        // A bare `f` and names that merely start with `f` remain printable.
        for name in ["f", "F", "field", "f1a", "space", "日本語"] {
            assert!(
                !is_non_text_key_name(name),
                "{name} must not be treated as a control key"
            );
        }
    }

    #[::core::prelude::v1::test]
    fn out_of_range_function_keys_never_insert_text_while_editing() {
        for (key, key_char) in [
            ("f0", Some("F0")),
            ("f25", Some("F25")),
            ("F25", Some("f25")),
            ("f0", None),
        ] {
            let mut ctx = editing_ctx(key, key_char);
            assert_eq!(composed_text(&ctx), None, "{key}/{key_char:?}");
            assert_eq!(insertable_text(&ctx), None, "{key}/{key_char:?}");

            assert_eq!(classify_key(&ctx), UiAction::None, "auth/{key}");

            ctx.editing_auth = false;
            ctx.screen = Screen::Unlocked;
            ctx.searching = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "search/{key}");

            ctx.searching = false;
            ctx.panel = Panel::Settings;
            ctx.editing_settings = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/{key}");

            // Alt must not revive the echoed key name through the text fallback.
            ctx.modifiers.alt = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/alt/{key}");
        }
    }

    #[::core::prelude::v1::test]
    fn every_enumerated_non_text_key_name_is_non_text() {
        // Mirrors the complete list in `is_non_text_key_name`'s `matches!`:
        // every name enumerated there must be classified as carrying no text.
        for name in [
            "escape",
            "esc",
            "enter",
            "return",
            "backspace",
            "tab",
            "delete",
            "del",
            "insert",
            "ins",
            "clear",
            "pause",
            "print",
            "capslock",
            "shift",
            "control",
            "alt",
            "platform",
            "function",
        ] {
            assert!(is_non_text_key_name(name), "{name} must carry no text");
        }
    }

    #[::core::prelude::v1::test]
    fn composed_text_keeps_ime_and_alt_text_but_rejects_key_names() {
        for key in ["unknown", "s"] {
            let ctx = editing_ctx(key, Some("日本語"));
            assert_eq!(composed_text(&ctx), Some("日本語"), "key={key}");
            assert_eq!(insertable_text(&ctx), Some("日本語"), "key={key}");
        }
        for (key, key_char) in [
            ("f1", Some("F1")),
            ("F1", Some("F1")),
            ("f12", Some("f12")),
            ("unknown", Some("F1")),
            ("f1", None),
        ] {
            let ctx = editing_ctx(key, key_char);
            assert_eq!(composed_text(&ctx), None, "{key}/{key_char:?}");
            assert_eq!(insertable_text(&ctx), None, "{key}/{key_char:?}");
        }
    }

    #[::core::prelude::v1::test]
    fn function_keys_are_inert_in_every_editing_mode() {
        for (key, key_char) in [
            ("f1", Some("F1")),
            ("f1", Some("f1")),
            ("f1", None),
            ("F1", Some("F1")),
            ("f12", Some("F12")),
            // Even a stray single-character glyph on a function key stays inert.
            ("f1", Some("\u{f1}")),
        ] {
            let mut ctx = editing_ctx(key, key_char);
            assert_eq!(classify_key(&ctx), UiAction::None, "auth/{key}");

            ctx.editing_auth = false;
            ctx.screen = Screen::Unlocked;
            ctx.searching = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "search/{key}");

            ctx.searching = false;
            ctx.panel = Panel::Settings;
            ctx.editing_settings = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/{key}");

            // Alt must not revive a function key through the text fallback.
            ctx.modifiers.alt = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/alt/{key}");
        }
    }

    #[::core::prelude::v1::test]
    fn alt_multi_character_text_still_reaches_every_editing_mode() {
        let mut ctx = editing_ctx("unknown", Some("日本語"));
        ctx.modifiers.alt = true;
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertAuthText("日本語".into())
        );

        ctx.editing_auth = false;
        ctx.screen = Screen::Unlocked;
        ctx.searching = true;
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertSearchText("日本語".into())
        );

        ctx.searching = false;
        ctx.panel = Panel::Settings;
        ctx.editing_settings = true;
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertSettingsText("日本語".into())
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod r2_ui_110_tests {
    use super::*;

    fn nav_ctx(key: &str) -> KeyContext<'_> {
        KeyContext {
            screen: Screen::Unlocked,
            panel: Panel::Vault,
            key,
            key_char: None,
            modifiers: KeyModifiers::default(),
            editing_auth: false,
            searching: false,
            editing_settings: false,
            login_failed: false,
            has_audit_report: true,
            query_nonempty: false,
        }
    }

    #[::core::prelude::v1::test]
    fn arrow_prefixed_names_drive_vault_row_movement() {
        // Backends that spell navigation keys with an `arrow` prefix used to
        // fall through to `UiAction::None` in both list panels.
        for (key, delta) in [
            ("up", -1),
            ("down", 1),
            ("arrowup", -1),
            ("arrowdown", 1),
            ("ArrowUp", -1),
            ("ArrowDown", 1),
        ] {
            assert_eq!(
                classify_key(&nav_ctx(key)),
                UiAction::MoveSelection(delta),
                "vault/{key}"
            );
        }

        // Page/Home/End keep their dedicated actions under the same prefix.
        assert_eq!(
            classify_key(&nav_ctx("arrowpageup")),
            UiAction::MoveSelectionPage(-1)
        );
        assert_eq!(
            classify_key(&nav_ctx("arrowpagedown")),
            UiAction::MoveSelectionPage(1)
        );
        assert_eq!(
            classify_key(&nav_ctx("arrowhome")),
            UiAction::MoveSelectionToEdge(SelectionEdge::First)
        );
        assert_eq!(
            classify_key(&nav_ctx("arrowend")),
            UiAction::MoveSelectionToEdge(SelectionEdge::Last)
        );
    }

    #[::core::prelude::v1::test]
    fn arrow_prefixed_names_drive_audit_row_movement() {
        let mut ctx = nav_ctx("arrowup");
        ctx.panel = Panel::Audit;
        assert_eq!(classify_key(&ctx), UiAction::MoveSelection(-1));
        ctx.key = "ArrowDown";
        assert_eq!(classify_key(&ctx), UiAction::MoveSelection(1));
    }

    #[::core::prelude::v1::test]
    fn editing_modes_keep_arrow_prefixed_keys_inert() {
        // Normalizing the command name must not add a list-movement binding:
        // editing modes keep these keys inert (no caret widget yet, R2-UI-128).
        for key in ["arrowup", "ArrowDown", "arrowleft"] {
            let mut ctx = nav_ctx(key);
            ctx.searching = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "search/{key}");

            ctx.searching = false;
            ctx.panel = Panel::Settings;
            ctx.editing_settings = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "settings/{key}");
        }
    }

    #[::core::prelude::v1::test]
    fn confirmed_query_hint_matches_the_reedit_bindings() {
        let hint = CONFIRMED_QUERY_REEDIT_HINT;
        assert!(hint.contains("Backspace"), "{hint}");
        assert!(hint.contains("文字入力（コマンド文字を除く）"), "{hint}");

        let mut ctx = nav_ctx("backspace");
        ctx.query_nonempty = true;
        assert_eq!(classify_key(&ctx), UiAction::BackspaceQuery);
        ctx.key = "a";
        assert_eq!(classify_key(&ctx), UiAction::InsertQueryText("a".into()));

        // Command characters keep their vault bindings even with a confirmed
        // query instead of being inserted, so the hint excludes them.
        ctx.key = "l";
        assert_eq!(classify_key(&ctx), UiAction::Lock);
        ctx.key = "/";
        assert_eq!(classify_key(&ctx), UiAction::StartSearch);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod r2_ui_119_tests {
    use super::*;

    fn panel_ctx(panel: Panel, key: &str) -> KeyContext<'_> {
        KeyContext {
            screen: Screen::Unlocked,
            panel,
            key,
            key_char: None,
            modifiers: KeyModifiers::default(),
            editing_auth: false,
            searching: false,
            editing_settings: false,
            login_failed: false,
            has_audit_report: true,
            query_nonempty: false,
        }
    }

    #[::core::prelude::v1::test]
    fn generator_c_jumps_to_settings_without_shadowing_existing_keys() {
        assert_eq!(
            classify_key(&panel_ctx(Panel::Generator, "c")),
            UiAction::SetPanel(Panel::Settings),
            "generator/c must open settings directly"
        );

        // `n` still means "back to vault", and every generator-own command
        // keeps its existing spelling.
        for (key, expected) in [
            ("n", UiAction::SetPanel(Panel::Vault)),
            ("l", UiAction::Lock),
            ("p", UiAction::GeneratePassword),
            ("h", UiAction::GeneratePassphrase),
            ("y", UiAction::CopyPassword),
            ("Y", UiAction::CopyPassphrase),
            ("w", UiAction::SaveSettings),
            ("d", UiAction::DiscardSettings),
        ] {
            assert_eq!(
                classify_key(&panel_ctx(Panel::Generator, key)),
                expected,
                "generator/{key}"
            );
        }
    }

    #[::core::prelude::v1::test]
    fn settings_n_jumps_to_generator_without_shadowing_existing_keys() {
        assert_eq!(
            classify_key(&panel_ctx(Panel::Settings, "n")),
            UiAction::SetPanel(Panel::Generator),
            "settings/n must open the generator directly"
        );

        // `c` still means "back to vault", and every settings-own command
        // keeps its existing spelling.
        for (key, expected) in [
            ("c", UiAction::SetPanel(Panel::Vault)),
            ("l", UiAction::Lock),
            ("d", UiAction::DiscardSettings),
            ("w", UiAction::SaveSettings),
            ("i", UiAction::AdjustIdleLock(1)),
            ("u", UiAction::AdjustIdleLock(-1)),
            ("1", UiAction::EditSettingsField(SettingsField::ServerUrl)),
            ("2", UiAction::EditSettingsField(SettingsField::Email)),
        ] {
            assert_eq!(
                classify_key(&panel_ctx(Panel::Settings, key)),
                expected,
                "settings/{key}"
            );
        }
    }

    #[::core::prelude::v1::test]
    fn caps_lock_glyphs_keep_the_new_panel_jumps_bound() {
        // `command_key` folds ASCII case, so a Caps Lock glyph must not
        // disable either new jump.
        let mut ctx = panel_ctx(Panel::Generator, "y");
        ctx.key_char = Some("C");
        assert_eq!(
            classify_key(&ctx),
            UiAction::SetPanel(Panel::Settings),
            "generator/C"
        );

        let mut ctx = panel_ctx(Panel::Settings, "y");
        ctx.key_char = Some("N");
        assert_eq!(
            classify_key(&ctx),
            UiAction::SetPanel(Panel::Generator),
            "settings/N"
        );
    }

    #[::core::prelude::v1::test]
    fn editing_modes_do_not_expose_the_new_panel_jumps() {
        // The generator's settings-edit guard returns early for every key.
        let mut ctx = panel_ctx(Panel::Generator, "c");
        ctx.editing_settings = true;
        assert_eq!(classify_key(&ctx), UiAction::None, "generator editing/c");

        // While a settings field is focused, `n` is literal text rather than
        // a panel jump, like every other printable command character.
        let mut ctx = panel_ctx(Panel::Settings, "n");
        ctx.editing_settings = true;
        assert_eq!(
            classify_key(&ctx),
            UiAction::InsertSettingsText("n".into()),
            "settings editing/n"
        );
    }

    #[::core::prelude::v1::test]
    fn command_modifiers_still_suppress_the_new_panel_jumps() {
        for (panel, key) in [(Panel::Generator, "c"), (Panel::Settings, "n")] {
            let mut ctx = panel_ctx(panel, key);
            ctx.modifiers.control = true;
            assert_eq!(classify_key(&ctx), UiAction::None, "{panel:?}/ctrl+{key}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod r2_ui_150_tests {
    use super::*;

    fn ctx(key: &str) -> KeyContext<'_> {
        KeyContext {
            screen: Screen::Unlocked,
            panel: Panel::Vault,
            key,
            key_char: None,
            modifiers: KeyModifiers::default(),
            editing_auth: false,
            searching: false,
            editing_settings: false,
            login_failed: false,
            has_audit_report: true,
            query_nonempty: false,
        }
    }

    /// Pin the canonical action, then require the alias to produce exactly the
    /// same action from the same state (so a shared wrong action cannot pass).
    fn assert_alias_matches<'a>(mut canonical: KeyContext<'a>, alias: &'a str, expected: UiAction) {
        let canonical_action = classify_key(&canonical);
        assert_eq!(canonical_action, expected, "canonical/{0}", canonical.key);
        canonical.key = alias;
        assert_eq!(classify_key(&canonical), canonical_action, "alias/{alias}");
    }

    #[::core::prelude::v1::test]
    fn alias_names_normalize_at_the_command_choke_point() {
        assert_eq!(&*command_key(&ctx("esc")), "escape");
        assert_eq!(&*command_key(&ctx("ESC")), "escape");
        assert_eq!(&*command_key(&ctx("return")), "enter");
        assert_eq!(&*command_key(&ctx("RETURN")), "enter");
        // A single-character key_char echo must not hide the alias.
        let mut echoed = ctx("return");
        echoed.key_char = Some("\r");
        assert_eq!(&*command_key(&echoed), "enter");
        // Existing normalization and canonical names are unchanged.
        assert_eq!(&*command_key(&ctx("ArrowUp")), "up");
        assert_eq!(&*command_key(&ctx("escape")), "escape");
        assert_eq!(&*command_key(&ctx("enter")), "enter");
    }

    #[::core::prelude::v1::test]
    fn esc_answers_every_escape_binding() {
        let mut auth = ctx("escape");
        auth.screen = Screen::Locked;
        auth.editing_auth = true;
        assert_alias_matches(auth, "esc", UiAction::CancelAuthEdit);

        let mut locked = ctx("escape");
        locked.screen = Screen::Locked;
        assert_alias_matches(locked, "esc", UiAction::quit_or_warn());

        let mut search = ctx("escape");
        search.searching = true;
        assert_alias_matches(search, "esc", UiAction::CancelSearch);

        let mut settings_editing = ctx("escape");
        settings_editing.panel = Panel::Settings;
        settings_editing.editing_settings = true;
        assert_alias_matches(settings_editing, "esc", UiAction::CancelSettingsEdit);

        // The generator shares the settings edit flag: Escape cancels there
        // too, while other keys stay inert (pinned in keys_tests.rs).
        let mut generator_editing = ctx("escape");
        generator_editing.panel = Panel::Generator;
        generator_editing.editing_settings = true;
        assert_alias_matches(generator_editing, "esc", UiAction::CancelSettingsEdit);

        for panel in [
            Panel::Audit,
            Panel::Generator,
            Panel::Settings,
            Panel::Vault,
        ] {
            let mut panel_ctx = ctx("escape");
            panel_ctx.panel = panel;
            assert_alias_matches(panel_ctx, "esc", UiAction::quit_or_warn());
        }

        // A confirmed query still resolves Escape before the insert fallback.
        let mut confirmed = ctx("escape");
        confirmed.query_nonempty = true;
        assert_alias_matches(confirmed, "esc", UiAction::quit_or_warn());
    }

    #[::core::prelude::v1::test]
    fn return_answers_every_enter_binding() {
        let mut auth = ctx("enter");
        auth.screen = Screen::Locked;
        auth.editing_auth = true;
        assert_alias_matches(auth, "return", UiAction::FinishAuthEdit);

        let mut locked = ctx("enter");
        locked.screen = Screen::Locked;
        assert_alias_matches(locked, "return", UiAction::Authenticate);

        let mut search = ctx("enter");
        search.searching = true;
        assert_alias_matches(search, "return", UiAction::FinishSearch);

        let mut audit = ctx("enter");
        audit.panel = Panel::Audit;
        assert_alias_matches(audit, "return", UiAction::focus_selected_audit_row());

        let mut settings_editing = ctx("enter");
        settings_editing.panel = Panel::Settings;
        settings_editing.editing_settings = true;
        assert_alias_matches(settings_editing, "return", UiAction::FinishSettingsEdit);

        // These panels have no Enter binding, so both spellings stay inert.
        for panel in [Panel::Generator, Panel::Settings] {
            let mut panel_ctx = ctx("enter");
            panel_ctx.panel = panel;
            assert_alias_matches(panel_ctx, "return", UiAction::None);
        }
        assert_alias_matches(ctx("enter"), "return", UiAction::None);
        let mut confirmed = ctx("enter");
        confirmed.query_nonempty = true;
        assert_alias_matches(confirmed, "return", UiAction::None);
    }

    #[::core::prelude::v1::test]
    fn aliases_with_an_echoed_key_char_keep_their_command_action() {
        // Backends may echo a name or a control glyph in `key_char`; the
        // physical alias in `key` still decides the command (R2-UI-150).
        for (key, echo, expected) in [
            ("esc", "Esc", UiAction::quit_or_warn()),
            ("esc", "\r", UiAction::quit_or_warn()),
            ("return", "Return", UiAction::None),
            ("return", "\r", UiAction::None),
        ] {
            let mut value = ctx(key);
            value.key_char = Some(echo);
            assert_eq!(classify_key(&value), expected, "{key}/{echo:?}");
        }
    }
}
