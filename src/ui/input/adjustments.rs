//! Generator, audit threshold, and timing adjustment status helpers.

use crate::ui::keys::GeneratorOption;

/// Status after a settings time field is adjusted with `i`/`u`, `3`/`4` or
/// `5`/`6`.
///
/// The threshold keys already report through `refresh_audit`, but these three
/// branches previously changed the settings without touching the status bar,
/// leaving whatever the last action had written on screen. `unit` is `分` for
/// the idle auto-lock timeout (`i`/`u`, which moves in one-minute steps, see
/// [`crate::ui::logic::adjust_idle_lock`]) and `秒数` for the genuinely
/// seconds-based `3`-`6` fields. `value_text` is the post-adjustment value in
/// that same unit, so the status reports the new setting instead of only
/// saying that something changed. Kept pure so the wording can be tested
/// without a GPUI window.
pub(in crate::ui) fn time_adjust_status(unit: &str, value_text: &str, dirty: bool) -> String {
    crate::ui::app::status_with_unsaved(
        &format!("{unit}を変更しました: {value_text}（w: 保存 / d: 破棄）"),
        dirty,
    )
}

/// Status after `i`/`u` adjusts the minute-based idle auto-lock timeout.
///
/// The stored value is seconds while the settings panel shows minutes, so the
/// panel's formatter is reused rather than truncating a non-whole minute.
pub(in crate::ui) fn idle_lock_adjust_status(idle_lock_seconds: u64, dirty: bool) -> String {
    time_adjust_status(
        "分",
        &crate::ui::app::idle_lock_minutes_text(idle_lock_seconds),
        dirty,
    )
}

/// Status after `3`-`6` adjusts a seconds-based settings field.
///
/// `label` names the field being adjusted ("ログインタイムアウト" for `3`/`4`,
/// "クリップボード保持" for `5`/`6`). Without it both branches reported the
/// generic "秒数" wording and produced indistinguishable statuses.
pub(in crate::ui) fn seconds_adjust_status(label: &str, seconds: u64, dirty: bool) -> String {
    time_adjust_status(label, &format!("{seconds}秒"), dirty)
}

/// Status after trying to copy a value the generator has not produced yet.
///
/// [`crate::ui::logic::no_generated_status`] names the missing value but does
/// not compose the persistent unsaved-settings marker. Writing it straight
/// into `self.status` made the marker disappear on this copy attempt, unlike
/// every other transient status. Kept pure so the contract can be tested
/// without a GPUI window.
pub(in crate::ui) fn no_generated_copy_status(kind: &str, dirty: bool) -> String {
    crate::ui::app::status_with_unsaved(&crate::ui::logic::no_generated_status(kind), dirty)
}

/// Final composer for statuses written by the copy/generation helpers.
///
/// `ui::actions` owns those helpers and writes a plain base status; it cannot
/// depend on this module, so the dispatcher applies the persistent unsaved
/// marker once the action has run. An already present marker is stripped first
/// so the composition stays correct if a helper starts writing one later.
pub(in crate::ui) fn action_status_with_unsaved(status: &str, dirty: bool) -> String {
    let base = status
        .strip_suffix(crate::ui::app::unsaved_status_suffix(true))
        .unwrap_or(status);
    crate::ui::app::status_with_unsaved(base, dirty)
}

/// Description of the generator value changed by `option`.
///
/// Read from the settings *after* the key was applied so the status can name
/// the new value, not just announce that a change happened. Length keys move
/// two values at once (see `keys::apply_generator_key`), so both are reported;
/// toggles report the affected flag and `Separator` reuses the panel's label.
/// Kept pure so the wording can be tested without a GPUI window.
pub(in crate::ui) fn generator_value_text(
    settings: &crate::settings::Settings,
    option: GeneratorOption,
) -> String {
    use GeneratorOption::*;
    let password = &settings.password_generator;
    let passphrase = &settings.passphrase_generator;
    let enabled = |value: bool| if value { "有効" } else { "無効" };
    match option {
        LengthUp | LengthDown => format!(
            "パスワード {} 文字 / パスフレーズ {} 語",
            password.length, passphrase.words
        ),
        Lowercase => format!("英小文字: {}", enabled(password.lowercase)),
        Uppercase => format!("英大文字: {}", enabled(password.uppercase)),
        Digits => format!("数字: {}", enabled(password.digits)),
        Symbols => format!("記号: {}", enabled(password.symbols)),
        AvoidAmbiguous => format!(
            "紛らわしい文字を除外: {}",
            enabled(password.avoid_ambiguous)
        ),
        Capitalize => format!("先頭大文字: {}", enabled(passphrase.capitalize)),
        IncludeNumber => format!("数字を含める: {}", enabled(passphrase.include_number)),
        Separator => format!(
            "区切り: {}",
            crate::ui::panels::separator_label(&passphrase.separator)
        ),
    }
}

/// Status after a generator option actually changed the stored settings.
///
/// The action helper in `ui::actions` writes its own text, which the dispatcher
/// replaces with this standard settings status so the persistent unsaved
/// marker survives and the wording matches the other adjustment keys.
/// `value_text` carries the post-adjustment value from
/// [`generator_value_text`].
pub(in crate::ui) fn generator_adjust_status(value_text: &str, dirty: bool) -> String {
    crate::ui::app::status_with_unsaved(
        &format!("生成設定を変更しました: {value_text}（w: 保存 / d: 破棄）"),
        dirty,
    )
}

/// Status after `+`/`-` adjusts the audit thresholds.
///
/// `refresh_audit` intentionally keeps the settings panel's own status (see
/// `audit_refresh_status_for_panel`), so the threshold keys need their own
/// feedback just like the other settings-adjustment keys. Both post-adjustment
/// threshold values are included so the user can see what the new limits are.
/// Kept pure so the wording can be tested without a GPUI window.
pub(in crate::ui) fn threshold_adjust_status(
    thresholds: crate::health::Thresholds,
    dirty: bool,
) -> String {
    crate::ui::app::status_with_unsaved(
        &format!(
            "監査閾値を変更しました: 弱パスワード < {} bit / 更新が古い: {} 日以上（w: 保存 / d: 破棄）",
            thresholds.weak_bits, thresholds.stale_days
        ),
        dirty,
    )
}

/// Outcome of a clamped settings adjustment.
///
/// Every `logic::adjust_*` helper clamps its result, so pressing a key at a
/// boundary can leave the stored value identical to the previous one. In that
/// case the caller must not announce "変更しました" nor mark the settings
/// unsaved: `changed` is derived from the before/after values, not from the
/// key that was pressed. It must still announce the clamp boundary (see
/// [`clamp_boundary_status`]) so the keypress is not silently dropped.
/// Factored out here (rather than inline in the GPUI dispatcher) so the
/// boundary contract is testable without a GPUI window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::ui) struct Adjustment<T> {
    /// Value to store back into the settings.
    pub(in crate::ui) value: T,
    /// Whether the adjustment actually moved the value.
    pub(in crate::ui) changed: bool,
}

impl<T: PartialEq> Adjustment<T> {
    pub(in crate::ui) fn new(before: T, after: T) -> Self {
        Self {
            changed: after != before,
            value: after,
        }
    }
}

/// Whether a generator key would actually change a stored value.
///
/// `keys::apply_generator_key` clamps `LengthUp`/`LengthDown`, so pressing `+`
/// at the maximum leaves both lengths as they were. Like [`Adjustment::new`]
/// for the settings keys, the dispatcher must derive "changed" from the
/// before/after values: a clamped step must neither announce a change nor mark
/// the settings unsaved, but must report the boundary instead. Applying the
/// same pure helper to a clone is deterministic, so the real action can still
/// own the state mutation.
pub(in crate::ui) fn generator_key_changes(
    settings: &crate::settings::Settings,
    option: GeneratorOption,
) -> bool {
    let mut candidate = settings.clone();
    crate::ui::keys::apply_generator_key(&mut candidate, option);
    candidate.password_generator != settings.password_generator
        || candidate.passphrase_generator != settings.passphrase_generator
}

/// The clamp bound a key press pushed against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::ui) enum ClampEdge {
    Upper,
    Lower,
}

/// Which bound a settings delta pushes towards.
///
/// All adjustment keys move by a single step in the sign's direction, so a
/// clamped positive step has hit the upper bound and a clamped negative step
/// the lower one.
pub(in crate::ui) fn clamp_edge_for_delta(delta: i32) -> ClampEdge {
    if delta > 0 {
        ClampEdge::Upper
    } else {
        ClampEdge::Lower
    }
}

/// Only the length keys can be clamped; every generator toggle always changes
/// a value, so it can never reach this status.
pub(in crate::ui) fn generator_clamp_edge(option: GeneratorOption) -> Option<ClampEdge> {
    match option {
        GeneratorOption::LengthUp => Some(ClampEdge::Upper),
        GeneratorOption::LengthDown => Some(ClampEdge::Lower),
        _ => None,
    }
}

/// Status for a settings key whose value was already at its clamp bound.
///
/// A clamped key leaves every stored value untouched, but staying silent made
/// the keypress look dropped. The message names the bound and the affected
/// setting while preserving the persistent unsaved marker (earlier edits may
/// still be pending). It deliberately does not mark the settings dirty.
pub(in crate::ui) fn clamp_boundary_status(label: &str, edge: ClampEdge, dirty: bool) -> String {
    let base = match edge {
        ClampEdge::Upper => format!("{label}は既に上限です（これ以上増やせません）"),
        ClampEdge::Lower => format!("{label}は既に下限です（これ以上減らせません）"),
    };
    crate::ui::app::status_with_unsaved(&base, dirty)
}

pub(in crate::ui) fn threshold_boundary_status(delta: i32, dirty: bool) -> String {
    clamp_boundary_status("監査閾値", clamp_edge_for_delta(delta), dirty)
}

pub(in crate::ui) fn idle_lock_boundary_status(delta: i32, dirty: bool) -> String {
    clamp_boundary_status("自動ロック", clamp_edge_for_delta(delta), dirty)
}

pub(in crate::ui) fn seconds_boundary_status(label: &str, delta: i32, dirty: bool) -> String {
    clamp_boundary_status(label, clamp_edge_for_delta(delta), dirty)
}
