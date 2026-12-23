# FSL Formal Specification (`specs/fsl/`)

`bitwarden-gpui-poc` の非同期ログイン世代トークン（`0` sentinel 非復帰・
古い応答の拒否）およびロック時の秘密消去遷移を
[FSL](https://gitlab.com/fsl-lang/fsl) (`fslc 5.5.0`) で形式化した仕様です。
Rust 実装や `Cargo.toml` / `Cargo.lock` への変更はありません。

## ファイル一覧

| ファイル | 対象実装 | 検証内容 |
| :--- | :--- | :--- |
| `login_generation_lock.fsl` | `src/ui/login_generation.rs`, `src/ui/auth_state.rs` | 世代トークン単調性・`0` 非復帰・競合ロック無効化 |

## ローカル検証コマンド

```bash
fslc check specs/fsl/login_generation_lock.fsl
fslc verify --depth 8 --vacuity error specs/fsl/login_generation_lock.fsl
fslc verify --engine induction specs/fsl/login_generation_lock.fsl
```
