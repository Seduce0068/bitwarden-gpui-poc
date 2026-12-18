# Changelog

このファイルは [Keep a Changelog](https://keepachangelog.com/ja/1.1.0/) の形式に従う。

## [Unreleased]

### CI / ドキュメント整合（2026-12-19）

- `rust-gates.yml` のコミット SHA ピンを最新安定版へ更新
- CI の `betterleaks` ダウンロード先を `mktemp -d` + `EXIT` trap クリーンアップへ改善
- `README.md` と `.github/dependabot.yml` の旧 `@v1` / ピン表記のドリフトを修正

### 全体改善（第159弾 / 2026-11-28）

- キャッシュ権限違反を `AppError::CacheInsecureMode` で構造化
- 認証情報と識別子の空判定ルールを分離
- 設定ファイルのサイズ上限をバイト数で先に判定
- CI の cargo-deny コストと Dependabot 非追跡を明記

### 全体改善（第158弾 / 2026-11-28）

- ログイン待機の残秒表示と永続失敗の再試行案内を分離
- 星アイコンのコントラストと設定ラベルを統一
- 無効 UTF-8 の設定ファイル分類と device_id のプロセス内安定化
- Esc を取り消しへ分離し、編集開始時の値を復元
- 文言の共有定数化と UTC 固定の明記

### 全体改善（第157弾 / 2026-11-28）

- 生成／設定パネルのキーボードスクロールと ui::text リーフ化
- server_url 正規化を authority のみに限定
- 権限ステータスの同期見出しとキャッシュ復元の unblock 化
- AuthError の family／完全テキスト分離と fail-closed の修正
- markdownlint-cli を package.json／Dependabot 管理へ移行
- Betterleaks 除外フィルタのアンカー化と README／ADR の整合

### 全体改善（第156弾 / 2026-11-28）

- オフライン復元の表示を一覧ヘッダへ永続化
- キャッシュ権限違反の mode と期待値をステータスへ反映
- `AuthConfig::from_credentials` を追加し UI から openwarden 直接 import を削除
- E2E の `env_state` を非 ignored テストで検証し XDG パスを隔離
- health の形骸化アサートを整理
- CI の Betterleaks rev 検査、cargo-audit 版整合、`deny.toml` の unsound 方針を明示

### 全体改善（第155弾 / 2026-11-28）

- TOTP シークレットの平文複製を `Zeroizing<String>` へ変更
- `AuthConfig` の手動 `Debug` で server_url / client_id / email をマスク
- Stale 年齢計算を `saturating_sub` で明示的にオーバーフロー安全化
- opt-in E2E の XDG キャッシュ／設定パスを一時ディレクトリへ隔離
- README の PageUp/PageDown を固定10行、mock.rs の doc をデモ用へ修正
- NaN/±∞、`read_bounded(0)`、`ensure_device_id(None)` 等のテストを追加

### 全体改善（第154弾 / 2026-11-28）

- Settings の OnceLock 初期化を ENV_LOCK 配下へ移し競合を解消
- ENV_LOCK の poison 回復を `env_lock()` に一元化
- ループバックサーバーを期限付き accept へ統一しハングを排除
- ゼロタイムアウトのテストを Tokio runtime 上で実行しフレークを解消
- キャッシュ復元テストを非デフォルト client_id で強化
- README の E2E opt-in／Betterleaks／既知の制約を現状へ整合

### 全体改善（第153弾 / 2026-11-28）

- 認証フィールドの空判定／マスク文字数を共有ルールへ集約
- 200＋parse 失敗／200 正常系を実 production 経路でテストし、
  キャッシュ復元テストを client_id と独立したアカウント id で強化
- キャッシュ VERSION リテラルを `SyncCache::VERSION` 参照へ置換
- 先頭結合文字の characterization、arrow 接頭辞ページキーをテスト
- CHANGELOG 第151〜152弾／MSRV 1.95 を反映

### 全体改善（第151〜152弾 / 2026-11-24）

- from_cache 形骸化テストを実 production 経路へ置換
- 再編集案内、不可視文字混入 PIN を修正・テスト

### 全体改善（第148〜150弾 / 2026-11-24）

- mark-only UI 空判定、separator 上限、共有 ENV_LOCK、
  mark-only Unnamed、再利用 visible_key を修正
- フォールバック破損伝播、Strength 小数丸め、
  live Session 抽出をテスト
- esc/return エイリアス正規化、separator 案内、
  matches_page 折り目ソートを修正

### 全体改善（第147弾 / 2026-11-24）

- Unicode 結合文字混入パスワードの characterization を記録

### 全体改善（第145〜146弾 / 2026-11-24）

- host 確定後の `?@` 誤マスク、空認証フィールドの
  編集中マーカー、COMMON 装飾変種を修正
- 数値オーバーフロー、連番 PIN、非 blank クエリ×他ソート、
  mark-only TOTP をテスト

### 全体改善（第144弾 / 2026-11-24）

- unlock_detail 3系統、ゼロ幅のみメール、空フォルダ id、
  wire 非整数、Steam 期限警告を修正・テスト
- Betterleaks 版検査を厳密化

### 全体改善（第142〜143弾 / 2026-11-24）

- 数字パスワード＋'=' の bare authority マスク、
  numeric_password_colon ガードを修正
- 範囲外 URI match wire、空文字 id、LoginUri Debug、
  非 name haystack、全角数字サフィックスをテスト

### 全体改善（第138〜141弾 / 2026-11-24）

- bare authority の '=' 第2クエリマスク、BlockedServerUrl status、
  数字コア 0bit、SAW_KDF フレーキーを修正
- 検索 Backspace 案内、Argon2id 全パラメータ、
  bare authority 深さ上限、IPv6 authority 境界を修正・テスト
- ADR verified／redact 行参照を更新

### 全体改善（第134〜137弾 / 2026-11-24）

- ADR ログ重複、暗号化 body 誤記述、本番アンロック手順を修正
- 設定権限未知キー、非文字列 id、分数秒終端子、
  マルチバイト境界、Zs エントロピーをテスト・修正
- 監査タブ idle 更新、Unicode 空白エントロピー、
  URL マルチバイト、本番 unlock 形状をテスト

### 全体改善（第132〜133弾 / 2026-11-24）

- passphrase 不可視文字、監査 status 共通化、
  scheme-less userinfo redaction を修正
- 設定上限 doc、Debug リダクタ、小文字 protected_key、
  フォルダのみのボルトをテスト
- is_sensitive_param_key 部分一致、save の非 sync ボディ、
  BASE64 5文字、数字 COMMON 到達不能をテスト

### 全体改善（第129〜131弾 / 2026-11-24）

- お気に入り解除 status、不可視桁数、F1 固定フッタ、
  非ASCII区切り redaction、旧キャッシュ version を修正
- catch-all ParseFailedCause、サブドメイン、protected key、
  メタデータ host、負リビジョン Clipped をテスト

### 全体改善（第127〜128弾 / 2026-11-24）

- comparison_key の trim 順序、adjust_idle_lock の端数保持、
  不可視クエリのキー分類を修正
- estimate_entropy の不可視文字扱い、編集キー案内、
  README ゲート一覧を修正
- ensure_device_id 不正 id、ItemKind wire 数値、
  RFC3339 小文字、非オブジェクト profile、非ASCII区切りをテスト

### 全体改善（第125〜126弾 / 2026-11-24）

- 空白パスワード桁数表示、編集中 n 案内、auth/ADR 行参照を修正
- 曖昧 '#' fail-closed、PascalCase URI match、URI マーカー偽物、
  to_text 種別ラベル、now_unix 時計追従をテスト
- 空白/Cf パスワードの再利用登録、-0.0／小数指数スキーマ、
  '#' 副条件を修正・テスト

### 全体改善（第124弾 / 2026-11-24）

- 実フラグメント区切りとネスト '#' の判別、
  不可視 URI の NoUri 判定、auth 行参照を修正
- load_advisories 構文エラー、mixed_kinds doc、
  監査 arrow ページキー、不正 otpauth URI をテスト

### 全体改善（第121〜123弾 / 2026-11-24）

- 編集中の生成設定案内、TOTP コピー復号不可判定、
  不可視クエリ再編集案内を修正
- UUID variant／0600 権限／created_at 下限／安定ソート／
  finding 数値／分秒定数導出をテスト
- 空監査レポート Enter 案内、ネスト URL の '#' マスク、
  field decryptor doc を修正
- 調査レポートの検証件数 25→33 を訂正

### 全体改善（第118〜120弾 / 2026-11-24）

- 空 profile.id／folder_id、folder_name_text 空文字、
  has_usable_totp／password_entropy doc を修正
- 空 user_id 照合 fail-open、設定 TOCTOU 記録、
  生成／設定パネル直接遷移キーを修正
- UI キー案内、auth/settings/model 行参照、WEAK_BITS／TotpError doc を修正

### 全体改善（第117弾 / 2026-11-24）

- 空一覧 Up/Down 反馈、F1 大小文字正規化、
  cycle_filter の vacuous テストを修正
- TOTP カバレッジ 0/0 行をテスト

### 全体改善（第115〜116弾 / 2026-11-24）

- client_secret 一時値の零化、共有 comparison_key、
  確定クエリ空時の案内を修正
- 空一覧 Home/End 反馈、count-only status の誤案内を修正
- KDF 上限／default 成功経路、BlockedServerUrl 入口、
  special mode bits、空パスワード監査、不可視判定同一性をテスト

### 全体改善（第113〜114弾 / 2026-11-24）

- AuthError catch-all 代表ファミリ、at_is_in_query 恒真式、
  comparison_key の Cc 除去、mark-only 内部空白を修正
- 不可視 email の分類、恒真境界、監査ログ実経路、
  mark-only クエリの可視性ルールを修正
- hex デコード、parse_sync 空ボディ、全角数字、
  Cc の TOTP／Unnamed 経路をテスト

### 全体改善（第112弾 / 2026-11-23）

- UI Cc 判定、選択解除時 TOTP クリア、カード番号の不可視判定、
  http:/ 単一スラッシュ検出を修正
- Argon2id KDF、大文字メール、埋め込み不可視文字、
  userinfo/authority 境界、data 必須をテスト
- 同期 doc と恒真アサーション、README のパスワード説明を修正

### 全体改善（第110〜111弾 / 2026-11-23）

- 監査 status の内部 ID／Cf 名、arrow キー、master_password 不可視判定を修正
- 数値パスワード＋'/' マスク、model の Cc 判定、
  確定クエリ案内、ADR redact 行参照を修正
- KDF 成功経路、ensure_device_id 早期リターンをテスト

### 全体改善（第107〜109弾 / 2026-11-23）

- コピー／生成 status の未保存マーカー、Cf 検索、
  混合クラス 40bit 境界、server_url trim を修正
- クランプ境界 feedback、不可視判定統一、Cf TOTP 監査を修正
- 監査行ラベルの Cf 名、数値パスワード＋?key=value マスク、
  認証情報 trim、小数秒 dedup を修正・テスト

### 全体改善（第105〜106弾 / 2026-11-23）

- 空名行選択 status、F キー範囲外、catch-all、Mc 空白名、
  埋め込み NUL、README の cargo-deny コマンドを修正
- 数字パスワード＋'?' の URL マスク、空一覧の主要キー案内、
  comparison_key の Cf 除去、空白のみ TOTP の未設定扱いを修正
- CI の cargo-deny README 突き合わせを修正

### 全体改善（第104弾 / 2026-11-23）

- IPv4-mapped メタデータ IP のブロック、Windows ACL 主張の是正、
  TOTP 失敗理由の 1 テンポ遅れを修正
- 空監査 status、キーボード選択 status、Vault キー一覧を改善
- Detail 前方変換、現行/将来 device_id、スカラー root、
  オフセット短縮形、空白名プレースホルダをテスト

### 全体改善（第103弾 / 2026-11-23）

- email の trim→クランプ、InvalidServerUrl の二重括弧、
  非 link-local メタデータ IP を修正
- Windows 権限制約／created_at 契約、folder_name_text doc を記録
- 空名プレースホルダ、複数 URI 選択、検索中ヒント、
  Mn/Me 空名、SSH public_key haystack を修正・テスト

### 全体改善（第101〜102弾 / 2026-11-23）

- all-same の前後装飾、数字 userinfo マスク、Cf-only 重複名を修正
- 検索中行クリック status、copy 判定の Cf、ページキー、
  他ソート index をテスト
- スキーム無し authority の数字パスワード、Unicode 空白
  link-local URL、ParseFailed バリアントを修正・固定
- 設定パネル端数秒、TOTP/URI の Cf 空判定、通常行クリック status、
  Updated の id 差し替え、全ペイロード型検証をテスト

### 全体改善（第100弾 / 2026-11-23）

- 辞書パスワードの末尾装飾、一覧 Cf 空 username、
  詳細行の二重区切り、同期サイズエラー文言を修正
- SettingsLoadError::Other、metadata 失敗、複数 IPv6、
  非パディング base64、length 境界、全記号連続をテスト
- cross-review の email 記述を是正

### 全体改善（第97〜99弾 / 2026-11-23）

- all-same 末尾記号、辞書先頭装飾、入力 status の未保存マーカーを修正
- クランプ境界の誤告知、認証編集中ヒントの重複、
  一覧空 username／自動ロック分表示を修正
- sync 上限定数を limits へ集約し、cache↔vault_sync の循環依存を解消
- 復号到達、redact 往復、非ゼロ user key、Cf 全範囲、
  VaultItem 型違反をテスト

### 全体改善（第95〜96弾 / 2026-11-23）

- 数値PIN の 1000bit クランプ、IPv4-compatible IPv6 の既知制約、
  cache pretty 展開の上限非整合を記録
- vault_sync 行参照 40 箇所、settings_tests 行参照 32 件を修正
- all-same の大小混在、入力開始 status の未保存マーカー、
  TOTP 上限の動的化を修正
- save_default の legacy 不変、Unicode tiebreak、NoFolder 選択、
  非30秒/非6桁 TOTP 表示をテスト

### 全体改善（第93〜94弾 / 2026-11-23）

- 監査の all_same／辞書 prefix バイパス、IPv4-mapped IPv6、
  userinfo SSRF、save ガードを修正
- 監査パネルの n/c 導線、設定編集中ヒント、検索中＋クエリ非空、
  SshKey フィルタをテスト
- 確定クエリの Alt/AltGr、行クリック index 契約、
  SSRF 非10進埋め込みリテラルの既知制約を修正・記録
- 入れ子 URL の '@' 混在マスク、有効 device_id 往復、
  1000bit／大文字 +1bit をテスト

### 全体改善（第91〜92弾 / 2026-11-23）

- 検索確定後クエリのエッジケース、AuthError status_message、
  サイズ超過フォールバック、年 0000/9999、shuffle をテスト
- キャッシュ save 前に profile.key/privateKey を除去
- PreloginCause、server/user 不一致同時、除外/適格同 revision、
  複数 URI、rejection sampling、全キー名をテスト

### 全体改善（第90弾 / 2026-11-23）

- 検索確定後のクエリへ印刷文字を追加できるようにし、
  PageUp/PageDown の固定10行をヒントへ明記
- UnlockError Display/source、same_json_type 全型、pop_shared_char、
  非数値 type、フィルタ＋クエリ AND、kind_counts をテスト
- passphrase の恒偽 join チェックを削除

### 全体改善（第87〜89弾 / 2026-11-23）

- 空一覧/一覧ヘッダのキー案内を用途別に分離
- parse 失敗 URL の第2防壁、File::open 分類、±00:00、
  混在キャピタライズ、resolve_host fail-open をテスト
- F1 等のキー名が編集モードで挿入される問題、dedup の type 除外、
  URL マスクの '/' + '?'/'&' を修正
- 監査パネルの F1 重複、README の期限説明を是正

### 全体改善（第85〜86弾 / 2026-11-23）

- 監査行クリック時の選択/スクロール同期と status の行名表示
- 先頭スラッシュ付き scheme-less authority のマスク、
  Settings::save の親ディレクトリ自動作成を修正
- PascalCase 重複 folder、非オブジェクト要素、RecentlyModified
  タイブレーク、既定ポート、CardData 有効期限をテスト
- health doc の自己矛盾、cross-review/ADR ログを是正

### 全体改善（第84弾 / 2026-11-23）

- 監査レポート未生成時の g キーに理由 status を表示
- '&' を含む nested userinfo マスク、pair_start==0 分岐、
  復元のエラー分類、folders 早期リターンを修正・テスト
- mask_uri doc、ADR のエラー分類列挙を更新

### 全体改善（第82〜83弾 / 2026-11-23）

- Caps Lock 時のキーコマンドを ASCII 大小折り上げで維持
- 大文字スキームとクエリ内 `://` の URL マスク、除外行の dedup、
  folders の重複排除、';' を含む userinfo を修正
- AuthError 逆変換、MissingProtectedKey、非 ASCII ポート、
  複数 URI、KNOWN 一覧の本番定数集約をテスト

### 全体改善（第81弾 / 2026-11-23）

- 検索終了時に監査パネルへ移る際の status を実際の選択行と整合
- プロトコル相対 URL のマスク、混在 URI のリスト置換、
  NotFound/CacheParse、ZeroizingText Deref/AsRef、
  upsert/remove の重複 id をテスト

### 全体改善（第79〜80弾 / 2026-11-23）

- Separator 未知値、TOTP 空欄切替、期限飽和、非 ASCII ポート、
  favorite/notes 既定値、base64 剰余をテスト
- URL マスクに深さ上限、本文 Profile.Id 照合を追加
- sync_fallback の汎用合成、UTF-8 境界、device_id サニタイズ、
  非オブジェクト同期本体、fingerprint 伝播をテスト
- VaultItem::new doc、model_tests 行参照、review-report の
  stale_after、ADR verified を修正

### 全体改善（第77〜78弾 / 2026-11-23）

- 生成パネルの F1 重複とロック status の区切り残存を修正し、
  ページ移動キーをヒントへ反映
- link-local の他ラベル、手編集ジェネレータのクランプ、
  KNOWN キー逆方向、URI match wire 0/2/4、COMMON 38件をテスト
- README のキー一覧と ADR Status を更新

### 全体改善（第75〜76弾 / 2026-11-23）

- 監査選択消滅時のスクロール target 破棄、KDF 拒否実経路、
  IPv6 片括弧、空 URI、ZeroizingText Display をテスト
- 固定 temp パスを tempfile 化し、注入シーム doc を是正
- PageUp/PageDown/Home/End を追加し、生成ヒントに F1 を反映
- `comparison_key` を冪等化し、ambiguous 除外の既知制約を doc 化

### 全体改善（第73〜74弾 / 2026-11-23）

- キャッシュ復元へ client_id 由来のアカウント照合を追加
- IPv6 マスク、`next_index_in` のオーバーフロー、編集モード別 status、
  閾値変更のフィードバック、空監査の案内を修正
- マルチバイト UTF-8 境界、read_bounded の消費量、URI マーカーの
  match_type、folder_id、match_enum、エントロピー丸めをテスト
- 注入シーム不在を既知制約として doc 化、ADR を更新

### 全体改善（第71〜72弾 / 2026-11-23）

- TOTP 非 ASCII ガードを otpauth URI に合わせて狭隘化し、
  digits/period 境界をテスト
- URL マスクの資格情報キー拡張、authority 内 '?'/'#' と query '@' の
  共存を修正
- クランプ定数の limits 集約、TOTP 失敗理由の区別表示、
  0件検索確定の専用文面、監査テキスト描画をテスト
- パネル遷移／行クリック／BackspaceQuery の status 残留を解消

### 全体改善（第69〜70弾 / 2026-11-23）

- 認証の絶対デッドラインタイムアウト、カード番号・コード・notes の
  Zeroizing 化、設定読み取りの TOCTOU 共通化を修正
- パネル間遷移の案内、選択スクロール契約、二重エンコード、
  同 revision の先頭保持、SSH key_type をテスト
- 非 ASCII TOTP secret のパニック防止、AltGr 由来文字の挿入、
  閾値変更時の status 上書きを修正
- タイムアウト退避、schema_version 0.0、未来版 device_id 救済、
  legacy fallback、非ログイン除外、Zeroizing 化、limits 集約を実施

### 全体改善（第67〜68弾 / 2026-11-23）

- 監査未選択 Enter の未保存マーカー、生成 y/Y の案内、
  `TotpState::clear()` と Alt+文字のテストを追加
- `Some(Kdf)` 経路、trim 空判定、設定上限/default_path、
  cache の parse 失敗と値なしパラメータ、同期の欠落分岐、
  model の trim/padding/serde 既定値をテスト
- 自動ロック時の案内揃え、0件時の詳細行非表示、i/u の分表記、
  複数文字 key_char、invalidate/clear 契約を修正
- ApplySyncFailedCause 往復、settings の非オブジェクト入力、URL マスク、
  負 revision、serde 往復、match_enum、未来 revision をテスト
- `matches_query` の trim と NFKD doc を修正

### 全体改善（第65〜66弾 / 2026-11-23）

- Settings / cache の Debug マスクとエンコード済み URL の秘密マスクを改善
- 監査スクロールのリセット、TOTP 遷移、start_search の共通化
- `VaultItem` Debug の notes マスク、`is_common_password` の分岐分離、
  InsecureUri のバックスラッシュ正規化と各層の残りテスト

### 全体改善（第64弾 / 2026-11-23）

- URL フラグメントとエンコード済み入れ子 URL の秘密マスクを改善
- `is_common_password` の prefix cap をバイト長から文字数へ修正
- auth / settings / cache / sync / model / health / UI の残りテストを追加

### 全体改善（第60〜63弾 / 2026-11-22）

- email 共有欄の Cf 入力フィルタ、cache redact の再帰化、local part 検証、
  矢印キー案内、TOTP 境界、base64 padding を修正
- 監査 UI の WCAG 対応、passphrase 空区切り監査、設定 TOCTOU、
  auth / vault_sync / model / TOTP の残りテストを追加
- 同期の内部 id 開示排除、注入シームによる unlock_and_import 分岐テスト、
  email Cf 正規化、URL フラグメントの秘密マスクを追加
- 複数文字／単文字英数字セパレータの監査対応は回帰リスクのため却下し、
  既知制約として記録

### 全体改善（第59弾 / 2026-11-22）

- お気に入り／監査再計算時の未保存マーカー保持、F1 案内の一本化、
  生成パネルの区切り表示を修正
- `client_secret` の trim、設定クランプ定数の `limits` 集約、
  cache `load_default` の4分岐、vault_sync Updated 経路、
  model の並び順／mask_uri のテストを追加
- RUSTSEC-2026-0592（url 2.5.8 のスタックオーバーフロー）を
  url 2.5.9 / form_urlencoded 1.2.3 への更新で解消

### 全体改善（第58弾 / 2026-11-22）

- 監査選択行の severity コントラストと非色マーカー、cache の
  フォールバック契約テスト、passphrase 空区切り監査の修正
- settings の TOCTOU 修正、auth / vault_sync / model / TOTP の
  残りテストとドキュメント整合

### 全体改善（第57弾 / 2026-11-22）

- 自動ロック時の未保存警告保持、TOTP バッジのコントラスト、タブの非色表示
- `Settings::save()` の将来スキーマガード、キャッシュ権限検証、
  auth / vault_sync / 監査 / TOTP の残りテストと doc 整合

### 全体改善（第54〜56弾 / 2026-11-22）

- WCAG 観点（選択行コントラスト・☆ 可視性・F1 案内・TOTP バッジ）を改善
- 更新日時の可読化、Vault 項目 Debug の username マスク、
  gitleaks checksum の空検証防止、固定ツール版の README 突き合わせを実装
- キー分岐・検索フィールド・到達不能分岐・ADR 記述のテストと整合を追加

### 全体改善（第50〜53弾 / 2026-11-22）

- `AuthError::PreloginDetail` / `KdfRejectedDetail` を追加し、サーバー情報取得
  と KDF 拒否の具体的理由をステータスへ表示
- ログイン完了直後に Personal API key の複製を破棄し、秘密の残存時間を短縮
- TOTP の SHA256 / SHA512 / Steam 既知ベクタと AppError の cause 保持
  バリアントを網羅するテストを追加
- 上限・既定 timeout・文字境界・Cf 判定を `src/limits.rs` へ集約し、
  auth / settings / health / UI の逆依存を解消
- 未選択時の ↓ が先頭項目を選択するよう修正し、ログイン成功時の件数を
  「項目」と表示。復号不能パスワードは桁数を出さず「復号不可」と表示
- 設定の未来バージョン／未知キーを起動時通知し、保存失敗時は
  「上書きを中止」と明示。数値文字列・整数浮動小数の `schema_version` も
  将来版として解釈し、不正な型や欠落は legacy（0）として扱う
- 監査パネルの選択行キー操作・スクロール・視覚ハイライトを追加

### 全体改善（第44〜49弾 / 2026-11-21〜22）

- 暗号キャッシュの redact を PascalCase / snake_case 含む全形式へ拡張し、
  重複 ID を最新 revision の 1 件へ集約
- 認証エラーの cause 保持と status 具体化、Settings 保存 / スキーマの
  堅牢化、UI の選択必須化・TOTP 同期・未保存表示・監査キー導線を改善
- CI に週次 schedule と pre-commit / CI の gitleaks 版整合チェックを追加
  （その後 2026-11-22 に Betterleaks 1.10.1 へ置換済み）
- opt-in E2E を kiri 上の Vaultwarden 1.30.2 に対して実行し成功。
  任意の既知値照合と説明を追加
- 公開リポジトリ化に伴うメタデータ・ドキュメント・gitleaks 設定の整備

### ドキュメント（現行状態への整合）

- README / ADR の実サーバー E2E 記述を 0.1.1 の `sync_body()` 接続と
  E2E 成功へ更新。UI の `p` / `u` / `y` は実サーバー未確認と明記
- ADR に writer 再検討トリガー#1の発動と「現状維持」の再裁定を記録
- レビューレポート / 索引 / ADR ログのスナップショット表記とメタデータを
  現行状態へ整合（2026-11-20 のログ見出しを追加）
- README にタイムアウト範囲・TOTP 形式・設定のネスト JSON・同期キャッシュ・
  依存セキュリティ更新手順を追記

### 調査（既知制約の再評価）

- 残る 5 件（他 kind / リダイレクト / keyring / ログ / 上流監視）を
  調査エージェント 3 体で再評価し、すべて現状維持を ADR に記録

### 修正（実サーバー接続の完了）

- openwarden を 0.1.1 へ更新し `Client::sync_body()` で生 body を取得。
  既存の PascalCase 正規化を本番認証経路へ接続し、実サーバー E2E が成功
- パース失敗時も暗号化キャッシュへ fallback。同期ボディ解析失敗は
  `AuthError::Sync`（`r` で再試行可能）へ分類
- `From` 変換 impl とテストを型定義側へ移し、error.rs の逆依存を解消
- 階層別エラー型の別名維持を ADR に記録（288 passed / E2E 1 passed）
- 実サーバー E2E はログイン・sync・復号・取り込みまでを検証。UI の
  `p` / `u` / `y` の実サーバー確認は未実施

### 修正（revision センチネルの名前付け）

- `revision_date` の 0 リテラルを `UNKNOWN_REVISION` 定数へ集約（挙動不変）

### 追加（設定パネルの秒数編集）

- `3` / `4` でログインタイムアウト、`5` / `6` でクリップボード復元秒数を
  1 秒刻みで調整可能に（1〜3600 秒でクランプ）

### 修正（クリップボード復元の集約）

- ticker と lock の両方から単一の `restore_clipboard` サービスを呼ぶようにした
- 復元が occurred かを戻り値で返し、lock 経路の二重 notify を解消

### 修正（UI アクション名の整理）

- マウス由来 `SelectRow` を含む実態に合わせ `KeyAction` を `UiAction` へ改名
- `has_credentials` の doc をテストヘルパーとしての役割に修正（286 passed）

### 修正（ジェネレータキーの型付き化）

- キー文字列の往復をやめ `GeneratorOption` を導入。当時の `KeyAction`
  （現在の `UiAction`）の9バリアントを `Generator(GeneratorOption)` へ
  統合（286 passed）

### 修正（復号失敗 detail の構造化）

- `unlock_failed` の往復変換を文字列 strip から構造化 variant へ変更。
  detail に日本語 prefix と同じ文字列が含まれても正しく復元。
  構造化 variant は生 detail を `detail()` に返すため、レガシー
  `UnlockFailed` の整形済み detail とは `PartialEq` で非等価（284 passed）

### 修正（共有フィールドの所有権）

- ServerUrl/Email の編集を `Settings` のメソッドへ集約し、設定パネルと
  ロック画面で同じ経路を通すようにした（283 passed）

### 修正（選択ロジックの集約）

- app 側の重複 `visible_items` を削除し `VaultViewState` に統一
- `next_index` を本番化し `move_selection` から利用（281 passed）

### 修正（パネル状態の統一）

- 描画時のパネル選択も `effective_panel` を通し、キー入力と描画の
  フォールバック判定を単一化（281 passed）

### 修正（監査の URI 検査バイパス）

- 先頭の不可視な書式文字（ZWSP 等）で `http://` を隠すバイパスを防止。
  監査の URI 検査で control/format 文字を除去してから判定（281 passed）

### 修正（リファクタとテスト品質）

- `generator::WORDS` の再エクスポートを削除し公開パスを `words` に統一
- 名前ソートを検索と同じ NFKD 比較キーへ統一
- 空振りテスト分岐にアサーションを追加し、parity テストを 30 通り（15 × 2）へ
- generation テスト名を実際の挙動（invalidate）に合わせて改名（280 passed）

### 修正（UX 文言と CI 設定）

- 設定パネルの無効な「n キー」案内を修正し、生成パネルの復元秒数を
  設定値に連動表示
- TOTP 空一覧・未生成時のコピーに実態に合った文言を表示
- Dependabot に github-actions を追加し、cargo-deny を exact 固定、
  `cargo doc --locked` を適用（279 passed）

### ドキュメント（設定スキーマの文書化）

- README に `settings.json` スキーマ v1 の全フィールド・型・既定値・
  クランプ範囲を表形式で追加

### 修正（sync JSON のキー正規化）

- `parse_sync` が PascalCase の JSON キーを camelCase へ再帰的に正規化。
  キャッシュ経由の sync ボディを openwarden で解析可能にした
- 混在キーの衝突を検出して拒否。エラー文脈に `sync` を付与
- 当時は E2E が未成功（上流 `Client::sync()` が内部でパースするため）。
  現行は 0.1.1 の `sync_body()` 接続で成功済み（この節は履歴）

### 修正（レビュー指摘の小規模整理）

- 調査レポートを superseded スナップショットとして索引に明記
- 設定ディレクトリ未取得を読み込み失敗と誤案内しないようにした
- CI で `rust_toolchain: "1.95"` を固定し MSRV を検証（ロック済み依存が
  1.89〜1.92 を要求し、gpui-pre が 1.95 を必要とするため 1.88 から更新）
- `.env` / 鍵ファイル等を `.gitignore` に追加
- 未使用だった `Vault.unlocked` を削除

### 追加（選択項目の秘密をコピー）

- Vault パネルで `p` / `u` キーにより選択項目のパスワード／ユーザー名を
  クリップボードへコピー可能にした（既定の復元付き）
- 復号不能・空値・非ログイン項目では秘密をコピーせず理由を表示
- 環境変数を読むキャッシュテストの競合を `ENV_LOCK` で解消（274 passed）

### 追加（シークレットスキャンゲート）

- gitleaks 8.28.0 を pre-commit フック（主軸）と CI の最終ゲートとして導入
  （その後 2026-11-22 に Betterleaks 1.10.1 へ置換済み）
- テストフィクスチャの擬似キー値をプレースホルダ化し、誤検知を解消

### 修正（キャッシュ文件大小の制限）

- オフラインキャッシュに 8 MiB の生ボディ上限と 64 MiB のファイル上限を
  追加。JSON 数値配列による膨張を考慮し、保存時・読込時の両方で拒否
- 専用の `CacheTooLarge` を追加し、設定ファイルの上限と誤表示しないようにした
- metadata 取得後にファイルが成長した場合も検出する（272 passed）

### 修正（E2E テストの誤成功）

- `E2E_*` が未設定／空値でもサイレントに成功していた opt-in テストを修正。
  明示実行時は失敗し、不足している変数名を表示する

### 追加（実サーバー接続の opt-in E2E テスト）

- `tests/real_server_e2e.rs` を追加（`E2E_*` 環境変数＋`--ignored` で実行）。
  ローカル Vaultwarden 1.30.2 で API key 認証と `/api/sync` の HTTP 200 まで到達
- 同サーバーの sync JSON が PascalCase で、openwarden 0.1.0 が要求する
  camelCase と不一致のため、復号前のパースで失敗（ADR に記録）

### 追加（キャッシュの有効期限）

- `SyncCache` に取得時刻（Unix 秒）を追加し、7 日で期限切れとする。
  期限切れは `CacheExpired` として分類しステータスへ表示
- 旧ビルドの `created_at` 欠落ファイルは best-effort で引き続き許可
- 純粋判定・旧 JSON 読み込み・serde 往復・ステータス文言のテストを追加
  （269 passed）

### 修正（復号失敗 URI の誤判定）

- ログイン項目の URI 復号に失敗した際、空リストとして扱い監査が
  `NoUri` を報告していた問題を修正。専用センチネルと
  `Finding::UriUninspectable` を追加し、「復号できませんでした」と区別
- 回帰テストを追加（265 passed）

### 修正（オフライン復元の鮮度通知）

- `AuthenticatedVault::from_cache` をログイン成功ステータスへ反映。
  キャッシュから復元した場合は「最新でない可能性があります」と案内
- 判定を純粋関数 `ui::logic::login_success_status` へ切り出しテストを追加
  （263 passed）

### 決定（オフラインキャッシュ writer）

- PoC ではキャッシュを読み取り専用の best-effort 復元として維持し、
  書き込み経路は接続しない方針を ADR に記録
- 上流 openwarden 0.1.0 が raw sync body を公開せず `Session` のトークンも
  private であることをローカル展開ソースで確認。独自 HTTP 実装は攻撃面の
  拡大に見合わないと裁定し、再検討トリガを明記

### 修正（デバイス ID 永続化の失敗伝播）

- `ensure_device_id` が設定ファイルへの保存失敗を握り潰していた問題を修正。
  失敗を呼び出し側へ伝え、未保存の ID を破棄して再試行可能にした
- 乱数生成失敗は `AppError::RandomUnavailableCause`、保存失敗は
  `AppError::SettingsSaveCause` として原因を保持
- 失敗時に `r` で再試行できるよう UI の案内とフラグを整合
- 保存失敗→再試行成功・cause 到達性の回帰テストを追加（262 passed）

### 修正（クリップボード通知の正確化）

- コピー元の内容が読めず復元できない場合でも「N秒後に復元」と表示していた
  問題を修正。復元可能なときだけ復元を約束する文言を表示する
- 判定を純粋関数 `ui::logic::clipboard_copy_status` へ切り出し、
  両経路のテストを追加（261 passed）

### 修正（キャッシュ復元エラーの分類表示）

- キャッシュが無い場合は従来どおり「同期に失敗しました」、存在するが使えない
  場合は破損・読込失敗・バージョン不一致・サーバー不一致の理由を
  ステータスへ表示するようにした
- `cached_sync_for_detailed` を追加し既存の `cached_sync_for` はラッパー化。
  分類ロジックを `cache_error_message` へ一本化し、未知バリアントを
  「破損」と誤報告しないようにした
- 分類・誤分類検出のテストを3件追加（260 passed）

### 検証ゲートの整備

- markdownlint の対象を `docs/**/*.md` 全域へ拡大し、CI の `extra_gates`
  で `markdownlint-cli@0.50.0` を実行するようにした
- README のローカルゲートから `-D clippy::<lint>` の重複指定を削除し、
  `cargo deny check` を追加。ゲート順を CI と一致させた

### 修正（エラー変換の誤分類）

- `From<AppError>` の catch-all を廃し、OS 乱数源の失敗などが
  「同期に失敗しました」／「復号キーが応答にありません」／
  「設定ファイルを読み込めません」と誤表示される問題を修正
- `AppError` と各 UI 向けエラー型に `Other` バリアントを追加。
  `UnlockError` は元メッセージを保持し、残りは汎用文言で誠実に表示
- `cache_error_message` も未分類エラーを「キャッシュが破損」と報告する
  経路を修正し、汎用文言を返すようにした
- 誤分類検出と round-trip の回帰テストを2件追加（257 passed）

### 修正（カード詳細のマスキング）

- カード番号の末尾抽出が空白区切りに依存し、非区切りの実データで全桁が
  表示される問題を修正（`src/ui/app.rs:342-346`）
- `ui::logic::card_last_four` を追加し、区切り文字を無視して末尾最大4桁を
  表示（4桁未満はそのまま、数字なしは「なし」）。区切りあり／なし／
  全角数字混入／空文字のテストを追加

### 完了（エージェントチーム・第9弾）

- 共通 `AppError` で原因チェーンを保持し、cache 失敗を3系統に分離
- link-local 検証を解決先 IP / メタデータホスト / 埋め込みリテラルへ拡張
- UI モジュールの過剰な `pub` を整理
- 全残タスク完了（当時点の todo.md 未着手は0件。README の既知制約は残存）

### 並列対応（エージェントチーム・第8弾）

- Dependabot / cargo deny による依存・ライセンスゲートを追加
- 同期失敗時に暗号化キャッシュから復元する経路を接続
- テスト属性を `#[test]` に統一し、例外3ファイルに理由を明記
- README に `[Unreleased]` と ADR ログの運用ルールを追記

### 並列対応（エージェントチーム・第7弾）

- デバイス ID を永続化し、再ログイン / 再同期で同じ識別子を使用
- SSH 公開鍵から fingerprint を再計算して不一致を検出
- 選択解除後のスクロールを共通メソッドへ集約
- 辞書パスワード判定の上限を定数化し境界を明示

### 並列対応（エージェントチーム・第6弾）

- 実ログインでパスワード / TOTP を実復号し、監査に対象外件数を表示
- F1 でフォーカスを復帰、選択行をテキストマーカーでも表示
- TOTP 失敗時の文言を `TotpError::message()` に統一
- README にドキュメント導線・コントリビューション・Kubuntu 例を追加

### 並列対応（エージェントチーム・第5弾）

- 実ログイン / モック遷移で入力状態を共通リセット
- メール 254 文字・認証フィールドの長さ上限を追加
- 監査 / 生成 / 設定パネルに縦スクロールを追加
- `Finding::InsecureUri` にマスク済み URI のみを格納
- ADR 索引へ変更ログの導線を追加し、README のゲート順序を統一

### 並列対応（エージェントチーム・第4弾）

- フォルダ名の復号失敗でもボールトを維持し、エラー系統ごとに案内を分岐
- 検索を Unicode NFKD 正規化し、空名と Cf 系文字を適切に扱う
- 同期キャッシュを `XDG_CACHE_HOME` 配下へ移動（旧パスは読み取り専用）
- キーガード分岐の回帰テストを追加
- `idle_lock_due` を `checked_duration_since` 化して時刻逆行に耐える

### 並列対応（エージェントチーム・第3弾）

- ログイン秘密と生成結果を `Zeroizing` 化し、成功時に認証情報を消去
- `revision_date` パースでうるう年・RFC3339 オフセット・算術オーバーフローを検証
- 設定にスキーマバージョンを追加し、未知バージョンを安全に拒否
- テスト名とアサーションの乖離を修正（TOTP / クランプ / 非漏洩）
- README に実接続手順・API key 権限と専用アカウントの注意を追記

### 並列対応（エージェントチーム・第2弾）

- パスワード生成で各文字クラス最低1文字を保証し、推定プールを生成側と共有
- 単語リストを prefix-free 化してデフォルト4語を Weak 判定から回避
- 同期データの同一 ID を排除し、revision 単調性と変更監査ログを追加
- 1秒 ticker を絶対 deadline ベースにしてドリフトを解消
- ウィンドウ生成失敗時に `cx.quit()` を呼ぶ

### 並列対応（エージェントチーム）

- ログイン成功時の `last_activity` 更新
- 監査の誤判定を修正（空パスワード / 不正 TOTP / 空カード番号 / 辞書判定）
- 設定ファイルの読み込みを堅牢化（ネスト default / フィールド単位
  フォールバック / 1 MiB 上限）

### ログイン処理

- 復号・同期データ取り込みを `smol::unblock` で UI スレッド外へ移動
- 認証失敗 / 復号失敗 / 成功を `LoginResult` で区別

### 監査パネル

- レポート未生成時に Audit パネルへの遷移を Vault へ戻し、キー操作が
  効かなくなる問題を解消
- 実ログイン成功時に監査を生成するようにした

### クリップボード

- 連続コピー時に直前の内容を保存し直すよう修正
- 元データが読めない場合は復元せず、復元時にステータスを更新

### 設定の一本化

- `server_url` / `email` / 生成設定のミラーを廃止し、`Settings` を唯一の
  真実源に統一。ロック画面・設定パネル・生成キーの編集が即座に反映。

### キー入力

- Ctrl/Cmd/Fn のキーを判定から除外し、OS ショートカットと競合しないようにした
- `keystroke.key_char` を優先して IME 確定文字を一括挿入
- Shift 文字を `key_char` 経由で判定し、Shift+Y が効かない問題を解消

### パネル切替

- `set_panel()` に集約して編集 / 検索状態をクリアし、移動先でキーが
  効かなくなる問題を解消
- Esc が編集中は「確定」であることを README / 画面ヘルプに明記

### 一時ファイルの安全性

- 一時ファイルを `tempfile` に置き換え、一意名・0600・RAII 後始末・
  atomic rename を実現（既存ファイルの権限も是正）

### 認証の競合制御

- 非同期ログインに試行世代トークンを導入し、ロック / モック解除 /
  新しいログイン / 検証失敗 / 認証値変更後の古い結果を破棄

### 監査閾値の検証

- `sanitized()` で監査閾値も丸め、手編集された壊れた値で監査が
  無効化／全件 Stale になる問題を防止

## [0.1.101] - 2026-11-17

> 注: 以下のリリース済みエントリは当時の名称（`KeyAction` など）を維持して
> います。現行名は `[Unreleased]` の `UiAction` を参照してください。

### メタデータの更新

- レビューレポートの verified 日時を最終更新

## [0.1.100] - 2026-11-17

### 可読性の改善

- README の残る長い行を折り返して可読性を向上（続き）

## [0.1.99] - 2026-11-17

### 行の折り返し

- README の残る長い行を折り返して可読性を向上

## [0.1.98] - 2026-11-17

### リモートの記録

- リモート / upstream 未設定の事実をレビューレポートに明記

## [0.1.97] - 2026-11-17

### 監査の検証

- finding が空の監査項目で worst() が None を返すことを検証

## [0.1.96] - 2026-11-17

### 検証エビデンス

- レビューレポートの verified 日時を更新

## [0.1.95] - 2026-11-17

### 可読性

- README の長い行を折り返して可読性を向上

## [0.1.94] - 2026-11-17

### エラー型

- `CacheLoadError` / `SettingsLoadError` に `Display` / `Error` を実装し
  他エラー型と一貫性を確保

## [0.1.93] - 2026-11-17

### 読み込みの検証

- 設定ファイルの読取失敗（EISDIR）を `ReadFailed` として検証

## [0.1.92] - 2026-11-17

### SSRF の検証

- fe80::/10 link-local 範囲の境界を検証

## [0.1.91] - 2026-11-17

### 入力の検証

- メール検証が前後の空白を許容することを検証

## [0.1.90] - 2026-11-17

### キーの説明

- `g` キーが監査結果生成後のみ有効である旨を README に明記

## [0.1.89] - 2026-11-17

### スコアの検証

- 強度スコアのクランプ（負値 / 64 bit）を検証

## [0.1.88] - 2026-11-17

### 強度の検証

- 強度バケットのしきい値（40 / 64 / 90 bit）を検証

## [0.1.87] - 2026-11-17

### 日時の検証

- Revision 日時の範囲外・不正形式の拒否を検証

## [0.1.86] - 2026-11-17

### 依存の整理

- 未使用だった `data-encoding` を削除（cargo 1.100 の manifest 警告を解消）

### 生成の検証

- passphrase の区切り文字が空のとき単語が連結されることを検証

## [0.1.85] - 2026-11-17

### エラーメッセージ

- `UnlockError` の全バリアントが空でないメッセージを返すことを検証

## [0.1.84] - 2026-11-17

### 入力の境界

- 空の認証フィールドでの Backspace が no-op であることを検証

## [0.1.83] - 2026-11-17

### フィルタの検証

- フォルダ / フォルダなしフィルタから「すべて」へ戻る分岐を検証

## [0.1.82] - 2026-11-17

### 設定の反映

- 永続化されたジェネレータ設定が UI 状態へ反映されることを検証

## [0.1.81] - 2026-11-17

### セキュリティの検証

- 設定ファイルのディレクトリ 0700 / ファイル 0600 をテストで保証

## [0.1.80] - 2026-11-17

### モジュール案内

- クレートルートの rustdoc に主要モジュールの一覧を追加

## [0.1.79] - 2026-11-17

### ライセンスの記録

- 依存ライセンスの棚卸し結果（MPL-2.0 3 件）をレビューレポートに記録

## [0.1.78] - 2026-11-17

### エントロピーの検証

- 非 ASCII パスワードが wide pool で評価されることを検証

## [0.1.77] - 2026-11-17

### キー表の修正

- キー表の TOTP コピーの復元時間を設定可能である旨に修正

## [0.1.76] - 2026-11-17

### 既定値の整理

- ログインタイムアウト既定値を `auth::DEFAULT_LOGIN_TIMEOUT` から参照
- 未使用になった `clipboard::CLEAR_SECONDS` を削除

## [0.1.75] - 2026-11-17

### 復元の境界

- クリップボード復元秒数 0 の場合に即座期限切れになることを検証

## [0.1.74] - 2026-11-17

### メタデータ

- レビューレポートに verified メタデータを追加（RFC 3339）

## [0.1.73] - 2026-11-17

### 同期テストの分割

- 同期変換のテストを `src/vault_sync_tests.rs` に分割し、
  `src/vault_sync.rs` を 215 行から 169 行に削減

## [0.1.72] - 2026-11-17

### 検証手順

- README の検証手順に `cargo audit` と markdownlint を追加し CI と整合

## [0.1.71] - 2026-11-17

### 検証の記録

- テストが並列 / 直列の両方で同一結果になることを確認し記録

## [0.1.70] - 2026-11-17

### メモリ保護の説明

- メモリ保護の限界（再確保の旧コピーは保証外）を README に明記

## [0.1.69] - 2026-11-17

### 境界値の検証

- 自動ロック時間の範囲外の値が有効範囲に丸められることを検証

## [0.1.68] - 2026-11-17

### 検索の安定化

- 検索クエリが `Vault::view()` で小文字化される契約をテストに明記

## [0.1.67] - 2026-11-17

### 検索契約の検証

- `matches_query` が小文字の needle を期待する契約をアサーションで固定

## [0.1.66] - 2026-11-17

### 同期の記述

- 実ログイン時のパスワード / TOTP 保持方法を実装に合わせて修正

## [0.1.65] - 2026-11-17

### 監査メッセージの検証

- 監査結果の全バリアントが空でないメッセージを持つことを検証

## [0.1.64] - 2026-11-17

### 設定テストの分割

- 設定のテストを `src/settings_tests.rs` に分割し、
  `src/settings.rs` を 270 行から 151 行に削減

## [0.1.63] - 2026-11-17

### モジュール一覧

- README のモジュール一覧をキー分類テストの分割に合わせて修正

## [0.1.62] - 2026-11-17

### キャッシュテストの分割

- キャッシュのテストを `src/cache_tests.rs` に分割し、
  `src/cache.rs` を 349 行から 205 行に削減

## [0.1.61] - 2026-11-17

### TOTP テストの分割

- TOTP のテストを `src/totp_tests.rs` に分割し、
  `src/totp.rs` を 366 行から 186 行に削減

## [0.1.60] - 2026-11-17

### キー分類テストの分割

- キー分類のテストを `src/ui/keys_tests.rs` に分割し、
  `src/ui/keys.rs` を 415 行から 260 行に削減

## [0.1.59] - 2026-11-17

### 認証テストの分割

- 認証ロジックのテストを `src/auth_tests.rs` に分割し、
  `src/auth.rs` を 462 行から 310 行に削減

## [0.1.58] - 2026-11-17

### 生成テストの分割

- ジェネレータのテストを `src/generator_tests.rs` に分割し、
  `src/generator.rs` を 522 行から 301 行に削減

## [0.1.57] - 2026-11-17

### 監査テストの分割

- 健全性監査のテストを `src/health_tests.rs` に分割し、
  `src/health.rs` を 788 行から 454 行に削減

## [0.1.56] - 2026-11-17

### テストの分割

- vault モデルのテストを `src/model_tests.rs` に分割し、
  `src/model.rs` を 1083 行から 684 行に削減

## [0.1.55] - 2026-11-17

### 現状の記述

- README の現状記述を設定可能化・秘密保護の実装に合わせて更新

## [0.1.54] - 2026-11-17

### 生成設定の検証

- `sanitized()` でジェネレータの長さ（4〜128）/ 語数（2〜20）も丸め、
  設定ファイルの不正値による過大な確保を防止

## [0.1.53] - 2026-11-17

### レビューの記録

- レビューレポートの対応済み項目に zeroize / 検索除外 / Debug マスキングを反映

## [0.1.52] - 2026-11-17

### 個人情報のマスキング

- `IdentityData` の個人情報と `LoginUri` の URI を `Debug` からマスク

## [0.1.51] - 2026-11-17

### 設定のマスキング

- `Settings` の `Debug` からメールアドレスを除外

## [0.1.50] - 2026-11-17

### TOTP 表示の検証

- シークレット変更後の TOTP 表示が古いコードを再利用しないことを検証

## [0.1.49] - 2026-11-17

### 認証情報のメモリ保護

- `TotpState` の表示中シークレットを `Zeroizing<String>` に変更し、
  ロック時にバッファを消去

## [0.1.48] - 2026-11-17

### 検索の説明

- パスワード / TOTP シークレットが検索対象外である旨を README に追記

## [0.1.47] - 2026-11-17

### 検索の安全性

- TOTP シークレットを検索対象から除外し、検索ヒントによる漏洩を防止

## [0.1.46] - 2026-11-17

### ADR ログ

- ADR 変更ログにインデックスの導線追加を反映

## [0.1.45] - 2026-11-17

### テストの厳密化

- generated 値の Debug マスキングテストを厳密化

## [0.1.44] - 2026-11-17

### 生成値のマスキング

- `GeneratorState` の `Debug` から生成済みパスワード / passphrase を除外

## [0.1.43] - 2026-11-17

### 設定の安全性

- 読み込み・保存時にタイミング設定を安全な範囲へ丸める `sanitized()` を追加
  （自動ロック1〜60分、ログイン/クリップボード1〜3600秒）

## [0.1.42] - 2026-11-17

### クリップボード設定

- 復元までの秒数を `Settings.clipboard_restore_seconds` から読み込むよう変更
  （既定30秒、設定ファイルで調整可能）

## [0.1.41] - 2026-11-17

### ログイン設定

- ログインのタイムアウトを `Settings.login_timeout_seconds` から読み込むよう変更
  （既定30秒、設定ファイルで調整可能）

## [0.1.40] - 2026-11-17

### キャッシュの検証

- キャッシュ読み込みの読取失敗（EISDIR）を `ReadFailed` として検証

## [0.1.39] - 2026-11-17

### 監査閾値

- 弱パスワード閾値の下限を 1 bit に設定し、0 による全件 weak 化を防止

## [0.1.38] - 2026-11-17

### 未使用 API の削除

- テスト専用の `imports_logins_only()` を削除し、未使用 import を整理

## [0.1.37] - 2026-11-17

### CI コメント

- clippy lint 設定に関するコメントを最新化

## [0.1.36] - 2026-11-17

### 静的解析

- `clippy::undocumented_unsafe_blocks` を deny に追加（共通指示セクション15）

## [0.1.35] - 2026-11-17

### 起動時エラー

- ウィンドウ生成失敗時に `Debug` 詳細を出力するよう改善

## [0.1.34] - 2026-11-17

### 認証入力のメモリ保護

- 認証入力の client_secret / master_password を `Zeroizing<String>` に変更し、
  ロック時・Drop 時に最終バッファを消去（zeroize 1.9 を直接依存に追加）
- 敵対的レビューで再確保時の旧コピーは保証外であることを確認し、
  ドキュメントとテスト名を実態に合わせて修正

### デバッグ出力のマスキング

- `ItemData` / `CardData` / `SshKeyData` の `Debug` を手実装し、
  パスワード・TOTP・カード番号・セキュリティコード・秘密鍵をマスク

## [0.1.33] - 2026-11-17

### ドキュメントの導線

- ADR インデックスから上位のドキュメント一覧への導線を追加

## [0.1.32] - 2026-11-17

### 同期データの検証

- 同期レスポンス解析で profile.id 欠落を拒否するケースを追加

## [0.1.31] - 2026-11-17

### TOTP の等価性

- TOTP コードの等価性が有効期間メタデータのみに基づくことを検証

## [0.1.30] - 2026-11-17

### 監査レポートの検証

- 監査レポートの insecure URI メッセージに認証情報・クエリが含まれないことを検証

## [0.1.29] - 2026-11-17

### 回帰テスト

- 16進数表記 IPv4（`0xa9fea9fe`）も link-local として検出される回帰テストを追加

## [0.1.28] - 2026-11-17

### SSRF 対策の強化

- IPv4-mapped IPv6 アドレス（`::ffff:169.254.169.254`）による link-local フィルタの
  すり抜けを修正

## [0.1.27] - 2026-11-17

### 入力検証

- メールアドレスの検証で複数 `@` と連続ドットを拒否するよう強化

## [0.1.26] - 2026-11-17

### 乱数生成の検証

- 乱数生成の境界値（bound=1 / 256 / 994）を検証し、rejection sampling の
  両分岐をカバー

## [0.1.25] - 2026-11-17

### テスト

- URI マスキングに IPv6・ユーザー情報を含む境界ケースのテストを追加

## [0.1.24] - 2026-11-17

### 設定

- 自動ロック時間を設定パネルから 1〜60 分で調整可能に変更
  （`Settings.idle_lock_seconds` として永続化）

## [0.1.23] - 2026-11-17

### PAN の検索マスキング

- カード番号の検索対象を、区切り文字の有無にかかわらず末尾4桁のみに制限
  （完全な PAN が検索で漏れる問題を修正）

## [0.1.22] - 2026-11-17

### エビデンスの最新化

- レビューレポートの検証結果を最新化（テスト数、doc ゲート、Runtime Proof）

## [0.1.21] - 2026-11-17

### 目的の明確化

- README の目的に達成状況と ADR への導線を追記

## [0.1.20] - 2026-11-17

### rustdoc

- リンク警告3件を修正し、CI に `cargo doc` ゲートを追加

## [0.1.19] - 2026-11-17

### ドキュメントの索引

- `docs/index.md` を追加し、ADR とレビューレポートへの導線を整備

## [0.1.18] - 2026-11-17

### キャッシュ

- `cache::load_detailed` で不在/読取失敗/JSON 破損/バージョン不一致を区別

## [0.1.17] - 2026-11-17

### 単語リストの分離

- パスフレーズ用単語リストを `src/words.rs` に分離し、
  `src/generator.rs` を 1516 行から 519 行に削減

## [0.1.16] - 2026-11-17

### モジュール分割

- キー分類とジェネレータキー処理を `ui/keys.rs` に分離し、
  `ui/logic.rs` を 520 行から 121 行に削減

## [0.1.15] - 2026-11-17

### コードの整理

- 本実装に埋め込まれていたテスト専用ハック `is_test_invalid_secret` を削除
- `random_index` / `to_text` の陳腐化した doc comment を実態に合わせて修正

## [0.1.14] - 2026-11-17

### ドメイン層への集約

- 復号・同期データ取り込み・model 変換を `auth::unlock_and_import` に
  集約し、UI から openwarden / vault_sync への直接依存を削除

### 入力の統一

- キーボード・マウス両方の操作を `apply_action` に集約し、
  描画層からの直接状態変更を排除

### タイマー処理

- 1秒 tick の判定を `evaluate_tick` として純粋関数化し、
  クリップボード復元・TOTP更新・自動ロックの優先順位をテストで保証

## [0.1.13] - 2026-11-17

### ライセンス

- GNU 公式の AGPL-3.0 全文を LICENSE として追加し、README にライセンス表記を記載

## [0.1.12] - 2026-11-17

### CI

- CI の `clippy_args` 重複を削除し、`Cargo.toml` の `[lints.clippy]` を
  唯一の設定源に統一（実際に deny が効くことを確認済み）

### ドキュメント

- README に MSRV（Rust 1.88 以上）を記載
- Cargo.toml に gpui-kit 固定理由のコメントを追加

### 認証フロー

- `Enter` を常に実認証に変更し、モック vault の解除を `m` キーに分離

## [0.1.11] - 2026-11-17

### ファイル書き込み

- 設定・キャッシュの保存を一時ファイル + atomic rename に変更し、
  書き込み途中の終了による破損を防止

### 設定の読み込み

- 設定ファイルの不在・読取失敗・JSON 破損を区別し、
  起動時のステータスに通知するよう変更

## [0.1.10] - 2026-11-17

### URI の表示制限

- URI をスキームとホストのみ表示する `mask_uri` を追加し、
  詳細パネルと監査レポートからクエリや認証情報を除外

## [0.1.9] - 2026-11-17

### 監査の純粋化

- 監査レポート生成を `compute_audit` として純粋関数化し、時刻を引数にして
  再現性をテストで保証

## [0.1.8] - 2026-11-17

### テキスト入力の分離

- `InsertChar` / `Backspace` を入力先ごとの7アクションに分離し、
  input.rs のモード推測分岐を排除

## [0.1.7] - 2026-11-17

### 入力処理の明確化

- 曖昧な `FinishEdit` を `FinishAuthEdit` / `FinishSearch` /
  `FinishSettingsEdit` に分離し、入力モードごとの動作を明示化

## [0.1.6] - 2026-11-17

### キャッシュの安全性

- キャッシュのアカウント不一致とサーバー不一致を別エラーに分離
- `SyncCache` の `Debug` 出力で同期ボディをマスク

### モジュール構成

- `ui::model` を `ui::state`、`ui::auth` を `ui::login_flow` に改名し、
  ドメイン側の `model` / `auth` との名前衝突を解消

## [0.1.5] - 2026-11-17

### ロジック整理

- 監査閾値の調整計算を純粋関数化し、上限・下限のクランプをテストで保証
- ジェネレータ設定のトグル処理を純粋関数化し、オプション切替・長さ調整・
  区切り文字の循環をテストで保証

## [0.1.4] - 2026-11-17

### セキュリティ

- メールアドレスの形式検証を追加
- link-local アドレス（169.254.0.0/16, fe80::/10）をサーバー URL として拒否

## [0.1.3] - 2026-11-17

### 新規追加

- クリップボード状態、TOTP 表示状態、認証状態、Vault ビュー状態を
  独立モジュールへ抽出し、それぞれのテストを追加（合計101件）

### 状態管理の改善

- 選択状態を行インデックスから安定した項目 ID へ移行し、
  フィルタ・ソート変更後の不整合を構造的に解消

## [0.1.2] - 2026-11-17

### 追加

- UI の純粋判定ロジックとキー分類（`logic.rs` / `timing.rs`）を追加し、
  単体テストを11件（合計91件）に拡充

### 修正

- お気に入りフィルタ中に選択項目の星を外すと選択が一覧から外れたままになる問題を修正

## [0.1.1] - 2026-11-17

### 新機能

- 5分間の無操作で自動ロックするアイドルタイマー

### Fixed

- クリップボード復元の期限管理を単調時計（`Instant`）に変更し、
  システム時刻の逆行の影響を受けないようにした
- レビューで指摘された設定画面の入力巻き戻り、認証情報の平文表示、
  ファイル権限、CI タグトリガーなどを修正（詳細は
  [docs/review-report.md](docs/review-report.md)）

## [0.1.0] - 2026-11-17

> 注: 以下の初期リリース記述のうち「パスワード / TOTP は復号しない」
> 「キャッシュは認証フローに未接続」「実サーバーへの接続テスト未実施」は
> その後の変更で解消済み（opt-in E2E を実施）。
> 現状は `[Unreleased]` と README / ADR を参照。

### Added

- GPUI によるロック画面と vault 一覧、監査 / 生成 / 設定の各パネル
- 一覧のフィルタ・ソート・検索（lib の `Vault::view()` に委譲）
- TOTP の実コード生成、1秒ごとのカウントダウン、クリップボードコピー
- パスワード / passphrase 生成と強度表示
- 30秒後にクリップボードを復元する仕組み（ロック時も即復元）
- `openwarden` による実ログイン・同期・復号（API key + マスターパスワード）
- ログインの30秒タイムアウトと `r` キーによる再試行
- 設定の JSON 永続化（サーバーURL / メール / 生成設定 / 監査閾値）
- 暗号化済みアイテムを含む平文 JSON のオフラインキャッシュ（キーは保存しない、
  認証フローには未接続）
- 一覧行のクリックとヘッダーのパネル切替ボタンによるマウス操作
- 共通ワークフローへの CI 委譲と `cargo audit` ゲート
- ADR: `docs/adr/adr-20261116-openwarden-integration.md`

### Changed

- UI を独自モックデータから lib の `model::Vault` に接続
- 実ログイン時にログイン項目の名前 / username / URI を復号して表示
- UI の状態型とパネル描画を `src/ui/` に分割
- 検証コマンドを CI ゲート（`--all-targets --locked`、`-D warnings`）と統一

### Security

- 認証情報は `SecretString` で保持し、`Debug` 出力に漏らさない
- キャッシュ保存前に `profile.key` / `privateKey` を除去し、マスターパスワードのオフライン推測を防止
- パスワードと TOTP 秘密は復号してモデルに保持しない
- ロック時に認証情報・生成結果・監査結果をメモリから消去

### Known limitations

- 実サーバーへの接続テストは認証情報がないため未実施
- ログイン以外の item kind はモックデータのまま
- キャッシュは openwarden 0.1.0 の API 制約で認証フローに未接続
- OS keyring 連携と完全なロック時メモリ保護は未実装
