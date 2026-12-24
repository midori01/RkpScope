# RKP Scope

[![Build and release](https://github.com/midori01/RkpScope/actions/workflows/build.yml/badge.svg)](https://github.com/midori01/RkpScope/actions/workflows/build.yml)

[English](README.md) | [日本語](README.ja.md)

KernelSU / APatch / Magisk + Zygisk 向けの RKP メーカー整合モジュールです。主に **Google Pixel 端末**を想定して設計されていますが、汎用 Android 端末における RKP・Oh My Keymint（OMK）・GMS の基本的な整合にも対応しています。

使用中の RKP keybox 証明書（`map[3]`）に記載されたメーカー名に合わせてシステムプロパティと OMK 設定を自動同期しつつ、**Keystore のルーティング範囲（スコープ）に応じたプロセス単位の復元**を行うことで、**Google VPN（VPN by Google）**、**Magic Cue（`pixel_pearl`・日本語等の非英語ロケール対応）**、**Pixel カメラ**、**Play Integrity STRONG**、および各種環境検出の通過を同時に実現します。

## 主な特長

- **Google VPN (`com.google.android.apps.privacy.wildlife`) への対応**
  OMK の `scoop` 対象外プロセスは、実機ハードウェアの **System KeyMint** を直接利用するため、OTP に記録された純正メーカー名（`Google`）が検証されます。本モジュールはスコープ外プロセスに対して `manufacturer_for_attestation` を純正値へ戻すことで、`AndroidHardwareCerts` 生成時の `Error::Km(r#CANNOT_ATTEST_IDS)` およびサーバー認証拒否（`errorState = 5`）を防ぎます。
- **Magic Cue・日本語ロケールの維持 (`pixel_pearl`)**
  `com.google.android.gms` および `com.google.android.gms:persistent` に対して表示用の `Build.MANUFACTURER` と `ro.product.manufacturer` を `Google` に復元します（構成証明用の `manufacturer_for_attestation` は OMK スコープ、または非 OMK プロバイダでは RKP 値を維持）。システム全体のメーカー名を他社製に書き換えた際に生じる Phenotype フラグの格下げ（`PsiEligibility__supported_locales_list` から `ja` や `ja-JP` が外れて利用不可になる問題）を解消しつつ、`com.google.android.gms.unstable` や Play Integrity の検証挙動には影響を与えません。
- **Keystore スコープ連動の動的判定**
  プロセス起動時に OMK の `config.toml` / `injector.toml`（`scoop`・`deny_packages`・`[main].enabled`・`[filter].enabled`）、または TrickyStore / TEESimulator の `target.txt` を動的に評価します。プロバイダが介入するアプリは RKP 側の `manufacturer_for_attestation` を維持し、System KeyMint にフォールバックする Pixel 純正アプリ（Google VPN、`com.google.android.as.oss`、衛星メッセージ `stargate`、Pixel カメラ等）には純正値を自動適用します。
- **検出アプリやパススルー対象へのフックなし**
  環境検出系アプリ、Play Integrity ワーカー（`com.google.android.gms.unstable` / `com.google.android.gms:snet` / `com.google.android.gms:droidguard`）、GMS サブプロセス（`:persistent` を除く `com.google.android.gms:*`）、サンドボックスレンダラ、スコープ内 Play ストアには PLT フックを一切入れず、`DLCLOSE_MODULE_LIBRARY` により即座にアンロードします（`Build` フィールドの書き換えはライブ keybox 切り替え後のみ実行）。
- **WebUI 内蔵（KernelSU / APatch / WebUI-X 対応）**
  ファイルを直接編集することなく、**アプリ**・**Keybox**・**設定**の 3 タブ構成による Material You 対応 WebUI から、アプリ検索（アプリ名・パッケージ名・UID）、8 種別フィルタ、アプリごとの 4 選択（**自動（推奨）** / **純正メーカーを強制** / **keybox のメーカーを維持** / **詳細: 純正 + SystemProperties フック**）および一括複数選択（**自動** / **純正を強制** / **keybox維持** + **変更アプリを停止**）、keybox 証明書の確認と手動失効チェック、Oh My Keymint の StrongBox keybox 管理、モジュール設定（OMK 同期・vendor 上書き、`user.conf`）、ログカードでのデバッグログ切り替え、即時適用（Hot Apply）、およびログのコピー・確認を行えます。

## 既定ポリシー

| 対象プロセス | 表示メーカー (`Build.MANUFACTURER`) | 構成証明 (`MANUFACTURER_FOR_ATTESTATION`) | フック (`libandroid_runtime.so`) |
|---|---|---|---|
| Play Integrity ワーカー (`gms.unstable`, `gms:snet`, `gms:droidguard`) | keybox メーカー | keybox メーカー | なし (`dlclose`) |
| 検出アプリ (`detectors.list`)、GMS サブプロセス (`com.google.android.gms:*`、`:persistent` を除く)、`:sandboxed_process`、スコープ内 `com.android.vending` | keybox メーカー | keybox メーカー | なし (`dlclose`) |
| GMS Phenotype (`com.google.android.gms`, `com.google.android.gms:persistent`) | 純正メーカー | OMK 対象内または非 OMK プロバイダは keybox メーカー、OMK 対象外は純正メーカー | SystemProperties フック + Java `Build` |
| Pixel アプリ (`scope.rules`) | 純正メーカー | プロバイダ対象内は keybox メーカー、対象外は純正メーカー | SystemProperties フック + Java `Build` |
| 一般アプリ（ユーザー・システム） | 純正メーカー | OMK 対象内は keybox メーカー、対象外（および非 OMK）は純正メーカー | なし（Java `Build` のみ・`dlclose`） |

WebUI のアプリ別選択肢:

- **自動（推奨）**: 個別指定を解除し、上記の組み込みポリシーに従います。
- **純正メーカーを強制** (`user_stealth.list`): フックなしで Java `Build` フィールドを常に純正メーカーへ固定します（OMK 対象内では構成証明に keybox 値を維持）。既定で keybox 側になる検出アプリ等にも有効です。
- **keybox のメーカーを維持** (`user_keep.list`): フックなしで常に keybox のメーカーを維持します。
- **詳細: 純正 + SystemProperties フック** (`user_full.list`): `libandroid_runtime.so` の `SystemProperties` もフックして純正メーカーを返します。モジュールとフックがメモリに残り、アプリ固有のネイティブコードから libc 経由で直接読み取るプロパティには引き続き keybox のメーカーが見えます。

> **補足:** Pixel / GMS 向けルール（`scope.rules`）は保守されているパッケージ許可リストと `com.google.android.apps.pixel.*` の前方一致に依存しているため、今後追加される新しい Pixel 純正アプリはリスト更新が必要になる場合があります。

## Keybox タブ

- **有効な keybox**: 有効な Keystore プロバイダ（`Oh My Keymint` / `TrickyStore` / `TEESimulator`）、検出された RKP `map[3]` メーカー名（非 RKP やメーカー不明の状態を含む）、証明書のもっとも早い期限、およびプロビジョニング時に記録されたブート検証状態を表示します。ファイルパスは**詳細**にあります。
- **証明書一覧と有効期限**: `rkpctl` により有効な keybox（および OMK の `keybox_strongbox.xml` がある場合も対象）を検査し、鍵（`ecdsa` / `rsa`）ごとに 1 行で表示します。行をタップすると証明書チェーン（リーフ Subject・シリアル・発行者・有効期間）を確認できます。チェーンの有効期限はチェーン内でもっとも早い証明書の期限から算出され、残り日数とともに色分け表示されます（7 日以内で黄、3 日以内または期限切れで赤、有効期間前の証明書には警告バッジを表示）。各行には RKP プロビジョニング情報（メーカー・ビルド承認・パッチレベル）も含まれます。
- **失効チェック**: 手動実行専用で、**失効チェック**をタップしたときのみ動作します（ブート時やタブ表示時には通信しません）。HTTPS で Google の構成証明失効リスト（`https://android.googleapis.com/attestation/status`）を取得し、有効な keybox と StrongBox keybox 内の全証明書シリアルを照合します（ローカル生成の `DeviceID="strongbox-local"` チェーンはスキップ）。直近で成功した結果は対象ファイルの SHA-256 ハッシュとともに `/data/adb/rkp_scope/revocation.last` へ保存され、keybox ファイルが変更されるまで表示されます。Google の公開失効リストに対してシリアルを照合するのみであり、一致なしでも keybox が未失効・有効であることを保証するものではありません。
- **対応環境**: Keybox 証明書関連機能には Android 8.0 以上が必要です。

### StrongBox の無効化

- **StrongBox を無効化**は再起動後に適用されます。Titan セキュリティチップ（citadel）搭載の Pixel のほか、専用の HIDL StrongBox Keymaster 4.x サービスを備える端末（Snapdragon 版 Galaxy S21 など）および専用の AIDL StrongBox KeyMint サービスを備える端末（Xiaomi 17 Ultra など）に対応しています。利用には Oh My Keymint と、ホワイトアウトに対応した KernelSU メタモジュール（mountify や NoMount など）が必要です。単体版の Disable StrongBox モジュールは先に削除してください。また、OMK の keymint ラッパーが他で管理されている場合も適用できません。
- StrongBox を必須とする一部のアプリは動作しなくなる場合があり、StrongBox で保護されたアプリの鍵は失われます。OMK の既存の StrongBox 鍵も削除され（バックアップ先: `/data/adb/omk/keymaster.db.pre_nosb.bak`）、StrongBox を再度有効にしても戻りません。なお、個別の StrongBox keybox は再利用できるよう保持されます。
- 前回の起動が完了しなかった場合、次回起動時にこの設定は自動でオフになります。カードには適用状況と再起動の要否が表示されます。

#### テスト対象デバイス

| デバイス | Android | 種類 | 状況 |
| --- | --- | --- | --- |
| Pixel 10 Pro Fold | 17 | AIDL (Titan M2, citadel) | テスト済み |
| Galaxy S21 (SM-G9910, Snapdragon) | 15 | HIDL Keymaster 4.0 | テスト済み |
| Xiaomi 17 Ultra | 17 | AIDL KeyMint (Thales eSE) | 検出のみ確認 |

同じ構成の他の端末でも動作する見込みですが、未検証です。「非対応」や「一部適用」（Partial）と表示される場合は、端末のモデル名とログ（`/data/adb/rkp_scope/strongbox_off.log`）をお知らせください。

### StrongBox keybox（Oh My Keymint 専用）

- **Oh My Keymint** が有効なプロバイダとして動作しており、モジュールが有効（無効化・削除予定でない）かつ `/data/misc/keystore/omk` が存在する場合にのみ利用できます。**TrickyStore** と **TEESimulator** には個別の StrongBox keybox がないため、操作ボタンの代わりに案内メッセージが表示されます。
- `/data/misc/keystore/omk/keybox_strongbox.xml` に対して次の 3 つの操作を行えます。
  - **自己署名を生成**: 端末上でローカルの自己署名 StrongBox keybox（EC P-256 と RSA 2048、3 階層チェーン、有効期間 10 年）を生成し、既存ファイルを `/data/adb/rkp_scope/keybox_strongbox.xml.bak` へバックアップします（ローカル生成ファイルの上書き時に既存バックアップがある場合は保持）。
  - **削除**: `keybox_strongbox.xml` を削除し、StrongBox が TEE keybox に追従するように戻します（ローカル生成ファイル以外は削除前にバックアップへ退避）。
  - **バックアップから復元**: `/data/adb/rkp_scope/keybox_strongbox.xml.bak` がある場合に `keybox_strongbox.xml` を復元します。現在のファイルが有効なカスタム keybox の場合は両者を入れ替え、現在のファイルが新しいバックアップになります。
- **鍵の失効に関する注意**: OMK は `keybox_strongbox.xml` の変更を自動で再読込します。生成・削除・復元のいずれを行っても、以前の StrongBox ID で作成された鍵は OMK 側で無効化され、後からバックアップ XML を復元してもそれらの鍵は戻りません。StrongBox 鍵を使用するアプリでは再ログインや再登録が必要になる場合があります。
- **アンインストール時の動作**: アンインストールしても `/data/adb/rkp_scope/keybox_strongbox.xml.bak`（保存済みの StrongBox keybox）は保持され、OMK ディレクトリ内の `keybox_strongbox.xml` は変更されません。

## 再起動せずに変更を適用する

keybox を切り替えたら、WebUI の **即時適用（Hot Apply）** を選択してください。結果は WebUI に表示され、OMK `config.toml` の同期に失敗した場合は終了コード `1` とエラー表示で通知されます。新しく起動するアプリには、スコープに応じた最新のメーカー名が反映されます。実行中のアプリは強制停止してから開き直してください。実行中の `system_server` インスタンスは再起動するまで起動時の値を維持します。すでに起動している WebView zygote や app zygote からフォークされたプロセスは親プロセスの値を維持します。

keybox のメーカーを切り替えた場合、プロバイダ側で旧 keybox に紐づく鍵が失効すると、Keystore スコープ内のアプリで再ログインや生体認証・決済の再登録が必要になることがあります。検出にシビアな用途では再起動を推奨します。また、端末 ID をメモリにキャッシュする古い OMK ビルドでは KeyMint の再起動や端末の再起動が必要になる場合があります。

ホットインストール対応インストーラ（`KSU_HAS_HOT_INSTALL`）を備えた KernelSU では、アプリからのインストール時に現在のモジュールが有効かつこのブートで実行済みで、削除予定がなく、`arm64-v8a.so` が同一であれば更新が即時に適用されます。このブートで StrongBox の無効化が適用されている間は、ホットインストールを行いません。それ以外の場合も、動作中のモジュールへマネージャーから更新すると、通常は新しい WebUI とスクリプトをすぐに使えます（置き換えられない場合は、再起動まで以前の WebUI のままです）。更新を完了するには再起動が必要で、WebUI にその旨が表示されます。

## 背景と解決する課題

公開されている RKP keybox の証明書拡張（`OID 1.3.6.1.4.1.11129.2.1.30` / CBOR `map[3]`）には発行元 OEM のメーカー名が格納されています。端末側の `ro.product.manufacturer` や `ro.product.manufacturer_for_attestation` がこの値と食い違うと、環境検出アプリで不整合が指摘されたり、OMK の `config.toml` `[device].manufacturer` との不一致で `CANNOT_ATTEST_IDS` が発生したりします。

一方でシステム全体のメーカー名を単純に上書きすると、Google Pixel では次の問題が起きます。

1. **Magic Cue（日本語を含む地域設定）および GMS Phenotype の無効化**
   `com.google.android.gms` 系プロセスが Pixel 以外のメーカー名を認識すると、Pixel 専用の Phenotype 判定から外れ、対応言語リストが縮退します。
2. **スコープ境界における System KeyMint の `CANNOT_ATTEST_IDS`**
   - OMK の `scoop` に含まれるアプリ（`com.google.android.gms`、`com.google.android.apps.pixel.subzero` 等）は Keystore2 が RKP keybox 側へルーティングされるため、`ro.product.manufacturer_for_attestation` を RKP メーカー名に揃える必要があります。
   - `scoop` 外の Pixel 純正アプリ（Google VPN `com.google.android.apps.privacy.wildlife`、Private Compute Services `com.google.android.as.oss`、衛星 SOS `com.google.android.apps.stargate`、Pixel カメラ等）は実機の **System KeyMint** が直接処理するため、偽装されたメーカー名を渡すと `Error::Km(r#CANNOT_ATTEST_IDS)` となり認証に失敗します。

## 動作アーキテクチャ

- **`post-fs-data.sh` / `asn1_rkp.sh`（ブート時同期）**
  - 有効な Keystore プロバイダ（Oh My Keymint / TrickyStore / TEESimulator）を検出し、ITU-T X.690 準拠の DER 構造パーサと RFC 8949 CBOR デコーダを備えた Rust 製ツール `rkpctl` で証明書拡張から `map[3]` のメーカー名を取得します。`rkpctl` を実行できない場合は何も変更しません。
  - `/data/adb/rkp_scope/boot.state` にカーネルのブート ID と Zygote 起動時のメーカー名を記録します。純正メーカー名はブートごとに一度だけ取得し、再適用（Hot Apply）時の上書きを防ぎます。
  - `resetprop -n` でグローバルプロパティを更新する前に、OMK `config.toml` のパーミッション（`0660`）・所有者（`1017:1017`）・SELinux コンテキストを維持したまま `[device].manufacturer` をアトミックに更新し（即時適用でプロパティ反映に失敗した場合は OMK の変更をロールバック）、`/data/adb/rkp_scope/runtime.state` と `scope.rules` を生成します。
- **Zygisk Companion / プロパティフック（`arm64-v8a.so`）**
  - 復元対象プロセスは表示用の `Build.MANUFACTURER` を純正値へ揃え、一般アプリ・`user_*` リストでは OMK ルーティング対象のみ構成証明用の `Build.MANUFACTURER_FOR_ATTESTATION` を RKP 値に維持します（対象外および非 OMK プロバイダでは純正値へ復元）。グローバル値を使うパススルー対象（検出アプリ、`com.google.android.gms.unstable`、`com.google.android.gms:snet`、GMS サブプロセス、`:sandboxed_process`、スコープ内 Play ストア、`user_keep.list`）ではフックを入れずにライブラリをアンロードし、ライブで keybox を切り替えた後に限り `Build` フィールドを現在のグローバル値に揃えます（通常起動時は書き換えません）。
  - GMS Phenotype 対象プロセス（`com.google.android.gms`、`com.google.android.gms:persistent`）はフックありで表示系を純正値へ復元し、構成証明用は OMK 利用時に限り OMK ルーティングに従い（対象内は RKP 維持・対象外は純正復元）、非 OMK プロバイダでは RKP 値を維持します。
  - Pixel アプリ（`scope.rules`）はプロバイダのルーティング設定をプロセス単位で参照し、対象外プロセスに対しては `dl_iterate_phdr` と `/proc/self/maps` から特定した `libandroid_runtime.so` への PLT フックおよび `android.os.Build` 静的フィールド書き換えにより純正メーカー名を復元します。
  - `SystemProperties` PLT フック（`libandroid_runtime.so`）＋ Java 復元を適用するのは Pixel/GMS の `scope.rules` と `user_full.list` のみ（アプリ固有のネイティブ libc 直接読み取りには非適用）で、一般アプリの既定復元および `user_stealth.list` は Java `Build` フィールドのみ書き換えてフックなしでアンロードします。

## 設定と出力ファイル（`/data/adb/rkp_scope/`）

- `runtime.state`: Zygisk Companion と WebUI が参照する実行時スナップショット（有効な keybox XML を指す `keybox_path` を含む）。
- `scope.rules`: 起動時およびインストール時に保守リストと `com.google.android.apps.pixel.*` から自動生成される GMS / Pixel 向けルール一覧。
- `detectors.list`: 既定で RKP メーカーを維持する環境・構成証明検出アプリ一覧（起動・インストール時にモジュールから同期）。
- `user.conf` *（任意）*: `sync_omk=1`、`spoof_vendor=0`、`debug=0` を指定可能（設定カードに OMK 同期と vendor 上書き、ログカードに即時適用のデバッグログ記録スイッチを配置。通常は変更不要で、旧バージョンの廃止済みキーは無視されます）。
- `user_full.list` *（任意）*: **詳細: 純正 + SystemProperties フック** を適用するパッケージ一覧（1行1パッケージ、`libandroid_runtime.so`＋Java `Build` 復元。OMK 対象内は RKP 証明維持）。
- `user_stealth.list` *（任意）*: **純正メーカーを強制**（Java `Build` フィールドのみ書き換えて即座に `dlclose`、フックなし。OMK 対象内は RKP 証明維持）するパッケージ一覧（1行1パッケージ）。
- `user_keep.list` *（任意）*: **keybox のメーカーを維持**（自動復元から除外、フックなし）するパッケージ一覧（1行1パッケージ）。
- `keybox_strongbox.xml.bak` *（作成時のみ）*: ローカル StrongBox keybox の生成や既存ファイルの削除前に退避された、以前の OMK `keybox_strongbox.xml` のバックアップ。
- `revocation.last` *（作成時のみ）*: 直近で成功した手動失効チェックの結果と対象 keybox の SHA-256 ハッシュを保存したキャッシュ（keybox が変更されるまで表示）。
- `.align.lock`: ブート時の整合処理、即時適用（Hot Apply）、設定変更、および StrongBox 操作の重複実行を防ぐための `flock` ロックファイル。
- `companion.log` *（`debug=1` 時のみ出力）*: Companion の判定ログ（最大 256 KiB でローテーション）。

## ソース構成

- `rust/core`: DER / CBOR 証明書解析、OMK 設定、スコープとパッケージリストの規則、復元ポリシー（外部依存・`unsafe` なし）。
- `rust/rkpctl`: シェルスクリプトから呼び出すコマンドラインツール（`bin/rkpctl`）。証明書の検査と失効照合も担当します。
- `rust/companion`: 同じ規則を Zygisk Companion へ提供します。
- `src/native`: Zygisk エントリポイント、PLT フック、StrongBox 補助ツール（C / C++）。
- `src/kbtool`: Android の TLS と鍵生成が必要な、失効リストの取得とローカル StrongBox keybox の生成（Java）。
- `src/shell`・`src/webroot`: ブート処理、WebUI バックエンド、WebUI。

## ビルドとテスト

Android NDK によるクロスビルド（`.github/workflows/build.yml` の `ubuntu-24.04` CI を含む）および実機 Termux の Clang + `lld` ビルドの両方に対応しています。ビルドには **Rust**（クロスビルド時は `aarch64-linux-android` ターゲットも必要）、`kbtool.jar` のビルドには **JDK**（`javac`）と **`d8`**（`PATH` または `$ANDROID_HOME/build-tools` 配下）が必要で、テストの実行には `java`・`openssl`・`python3` も使用します。

```sh
bash build.sh
```

実行すると、C++ ユニットテスト（`tests/native_policy_test.cpp`）、Rust パーサのテスト（`rust/core/tests`、`rust/rkpctl/tests`）、ブート処理・ロールバック・アンインストールのテスト（`tests/boot_flow_test.sh`）、WebUI 制御スクリプトのテスト（`tests/webui_ctrl_test.sh`）、`kbtool` テスト（`tests/kbtool_test.sh`）、シェル・JS の構文チェック、共有ライブラリの ABI 監査（`libdl.so` / `libm.so` / `libc.so` 以外の依存禁止）、および実機での `dlopen(RTLD_NOW)` 検証が行われ、`rkpctl` と `kbtool.jar` を含む `dist/RKP-Scope-<version>.zip` と `.sha256` が生成されます。また `v*` タグの push により GitHub Actions 上で自動ビルドおよび GitHub Release の公開が実行されます。

## 謝辞

- [topjohnwu](https://github.com/topjohnwu/Magisk): Zygisk API v4 ヘッダ（`src/native/include/zygisk.hpp`）
- [Oh My Keymint](https://github.com/ITxiao6666/OhMyKeymint), [TrickyStore](https://github.com/5ec1cff/TrickyStore), [TEESimulator](https://github.com/JingMatrix/TEESimulator): 連携対応している各 Keystore プロバイダプロジェクト
- [Najip/RKP-Mfr-Auto-Match](https://github.com/Najip/RKP-Mfr-Auto-Match): RKP `map[3]` メーカー名同期の着想にあたり参考としました
