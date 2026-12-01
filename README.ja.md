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
  ファイルを直接編集することなく、Material You 対応の WebUI からアプリ検索（アプリ名・パッケージ名・UID）、7 種別フィルタ、アプリごとの 4 選択（**自動（推奨）** / **純正メーカーを強制** / **keybox のメーカーを維持** / **詳細: 純正 + SystemProperties フック**）および一括複数選択（**自動** / **純正を強制** / **keybox維持** + **変更アプリを停止**）、モジュール設定（OMK 同期・vendor 上書き、`user.conf`）、ログカードでのデバッグログ切り替え、即時適用（Hot Apply）、およびログのコピー・確認を行えます。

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

## 再起動せずに変更を適用する

keybox を切り替えたら、WebUI の **即時適用（Hot Apply）** を選択してください。結果は WebUI に表示され、OMK `config.toml` の同期に失敗した場合は終了コード `1` とエラー表示で通知されます。新しく起動するアプリには、スコープに応じた最新のメーカー名が反映されます。実行中のアプリは強制停止してから開き直してください。実行中の `system_server` インスタンスは再起動するまで起動時の値を維持します。すでに起動している WebView zygote や app zygote からフォークされたプロセスは親プロセスの値を維持します。

keybox のメーカーを切り替えた場合、プロバイダ側で旧 keybox に紐づく鍵が失効すると、Keystore スコープ内のアプリで再ログインや生体認証・決済の再登録が必要になることがあります。検出にシビアな用途では再起動を推奨します。また、端末 ID をメモリにキャッシュする古い OMK ビルドでは KeyMint の再起動や端末の再起動が必要になる場合があります。

ホットインストール対応インストーラ（`KSU_HAS_HOT_INSTALL`）を備えた KernelSU では、アプリからのインストール時に現在のモジュールが有効かつこのブートで実行済みで、削除予定がなく、`arm64-v8a.so` が同一であれば更新が即時に適用されます。他のマネージャーや条件では再起動が必要です。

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
  - 有効な Keystore プロバイダ（Oh My Keymint / TrickyStore / TEESimulator）を検出し、ITU-T X.690 準拠の ASN.1 DER 構造パーサと RFC 8949 CBOR デコーダを用いて証明書拡張から `map[3]` のメーカー名を取得します。
  - `/data/adb/rkp_scope/boot.state` にカーネルのブート ID と Zygote 起動時のメーカー名を記録します。純正メーカー名はブートごとに一度だけ取得し、再適用（Hot Apply）時の上書きを防ぎます。
  - `resetprop -n` でグローバルプロパティを更新したうえで、OMK `config.toml` のパーミッション（`0660`）・所有者（`1017:1017`）・SELinux コンテキストを維持したまま `[device].manufacturer` をアトミックに更新し、`/data/adb/rkp_scope/runtime.state` と `scope.rules` を生成します。
- **Zygisk Companion / プロパティフック（`arm64-v8a.so`）**
  - 復元対象プロセスは表示用の `Build.MANUFACTURER` を純正値へ揃え、一般アプリ・`user_*` リストでは OMK ルーティング対象のみ構成証明用の `Build.MANUFACTURER_FOR_ATTESTATION` を RKP 値に維持します（対象外および非 OMK プロバイダでは純正値へ復元）。グローバル値を使うパススルー対象（検出アプリ、`com.google.android.gms.unstable`、`com.google.android.gms:snet`、GMS サブプロセス、`:sandboxed_process`、スコープ内 Play ストア、`user_keep.list`）ではフックを入れずにライブラリをアンロードし、ライブで keybox を切り替えた後に限り `Build` フィールドを現在のグローバル値に揃えます（通常起動時は書き換えません）。
  - GMS Phenotype 対象プロセス（`com.google.android.gms`、`com.google.android.gms:persistent`）はフックありで表示系を純正値へ復元し、構成証明用は OMK 利用時に限り OMK ルーティングに従い（対象内は RKP 維持・対象外は純正復元）、非 OMK プロバイダでは RKP 値を維持します。
  - Pixel アプリ（`scope.rules`）はプロバイダのルーティング設定をプロセス単位で参照し、対象外プロセスに対しては `dl_iterate_phdr` と `/proc/self/maps` から特定した `libandroid_runtime.so` への PLT フックおよび `android.os.Build` 静的フィールド書き換えにより純正メーカー名を復元します。
  - `SystemProperties` PLT フック（`libandroid_runtime.so`）＋ Java 復元を適用するのは Pixel/GMS の `scope.rules` と `user_full.list` のみ（アプリ固有のネイティブ libc 直接読み取りには非適用）で、一般アプリの既定復元および `user_stealth.list` は Java `Build` フィールドのみ書き換えてフックなしでアンロードします。

## 設定と出力ファイル（`/data/adb/rkp_scope/`）

- `runtime.state`: Zygisk Companion が参照する実行時スナップショット。
- `scope.rules`: 起動時およびインストール時に保守リストと `com.google.android.apps.pixel.*` から自動生成される GMS / Pixel 向けルール一覧。
- `detectors.list`: 既定で RKP メーカーを維持する環境・構成証明検出アプリ一覧（起動・インストール時にモジュールから同期）。
- `user.conf` *（任意）*: `sync_omk=1`、`spoof_vendor=0`、`debug=0` を指定可能（設定カードに OMK 同期と vendor 上書き、ログカードに即時適用のデバッグログ記録スイッチを配置。通常は変更不要で、旧バージョンの廃止済みキーは無視されます）。
- `user_full.list` *（任意）*: **詳細: 純正 + SystemProperties フック** を適用するパッケージ一覧（1行1パッケージ、`libandroid_runtime.so`＋Java `Build` 復元。OMK 対象内は RKP 証明維持）。
- `user_stealth.list` *（任意）*: **純正メーカーを強制**（Java `Build` フィールドのみ書き換えて即座に `dlclose`、フックなし。OMK 対象内は RKP 証明維持）するパッケージ一覧（1行1パッケージ）。
- `user_keep.list` *（任意）*: **keybox のメーカーを維持**（自動復元から除外、フックなし）するパッケージ一覧（1行1パッケージ）。
- `companion.log` *（`debug=1` 時のみ出力）*: Companion の判定ログ（最大 256 KiB でローテーション）。

## ビルドとテスト

Android NDK によるクロスビルド（`.github/workflows/build.yml` の `ubuntu-24.04` CI を含む）および実機 Termux の Clang + `lld` ビルドの両方に対応しています。

```sh
bash build.sh
```

実行すると、C++ ユニットテスト（`tests/native_policy_test.cpp`）、シェルの ASN.1 DER / CBOR パーサテスト（`tests/shell_parser_test.sh`）、共有ライブラリの ABI 監査（`libdl.so` / `libm.so` / `libc.so` 以外の依存禁止）、および実機での `dlopen(RTLD_NOW)` 検証が行われ、`dist/RKP-Scope-<version>.zip` と `.sha256` が生成されます。また `v*` タグの push により GitHub Actions 上で自動ビルドおよび GitHub Release の公開が実行されます。

## 謝辞

- [topjohnwu](https://github.com/topjohnwu/Magisk): Zygisk API v4 ヘッダ（`src/native/include/zygisk.hpp`）
- [Oh My Keymint](https://github.com/ITxiao6666/OhMyKeymint), [TrickyStore](https://github.com/5ec1cff/TrickyStore), [TEESimulator](https://github.com/JingMatrix/TEESimulator): 連携対応している各 Keystore プロバイダプロジェクト
- [Najip/RKP-Mfr-Auto-Match](https://github.com/Najip/RKP-Mfr-Auto-Match): RKP `map[3]` メーカー名同期の着想にあたり参考としました
