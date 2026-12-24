# RKP Scope

[![Build and release](https://github.com/midori01/RkpScope/actions/workflows/build.yml/badge.svg)](https://github.com/midori01/RkpScope/actions/workflows/build.yml)

[English](README.md) | [日本語](README.ja.md)

A KernelSU / APatch / Magisk + Zygisk module designed primarily for **Google Pixel
devices** (while remaining compatible with generic Android devices running RKP
keyboxes). It synchronizes system manufacturer properties and **Oh My Keymint
(OMK)** configuration with your active RKP keybox `map[3]` manufacturer, while
preserving **Google VPN (VPN by Google)**, **Magic Cue (`pixel_pearl`, including
Japanese and other non-US locales)**, **Pixel Camera**, and **Play Integrity
STRONG** through **Keystore scope-aware** per-process restoration.

## Key Advantages

- **Google VPN (`com.google.android.apps.privacy.wildlife`)**: Restores stock
  `manufacturer_for_attestation` (`Google`) specifically for apps outside OMK
  `scoop` so hardware **System KeyMint** hardware-cert attestation
  (`AndroidHardwareCerts`) succeeds instead of failing with
  `Error::Km(r#CANNOT_ATTEST_IDS)` / `errorState = 5`.
- **Magic Cue & GMS Phenotype (Japanese / Multi-Locale Support)**: Restores
  `Build.MANUFACTURER` and `ro.product.manufacturer` = `Google` inside
  `com.google.android.gms` and `com.google.android.gms:persistent` (while
  aligning `manufacturer_for_attestation` with OMK routing or keeping RKP on
  other providers), preventing Phenotype from downgrading Pixel-exclusive flags
  such as `PsiEligibility__supported_locales_list` (which otherwise drops non-US
  locales such as `ja` / `ja-JP` when spoofing a third-party OEM globally)
  while keeping `com.google.android.gms.unstable` and `com.google.android.gms:snet`
  untouched.
- **Keystore Scope-Aware Attestation Split**: Dynamically reads OMK
  `config.toml` + `injector.toml` (`scoop`, `deny_packages`, `[main].enabled`,
  `[filter].enabled`) or TrickyStore / TEESimulator `target.txt` per process
  launch—in-scope apps keep the RKP `manufacturer_for_attestation`, while
  out-of-scope apps falling back to hardware System KeyMint (Google VPN, Private
  Compute Services `com.google.android.as.oss`, Pixel Satellite `stargate`,
  Pixel Camera) automatically get stock `manufacturer_for_attestation`.
- **No Hooks in Detectors & Pass-Through Processes**: Environment detectors,
  Play Integrity workers (`com.google.android.gms.unstable`,
  `com.google.android.gms:snet`, `com.google.android.gms:droidguard`), GMS
  sub-processes (`com.google.android.gms:*` except `:persistent`), sandboxed
  renderers, and in-scope Play Store (`com.android.vending`) receive global
  `resetprop -n` properties aligned with OMK `[device].manufacturer` and unload
  via `DLCLOSE_MODULE_LIBRARY` with no hooks (`android.os.Build` fields are
  only rewritten after a live keybox switch).
- **Built-in WebUI (KernelSU / APatch / WebUI-X)**: Material You WebUI (`webroot/`)
  with a 3-tab layout (**Apps**, **Keybox**, **Settings**)
  to search installed apps (by app name, package name, or UID), filter across
  `All`, `Detectors`, `Green RKP`, `Scope`, `Custom`, `User`, `Google`, and
  `System` chips,
  manage per-app choices (**Auto (recommended)**, **Force stock OEM**, **Keep
  keybox OEM**, and **Advanced: Stock OEM + SystemProperties hooks**; single or
  batch multi-select with **Auto** / **Force stock** / **Keep keybox** and
  one-tap **Stop Changed**), inspect keybox certificates, run manual revocation
  checks, manage Oh My Keymint's StrongBox keybox, adjust `user.conf` settings
  (OMK sync and vendor override in Settings; immediate Companion debug log
  switch in Logs), trigger Hot Apply, and copy live logs without editing files
  manually.

## Built-in Default Policy

| Process / Category | `Build.MANUFACTURER` | `Build.MANUFACTURER_FOR_ATTESTATION` | Hooks (`libandroid_runtime.so`) |
|---|---|---|---|
| Play Integrity workers (`gms.unstable`, `gms:snet`, `gms:droidguard`) | Keybox OEM | Keybox OEM | None (`dlclose`) |
| Detectors (`detectors.list`), GMS sub-processes (`com.google.android.gms:*` except `:persistent`), `:sandboxed_process`, scoped `com.android.vending` | Keybox OEM | Keybox OEM | None (`dlclose`) |
| GMS Phenotype (`com.google.android.gms`, `com.google.android.gms:persistent`) | Stock OEM | Keybox OEM if OMK-routed (or non-OMK provider); Stock OEM if outside OMK scope | SystemProperties hooks + Java `Build` |
| Pixel apps (`scope.rules`) | Stock OEM | Keybox OEM if routed by provider; Stock OEM otherwise | SystemProperties hooks + Java `Build` |
| Ordinary apps (user & system) | Stock OEM | Keybox OEM if OMK-routed; Stock OEM otherwise | None (`Build` fields only, `dlclose`) |

Per-app choices in the WebUI:

- **Auto (recommended)**: Removes any custom entry and follows the built-in policy above.
- **Force stock OEM** (`user_stealth.list`): Always displays the stock OEM via Java `Build` fields with no hooks (attestation keeps the keybox OEM when OMK-routed, or stock otherwise); useful for detectors or apps otherwise kept on the keybox OEM.
- **Keep keybox OEM** (`user_keep.list`): Always keeps the keybox OEM with no hooks.
- **Advanced — Stock OEM + SystemProperties hooks** (`user_full.list`): Also hooks Android's `SystemProperties` in `libandroid_runtime.so` (`__system_property_get`, `__system_property_read_callback`), leaving the module loaded and hooks visible. This covers only `libandroid_runtime.so`; app native code calling libc property APIs directly still observes the global keybox OEM.

> **Note:** Pixel/GMS handling relies on a maintained package list and `com.google.android.apps.pixel.*` prefix matching when generating `scope.rules`; newly introduced Pixel system apps outside that list may need a module update.

## Keybox Tab

- **Active keybox**: Shows the active Keystore provider (`Oh My Keymint`,
  `TrickyStore`, or `TEESimulator`), detected RKP `map[3]` manufacturer (or
  whether the file is non-RKP / has no `map[3]` manufacturer), the earliest
  certificate expiry, and the verified boot state recorded when the keybox was
  provisioned. The file path is under **Details**.
- **Certificates & expiry**: Inspects the active keybox (and OMK
  `keybox_strongbox.xml` when present) via `rkpctl`, with one row per key
  (`ecdsa` / `rsa`). Tap a row for the leaf subject, serial, issuers and
  validity dates of its chain. Chain expiry is the earliest expiry date across all
  certificates in the chain, shown with days left (amber within 7 days, red
  within 3 days or when expired, plus a badge if not yet valid). A row also
  holds the chain's RKP provisioning info (manufacturer, build approval, patch
  level).
- **Check revocation**: Manual only — runs only when you tap **Check
  revocation** and never at boot or on tab open. Connects over HTTPS to
  Google's attestation revocation list
  (`https://android.googleapis.com/attestation/status`) and checks every
  certificate serial in the active keybox and StrongBox keybox (skipping local
  `DeviceID="strongbox-local"` chains). The last successful result is cached in
  `/data/adb/rkp_scope/revocation.last` (keyed by file SHA-256 hashes) and
  shown until a keybox file changes. It only looks the serials up in Google's
  public revocation list, so no match does not guarantee that a keybox is
  unrevoked or valid.
- **Compatibility**: Keybox certificate features require Android 8.0+.

### Disable StrongBox

- The **Disable StrongBox** switch takes effect after a reboot. It supports
  Pixel devices with a Titan security chip (citadel), as well as devices with a
  dedicated HIDL StrongBox Keymaster 4.x service (e.g. Galaxy S21 Snapdragon) or
  a dedicated AIDL StrongBox KeyMint service (e.g. Xiaomi 17 Ultra).
  Oh My Keymint and a whiteout-capable KernelSU metamodule (such as mountify or
  NoMount) are required. Remove the standalone Disable StrongBox module first; a
  foreign OMK keymint wrapper also prevents activation.
- Some apps that require StrongBox may stop working, and apps lose their
  StrongBox-backed keys. OMK's legacy StrongBox keys are purged (backed up to
  `/data/adb/omk/keymaster.db.pre_nosb.bak`), and re-enabling StrongBox cannot
  restore them. The separate StrongBox keybox is kept for reuse.
- If a boot fails to complete, the switch turns itself off on the next boot. The
  card shows the applied state and whether a reboot is needed.

#### Tested devices

| Device | Android | Type | Status |
| --- | --- | --- | --- |
| Pixel 10 Pro Fold | 17 | AIDL (Titan M2, citadel) | Tested |
| Galaxy S21 (SM-G9910, Snapdragon) | 15 | HIDL Keymaster 4.0 | Tested |
| Xiaomi 17 Ultra | 17 | AIDL KeyMint (Thales eSE) | Detection only |

Other devices with the same layout should work, though they are untested. If the
switch shows an unsupported device or Partial status, please share the device
model and the log at `/data/adb/rkp_scope/strongbox_off.log`.

### StrongBox Keybox (Oh My Keymint)

- Available only when **Oh My Keymint** is the active provider, its module is
  enabled (not disabled or marked for removal), and `/data/misc/keystore/omk`
  exists. **TrickyStore** and **TEESimulator** have no separate StrongBox
  keybox, so the card displays a note instead.
- Manages `/data/misc/keystore/omk/keybox_strongbox.xml` with three actions:
  - **Generate self-signed**: Creates a local self-signed StrongBox keybox on
    the device (EC P-256 and RSA 2048, three-level chains, valid for 10 years)
    and backs up the current file to
    `/data/adb/rkp_scope/keybox_strongbox.xml.bak` (without overwriting an
    existing backup when regenerating a local chain).
  - **Remove**: Removes `keybox_strongbox.xml` so StrongBox follows the TEE
    keybox (backing it up first unless it is a local chain).
  - **Restore backup**: Restores `keybox_strongbox.xml` from
    `/data/adb/rkp_scope/keybox_strongbox.xml.bak` when a backup is present.
    If the current file is a valid custom keybox, the two are swapped, so it
    becomes the new backup.
- **Key retirement**: OMK reloads `keybox_strongbox.xml` automatically.
  Generating, removing, or restoring it causes OMK to retire keys created under
  the previous StrongBox identity; restoring the backup XML later does not
  bring those keys back, so apps using StrongBox keys may need to sign in or
  re-enroll.
- **Uninstall**: Uninstalling keeps `/data/adb/rkp_scope/keybox_strongbox.xml.bak`
  (the saved StrongBox keybox) and does not change `keybox_strongbox.xml` in
  the OMK directory.

## Applying changes without reboot

After switching keyboxes, select **Hot Apply**. The WebUI shows the result (and reports an error with exit status `1` if OMK `config.toml` sync fails).
New app processes use the current manufacturer values for their scope. Force-stop
and reopen running apps to pick up the change. The running `system_server`
instance keeps its boot value until it restarts. Processes forked from an
already-running WebView zygote or app zygote keep their parent's values.

When switching keybox OEMs, apps in Keystore scope may need to sign in again or
re-enroll biometrics/payments if the provider retired keys bound to the previous
keybox. A reboot is recommended for detection-sensitive use, and older OMK builds
that cache device IDs in memory may require a KeyMint restart or reboot.

On KernelSU whose installer supports hot install (`KSU_HAS_HOT_INSTALL`), the
update is applied right away in app mode when the active module is enabled,
has run this boot, has no pending removal, and its `arm64-v8a.so` is
byte-identical to the update's library. Hot install is skipped while
Disable StrongBox is applied in the current boot.

Otherwise, when installed from the manager over a running module, the new WebUI
and its scripts are normally available right away, and the WebUI asks for the
reboot that finishes the update. If they cannot be replaced, the old WebUI
stays until the reboot.

## Why this is needed

Public RKP keyboxes embed an OEM manufacturer in the certificate provisioning
extension (`OID 1.3.6.1.4.1.11129.2.1.30`, CBOR `map[3]`). If a device's runtime
`ro.product.manufacturer` and `ro.product.manufacturer_for_attestation` differ
from that keybox:

- Environment detectors report an attestation/manufacturer mismatch.
- With **Oh My Keymint**, keystore2 ID attestation checks against OMK
  `config.toml` `[device].manufacturer` fail with `CANNOT_ATTEST_IDS` unless OMK
  is aligned to the same RKP manufacturer.

However, rewriting `manufacturer` globally breaks first-party Pixel and Google
services on Google Pixel devices:

1. **Magic Cue (`pixel_pearl`, including Japanese `ja` / `ja-JP`) & GMS Phenotype**
   lose Pixel device classification when `com.google.android.gms` /
   `com.google.android.gms:persistent` observe a non-Google `MANUFACTURER`,
   causing unsupported-language / unsupported-device errors.
2. **Google VPN & Scoped Keystore vs. Real Hardware KeyMint split (`CANNOT_ATTEST_IDS`)**:
   - Apps inside OMK `injector.toml` `scoop` (e.g., `com.google.android.gms`,
     `com.google.android.apps.pixel.subzero`) have keystore2 routed to the active
     RKP keybox (`Xiaomi`, etc.) and therefore require
     `ro.product.manufacturer_for_attestation` to remain aligned with the RKP
     keybox.
   - First-party Pixel apps outside `scoop` (Google VPN
     `com.google.android.apps.privacy.wildlife`, Private Compute Services
     `com.google.android.as.oss`, Pixel Satellite `com.google.android.apps.stargate`,
     and Pixel Camera `com.google.android.GoogleCamera`) fall through to the
     device's real hardware **System KeyMint**, which validates ID attestation
     against OTP hardware (`Google`). Passing a spoofed `manufacturer_for_attestation`
     causes `Error::Km(r#CANNOT_ATTEST_IDS)` (which rejects Google VPN hardware
     attestation auth with `errorState = 5`).

## Architecture

- **`post-fs-data.sh` + `asn1_rkp.sh`**:
  - Parses PEM certificates in the active keybox (Oh My Keymint, TrickyStore, or
    TEESimulator) through `rkpctl`, a small Rust tool with an ITU-T X.690 DER
    walker and RFC 8949 CBOR decoder. If it cannot run, nothing is changed.
  - Captures genuine pre-boot stock properties once per boot. Stores the kernel boot ID
    and Zygote's boot manufacturer in `/data/adb/rkp_scope/boot.state`.
  - Atomically updates OMK `config.toml [device].manufacturer` preserving file
    ownership (`1017:1017`) and SELinux context before applying global
    `ro.product.manufacturer` and `ro.product.manufacturer_for_attestation` via
    `resetprop -n`, rolling back the OMK edit on Hot Apply if applying the
    properties fails.
  - Writes a single runtime snapshot (`/data/adb/rkp_scope/runtime.state`) and
    target scope rules (`/data/adb/rkp_scope/scope.rules`).
- **Zygisk Companion + Hook (`arm64-v8a.so`)**:
  - Restored processes get stock `Build.MANUFACTURER` and OMK-scope-aware
    `Build.MANUFACTURER_FOR_ATTESTATION` (for ordinary apps and `user_*` lists,
    OMK-routed apps keep the RKP attestation value while others restore stock;
    non-OMK providers restore stock attestation for ordinary apps). Pass-through
    processes (detectors, Play Integrity workers `com.google.android.gms.unstable`
    / `com.google.android.gms:snet`, GMS sub-processes, `:sandboxed_process`,
    scoped Play Store, and `user_keep.list`) install no hooks, unload via
    `DLCLOSE_MODULE_LIBRARY`, and only rewrite `Build` fields after a live
    keybox switch (no writes on normal boots).
  - For GMS Phenotype processes (`com.google.android.gms`,
    `com.google.android.gms:persistent`), restores `Build.MANUFACTURER` /
    `ro.product.manufacturer` with hooks; under OMK, `manufacturer_for_attestation`
    follows OMK routing (RKP when routed, stock otherwise), and under non-OMK
    providers it stays on the active RKP manufacturer.
  - For Pixel apps (`scope.rules`), evaluates the active Keystore provider's
    routing configuration at process launch (`config.toml` + `injector.toml`
    `scoop`/`deny_packages` for OMK, or `target.txt` for TrickyStore/TEESimulator):
    - In-scope apps keep `manufacturer_for_attestation` on the RKP manufacturer.
    - Out-of-scope apps restore both `manufacturer` and
      `manufacturer_for_attestation` back to the captured stock value (`Google`),
      resolved via `dl_iterate_phdr` + `/proc/self/maps` PLT hooks on
      `libandroid_runtime.so` and `android.os.Build` static field injection.
  - `SystemProperties` PLT hooks (`libandroid_runtime.so`) + Java restoration apply
    only to Pixel/GMS `scope.rules` and `user_full.list` (and do not affect app
    native libc property reads); ordinary default restoration and
    `user_stealth.list` rewrite Java `Build` fields only and unload without hooks.

## Runtime Files (`/data/adb/rkp_scope/`)

- `runtime.state`: active state snapshot read by the Zygisk companion and WebUI (includes `keybox_path` pointing to the active keybox XML).
- `scope.rules`: auto-generated GMS/Pixel package rules refreshed at boot and install from the maintained Pixel list and `com.google.android.apps.pixel.*` packages.
- `detectors.list`: preset environment/attestation detector package list kept on global RKP by default (synced from the module on boot/install).
- `user.conf` *(optional)*: `sync_omk=1`, `spoof_vendor=0`, `debug=0` (Settings shows OMK sync and vendor override; the Companion debug log switch is in the Logs card and applies immediately; most users do not need to change these; unknown legacy keys are ignored).
- `user_full.list` *(optional)*: newline-separated package names for **Stock OEM + SystemProperties hooks** (`libandroid_runtime.so` + Java `Build`; keeps RKP attestation when OMK-routed).
- `user_stealth.list` *(optional)*: newline-separated package names for **Force stock OEM** (Java `Build` field restore followed by immediate `dlclose`, no hooks; keeps RKP attestation when OMK-routed).
- `user_keep.list` *(optional)*: newline-separated package names for **Keep keybox OEM** (exempted from automatic stock restoration, no hooks).
- `keybox_strongbox.xml.bak` *(when created)*: backup of a previous OMK `keybox_strongbox.xml` saved before generating a local StrongBox keybox or removing an existing file.
- `revocation.last` *(when created)*: cached result of the last successful manual revocation check paired with SHA-256 hashes of the checked keybox files, shown until a keybox changes.
- `.align.lock`: `flock` lock file serializing boot alignment, Hot Apply, settings updates, and StrongBox actions so runs do not overlap.
- `companion.log` *(when `debug=1`)*: bounded Zygisk companion decision trace.

## Source Layout

- `rust/core`: DER / CBOR certificate parsing, OMK config, scope and package
  list rules, and the restoration policy. No dependencies and no `unsafe`.
- `rust/rkpctl`: the command-line tool (`bin/rkpctl`) used by the shell scripts,
  including certificate inspection and revocation matching.
- `rust/companion`: exposes the same rules to the Zygisk companion.
- `src/native`: Zygisk entry points, PLT hooks, and the StrongBox helpers (C / C++).
- `src/kbtool`: downloads the revocation list and generates the local StrongBox
  keybox, which need Android's TLS stack and key generators (Java).
- `src/shell`, `src/webroot`: boot flow, WebUI backend, and WebUI.

## Build & Test

Supports both **Android NDK** cross-compilation (including GitHub Actions
`ubuntu-24.04` via `.github/workflows/build.yml`) and on-device **Termux Clang**
with `lld` + `zip`. Building needs **Rust** (with the
`aarch64-linux-android` target when cross-compiling), and `kbtool.jar` requires a **JDK** (`javac`) and
**`d8`** (on `PATH` or in `$ANDROID_HOME/build-tools`), and the test suite also
uses `java`, `openssl`, and `python3`:

```sh
bash build.sh
```

On CI (`ubuntu-24.04`), set `ANDROID_NDK_ROOT` / `ANDROID_NDK_HOME` (or push a
`v*` tag to trigger automated build, checksum verification, and GitHub Release
creation).

The build script executes C++ unit tests (`tests/native_policy_test.cpp`),
Rust parser tests (`rust/core/tests`, `rust/rkpctl/tests`), boot, rollback and
uninstall tests (`tests/boot_flow_test.sh`), WebUI control
script tests (`tests/webui_ctrl_test.sh`), `kbtool` tests
(`tests/kbtool_test.sh`), shell and JS syntax checks, ABI dependency audits
(`DT_NEEDED` limited to `libdl.so`/`libm.so`/`libc.so`), and an on-device
bionic `dlopen(RTLD_NOW)` smoke test before generating
`dist/RKP-Scope-<version>.zip` (including `rkpctl` and `kbtool.jar`) and
`dist/RKP-Scope-<version>.zip.sha256`.

## Credits & Acknowledgements

- [topjohnwu](https://github.com/topjohnwu/Magisk): Zygisk API v4 header (`src/native/include/zygisk.hpp`).
- [Oh My Keymint](https://github.com/ITxiao6666/OhMyKeymint), [TrickyStore](https://github.com/5ec1cff/TrickyStore), and [TEESimulator](https://github.com/JingMatrix/TEESimulator): Keystore attestation provider ecosystem.
- [Najip/RKP-Mfr-Auto-Match](https://github.com/Najip/RKP-Mfr-Auto-Match): Early inspiration for RKP `map[3]` manufacturer property matching.
