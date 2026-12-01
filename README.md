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
  `com.google.android.gms` and `com.google.android.gms:persistent`, preventing
  Phenotype from downgrading Pixel-exclusive flags such as
  `PsiEligibility__supported_locales_list` (which otherwise drops non-US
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
- **Zero Hook Footprint in Detectors**: Environment detectors receive global
  `resetprop -n` properties aligned with OMK `[device].manufacturer` and the
  Zygisk library calls `DLCLOSE_MODULE_LIBRARY` immediately without hooking.
- **Built-in WebUI (KernelSU / APatch / WebUI-X)**: Material You WebUI (`webroot/`)
  to search installed apps (by app name, package name, or UID), filter across
  `All`, `Detectors`, `Scope`, `Custom`, `User`, `Google`, and `System` chips,
  manage `user_full.list` / `user_stealth.list` / `user_keep.list` overrides
  (single or batch multi-select with Select All / Invert / Clear and one-tap
  **Stop Changed**), toggle `user.conf`, trigger hot-apply, and copy live logs
  without editing files manually.

## Applying changes without reboot

After switching keyboxes, select **Hot Apply**. The WebUI shows the result.
New app processes use the current manufacturer values for their scope. Force-stop
and reopen running apps to pick up the change. The running `system_server`
instance keeps its value until it restarts. Processes forked from an
already-running WebView zygote or app zygote keep their parent's values.

On KernelSU whose installer supports hot install (`KSU_HAS_HOT_INSTALL`), the
update is applied right away in app mode when the active module is enabled,
has run this boot, has no pending removal, and its `arm64-v8a.so` is
byte-identical to the update's library; other managers or conditions need a
reboot.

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
    TEESimulator) using an ITU-T X.690 ASN.1 DER structural walker and RFC 8949
    CBOR map decoder.
  - Captures genuine pre-boot stock properties once per boot. Stores the kernel boot ID
    and Zygote's boot manufacturer in `/data/adb/rkp_scope/boot.state`.
  - Applies global `ro.product.manufacturer` and `ro.product.manufacturer_for_attestation`
    via `resetprop -n` (so detectors pass natively with zero Zygisk traces), and
    atomically updates OMK `config.toml [device].manufacturer` preserving file
    ownership (`1017:1017`) and SELinux context.
  - Writes a single runtime snapshot (`/data/adb/rkp_scope/runtime.state`) and
    target scope rules (`/data/adb/rkp_scope/scope.rules`).
- **Zygisk Companion + Hook (`arm64-v8a.so`)**:
  - Restored processes get stock `Build.MANUFACTURER` /
    `Build.MANUFACTURER_FOR_ATTESTATION`; after a live keybox switch,
    pass-through processes get the current global values (no writes otherwise).
    Pass-through processes such as detectors and GMS attestation
    workers (`com.google.android.gms.unstable`, `com.google.android.gms:snet`)
    unload the library via `DLCLOSE_MODULE_LIBRARY`.
  - For GMS Phenotype processes (`com.google.android.gms`,
    `com.google.android.gms:persistent`), restores `Build.MANUFACTURER` /
    `ro.product.manufacturer` while leaving `manufacturer_for_attestation` on the
    active RKP manufacturer.
  - For Pixel apps (`scope.rules`), evaluates the active Keystore provider's
    routing configuration at process launch (`config.toml` + `injector.toml`
    `scoop`/`deny_packages` for OMK, or `target.txt` for TrickyStore/TEESimulator):
    - In-scope apps keep `manufacturer_for_attestation` on the RKP manufacturer.
    - Out-of-scope apps restore both `manufacturer` and
      `manufacturer_for_attestation` back to the captured stock value (`Google`),
      resolved via `dl_iterate_phdr` + `/proc/self/maps` PLT hooks on
      `libandroid_runtime.so` and `android.os.Build` static field injection.

## Runtime Files (`/data/adb/rkp_scope/`)

- `runtime.state`: active state snapshot read by the Zygisk companion.
- `scope.rules`: auto-generated GMS/Pixel package rules refreshed at boot and install.
- `detectors.list`: preset environment/attestation detector package list kept on global RKP by default (synced from the module on boot/install).
- `user.conf` *(optional)*: `sync_omk=1`, `protect_gms=1`, `protect_pixel=1`, `restore_all_apps=1`, `restore_unscoped=0`, `spoof_vendor=0`, `debug=0`. With `restore_all_apps=1` (enabled by default), non-protected user and system apps automatically restore stock OEM while preset detectors (`detectors.list`), Play Integrity workers, GMS internal sub-processes, Keystore-scoped Play Store, and Pixel/GMS `scope.rules` stay protected; enable `restore_unscoped=1` to instead restrict auto-restoration to apps outside OMK `scoop` or TrickyStore / TEESimulator `target.txt`.
- `user_full.list` *(optional)*: newline-separated package names for full native + Java stock restore.
- `user_stealth.list` *(optional)*: newline-separated package names for Java `Build` field restore followed by immediate `dlclose`.
- `user_keep.list` *(optional)*: newline-separated package names exempted from automatic user-app / unscoped stock restoration (forced zero-hook RKP pass-through).
- `companion.log` *(when `debug=1`)*: bounded Zygisk companion decision trace.

## Build & Test

Supports both **Android NDK** cross-compilation (including GitHub Actions
`ubuntu-24.04` via `.github/workflows/build.yml`) and on-device **Termux Clang**
with `lld` + `zip`:

```sh
bash build.sh
```

On CI (`ubuntu-24.04`), set `ANDROID_NDK_ROOT` / `ANDROID_NDK_HOME` (or push a
`v*` tag to trigger automated build, checksum verification, and GitHub Release
creation).

The build script executes C++ unit tests (`tests/native_policy_test.cpp`),
shell DER/CBOR parser tests (`tests/shell_parser_test.sh`), shell syntax checks,
ABI dependency audits (`DT_NEEDED` limited to `libdl.so`/`libm.so`/`libc.so`),
and an on-device bionic `dlopen(RTLD_NOW)` smoke test before generating
`dist/RKP-Scope-<version>.zip` and `dist/RKP-Scope-<version>.zip.sha256`.

## Credits & Acknowledgements

- [topjohnwu](https://github.com/topjohnwu/Magisk): Zygisk API v4 header (`src/native/include/zygisk.hpp`).
- [Oh My Keymint](https://github.com/ITxiao6666/OhMyKeymint), [TrickyStore](https://github.com/5ec1cff/TrickyStore), and [TEESimulator](https://github.com/JingMatrix/TEESimulator): Keystore attestation provider ecosystem.
- [Najip/RKP-Mfr-Auto-Match](https://github.com/Najip/RKP-Mfr-Auto-Match): Early inspiration for RKP `map[3]` manufacturer property matching.
