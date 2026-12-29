# Changelog

## 2.0.1

- Added Honeypot Detector (`com.scdetector.app`) to the default `detectors.list` and to the default `user_green.list` in **DER** mode (`com.scdetector.app der`).
- Added default `user_stealth.list` presets (`com.chunqiunativecheck`, `com.scdetector.app`, `com.reveny.nativecheck`, `luna.safe.luna`) so they default to restoring the stock manufacturer without hooks on fresh installs.
- Seeded `user_stealth.list` only when absent and kept an empty file on clear/reset so removing the last entry or clearing custom rules does not resurrect the defaults on reboot.

## 2.0.0

- Redesigned the WebUI with three tabs (**Apps**, **Keybox**, **Settings**) and a compact bottom bar. The former Scope tab is now the **Runtime status** card in Settings.
- **Apps**: the top card shows which manufacturer the RKP keybox uses and which one other apps see.
- **Keybox**: three cards instead of four. The active keybox shows its earliest expiry and the boot state at issuance, certificates take one row per key, and technical details open on tap.
- **Green RKP**: removed the master switch; the feature is on while at least one app is selected. If the switch was off, the update clears the app list so that it stays off. Removing the last app no longer brings the default apps back.
- **Green RKP** is disabled with a reason while the kernel cannot apply it, with a shortcut to the **Kernel support (rkpvb)** card in Settings, where the LKM is loaded and unloaded.
- After unloading the rkpvb LKM, changing settings no longer turns it on again before the reboot.
- Updates that need a reboot make the new WebUI available at once and show a reminder to reboot. This also covers updates while StrongBox is disabled.
- The module list shows a short, readable status, such as `✅ realme · Oh My Keymint · Protecting GMS and Pixel apps`. `status.log` keeps the details.

## 1.14.0

- Moved keybox, certificate, OMK config, scope, and package list handling from separate awk, C++, and Java implementations into one dependency-free Rust library, shared by the shell scripts (through the new `bin/rkpctl`) and the Zygisk companion. If `rkpctl` cannot run, boot alignment and Hot Apply stop without changing anything.
- `kbtool.jar` now only downloads the revocation list and generates the local StrongBox keybox; certificate inspection no longer starts a Java process.
- Fixed the WebUI misreading the OMK scope when `injector.toml` uses quoted keys or table names.
- Refreshed the WebUI: calmer surfaces and badges, real switches, animated tabs, sheet, and toasts, a pinned search row, automatic loading while scrolling, loading placeholders, and per-tab scroll positions. The app sheet closes with the back gesture or by dragging it down, unchanged app rows no longer reload their icons, and the chosen language is remembered.
- Fixed the **DER** Green RKP mode staying selectable on kernels with fewer than 5 hardware breakpoint slots.

## 1.13.3

- Fixed `v1.13.2` triggering the StrongBox anti-bootloop rollback on HIDL devices (such as Samsung SM8350): removed overlay/whiteout creation under `bin/hw` and `etc/init` so the module overlay stays strictly within `etc/permissions` and `etc/vintf` XML files (matching AIDL), while keeping sibling SKU VINTF manifest filtering and hiding `*strongbox*` HAL binaries and init `.rc` files safely via `ksu_susfs add_sus_path`.

## 1.13.2

- Fixed **StrongBox feature masked** detection on HIDL/KeyMint devices (such as Samsung SM8350) when StrongBox is disabled: `strongbox_off.sh` now also filters sibling SKU VINTF manifests (`/vendor/etc/vintf/manifest_*.xml`) and masks dedicated `*strongbox*` HAL binaries and init `.rc` files via both overlay/whiteout (works without SUSFS) and `ksu_susfs add_sus_path` (when SUSFS is available).

## 1.13.1

- Fixed **RKP Boot Status** showing `Not Loaded` on kernels that build `rkpvb` directly into the kernel without `CONFIG_RKPVB=y` in `/proc/config.gz`: `rkpvb-diag` now detects `builtin` (`builtin_interface_only`) when `/proc/rkpvb/status` is readable and `rkpvb` is not listed in `/proc/modules`.

## 1.13.0

- Added per-app **Green RKP** rewrite mode selection (`Octet` vs `DER`) in `user_green.list`, `webui_ctrl.sh green-set <pkg> <0|1|octet|der>`, `rkpvb_sync`, and the WebUI app sheet (segmented control + `Green RKP · DER` badge, with EN/JA localization).
- **Octet (Default)** rewrites only `getExtensionValue()` reads (safe for Duck Detector and Keystore `Domain.GRANT` isolated-domain checks); **DER (getEncoded)** passes the `der` target flag to `rkpvb` for equal-length DER normalization and verification consistency on `getEncoded()` consumers. Older `rkpvb` kernels that reject 3-column target lines automatically fall back to octet-only.
- Updated the fresh-install `user_green.list` preset to `com.eltavine.duckdetector` (octet) and `com.chunqiunativecheck der` (DER); existing user lists are preserved untouched.

## 1.12.0

- Replaced the forced `rkpvb` green target union (`detectors.list` ∪ `user_full.list` ∪ `user_stealth.list`) with a user-controlled whitelist in `user_green.list`, fully decoupled from keybox scoping.
- Added a per-app **Green RKP boot state** toggle in the WebUI app sheet and a **Green RKP** filter chip (backed by the new `green-set` command and per-package green flag in `list-pkgs`). The global **Green RKP boot state** switch remains as a master on/off control.
- Fresh installs seed `user_green.list` once (only if absent) with `com.eltavine.duckdetector`, which can be removed or extended by the user without being overwritten on boot.

## 1.11.0

- Added bundled **rkpvb LKM** support for stock GKI 5.10–6.18 kernels (`android12-5.10` through `android17-6.18-kg6`). Kernels without built-in `rkpvb` can now load the matching `.ko` directly from the WebUI, with persistent boot auto-load, a `boot_id`-based safe mode guard against incomplete boots, and an **Unload LKM** action that immediately disarms `rkpvb` and disables auto-load for subsequent reboots.
- Added a dedicated **RKP Boot Status** card to the **Keybox** tab, bringing together the **Green RKP boot state** switch, a Built-in / LKM status badge, kernel & certificate `vb_state` summary, LKM Load/Unload controls, and a collapsible **View details** diagnostics panel (read-only kernel config, `/proc/modules`, `/proc/rkpvb/status` counters, and interface permissions).
- CI now fetches `rkpvb` source directly from `gki_ksu_workflow`, compiles all 9 GKI LKMs in parallel with the module build via DDK, and assembles them into the release archive.

## 1.10.2

- Fixed **Green RKP boot state** still coming up empty after a cold reboot: on FBE devices, `boot-completed` runs before first unlock while `/data/data` (CE storage) is still encrypted, so resolving app uids from `/data/data` returned nothing. RKP Scope now resolves app uids from `/data/system/packages.list` first, with `/data/user_de/0` and `/data/data` as fallbacks, so scoped apps are programmed before unlock.

## 1.10.1

- Fixed **Green RKP boot state** never taking effect: the kernel target list came up empty because enumerating every installed package in one `pm` call failed with a "Failed transaction" error in the module's boot context. App uids are now resolved directly from the owner of each app's private data directory, so scoped apps are programmed reliably at boot.

## 1.10.0

- New **Green RKP boot state** setting (on by default). On kernels built with the companion in-tree `rkpvb` feature, RKP Scope keeps the kernel's target list in sync with the detector presets and the apps you scope to **Full** or **Stealth**, so those apps read a green verified boot state in the RKP provisioning info even when the active keybox was provisioned with a non-green state. It has no effect on kernels without the feature, and can be turned off in Settings.

## 1.9.0

- The **Keybox** tab now shows the RKP provisioning info of each certificate chain (certificates issued, manufacturer, build approval, patch level, and verified boot state at provisioning) and highlights keyboxes provisioned with a non-green verified boot state (for example `"orange"`), which detectors such as Duck Detector report as a warning.

## 1.8.1

- **Disable StrongBox** keeps StrongBox hidden from apps after long uptime on SUSFS kernels. When the kernel evicted the VINTF and permission files from its cache, their SUSFS hidden-path marks were lost and detectors such as Duck Detector could see StrongBox in VINTF again. The files are now kept open so the marks persist.

## 1.8.0

- **Disable StrongBox** now supports dedicated HIDL StrongBox Keymaster 4.x and dedicated AIDL StrongBox KeyMint devices alongside Pixel Citadel, with a whiteout-capable KernelSU metamodule such as mountify or NoMount. See the README for tested devices. Pixel behaviour is unchanged.

## 1.7.1

- Keybox certificate names are shown readably. Attributes such as `serialNumber` and `title` in factory keyboxes were shown as long hex strings that widened the Keybox tab and pushed the bottom navigation off-centre; long names now also wrap. Thanks to @debiansid (#1).
- The StrongBox card now states that it requires Oh My Keymint, and its notes give the specific reason when OMK is not usable.
- Disable StrongBox status files and the alignment lock file are created with mode 0644 instead of 0666.

## 1.7.0

- Added **Disable StrongBox** to the Keybox tab for KernelSU on Pixel devices with a Titan security chip (citadel) and Oh My Keymint. The toggle applies after reboot, turns itself off if boot fails to complete, and detects conflicts with the standalone Disable StrongBox module or a foreign OMK keymint wrapper. Some apps that require StrongBox may stop working.

## 1.6.1

- The Keybox tab opens immediately. Keybox inspection and the revocation check now run in the background through `ksu.spawn` when the manager supports it, so the WebUI no longer freezes while they run, and keybox details are loaded in the background when the WebUI opens. Managers without `ksu.spawn` still use `ksu.exec`, but the tab is shown before inspection starts.

## 1.6.0

- Added a **Keybox** tab. It shows the active provider, keybox path and RKP manufacturer, and each key's certificate chain with its expiry date and days left (amber within 7 days, red within 3 days or when expired). The chain expiry is the earliest expiry of any certificate in it. When the keybox on disk reports a different manufacturer than the one applied, the tab says so and offers Hot Apply.
- Added **Check revocation**, which looks up every certificate serial in the active keybox (and the StrongBox keybox) in Google's public attestation revocation list over HTTPS. It runs only when you tap it and never at boot. The result reports matches, certificates that could not be checked and files that could not be read, and is shown until the keybox changes.
- Added StrongBox keybox management for Oh My Keymint. **Generate self-signed** creates a local StrongBox keybox on the device (EC P-256 and RSA 2048, three-level chains, valid for 10 years) and backs up the current file. **Remove** and **Restore backup** are also available; restoring over a different custom file swaps the two, so nothing is lost. OMK retires keys created under the previous StrongBox identity, and restoring the file later does not bring them back. TrickyStore and TEESimulator have no separate StrongBox keybox, so the card shows a note instead.
- Hot Apply now updates OMK `config.toml` before the manufacturer properties. If the OMK update fails, nothing else changes. If applying the properties or saving the state fails, or the run is interrupted, the OMK change (including restoring the original manufacturer) and the properties are rolled back. On boot, a property failure leaves the module inactive instead of half-applied.
- Alignment runs (boot, Hot Apply, settings changes, StrongBox actions) no longer overlap. A Hot Apply started while another is running waits up to 30 seconds and then reports Busy.
- OMK `config.toml` edits accept quoted `"manufacturer"` / `'manufacturer'` keys and are checked before the file is replaced, so a malformed result is never written.
- A failed restore of the original OMK manufacturer is reported as Failed, and the saved original is kept for the next attempt, including on uninstall. If `config.toml` had no manufacturer before, restoring removes the inserted one.
- Keyboxes of TrickyStore, TEESimulator or OMK modules that are disabled or marked for removal are no longer picked up from their leftover files.
- Saving settings and toggling the debug log change only their own keys, so a quick toggle cannot undo a setting that is still being saved. If the Hot Apply that follows fails, the previous settings are restored.
- **Stop Changed** keeps apps whose force-stop failed in the pending list and reports them.
- Fixed attestation restore on devices whose stock display manufacturer already matches the keybox but whose attestation manufacturer differs. Processes with nothing to change no longer load hooks.

## 1.5.0

- Removed the `protect_gms`, `protect_pixel`, `restore_all_apps`, and `restore_unscoped` settings. Settings now shows only OMK sync and vendor override, and the Companion debug log switch sits in the Logs card and applies immediately. Removed keys in `user.conf` are ignored; `sync_omk`, `spoof_vendor`, `debug`, and per-app `user_*.list` files are kept.
- Built-in default policy restores stock OEM for ordinary apps using Java `Build` fields without PLT hooks, while keeping detectors, Play Integrity workers, GMS internal sub-processes, and in-scope Play Store untouched on the keybox OEM.
- `Build.MANUFACTURER_FOR_ATTESTATION` follows OMK routing (`config.toml` / `injector.toml`) for ordinary apps, `user_stealth` / `user_full` overrides, and GMS Phenotype (`com.google.android.gms`, `:persistent`) when using OMK, keeping the keybox OEM when routed and restoring stock otherwise (non-OMK providers keep RKP attestation for GMS Phenotype and restore stock for ordinary apps).
- Renamed WebUI per-app choices to **Auto (recommended)**, **Force stock OEM**, and **Keep keybox OEM**, moved **Stock OEM + SystemProperties hooks** (`user_full.list`) into an **Advanced** section (and removed it from the batch bar), and cleared the stale fallback version badge.
- Hot Apply now exits non-zero and marks status/description as failed when OMK `config.toml` sync fails, and explains key retirement / re-enrollment and reboot guidance on keybox OEM switches.

## 1.4.1

- Stop restarting OMK keymint on Hot Apply. OMK reloads `config.toml` and `keybox.xml` on its own, and the restart dropped Keystore's unlocked state, so user-auth-bound key creation failed until the next reboot.

## 1.4.0

- Switch keyboxes live with Hot Apply. New app processes get aligned `Build.MANUFACTURER` and `Build.MANUFACTURER_FOR_ATTESTATION` values. Force-stop running apps to pick up the change. The running `system_server` instance keeps its value until it restarts. Processes forked from an already-running WebView zygote or app zygote keep their parent's values.
- Apply updates right away on KernelSU whose installer supports hot install (`KSU_HAS_HOT_INSTALL`) in app mode when the active module is enabled, ran this boot, and its native library is unchanged; other managers or conditions need a reboot.
- Show Hot Apply output and failure messages in the WebUI, including when to force-stop running apps.

## 1.3.1

- Move the per-boot marker from `/dev/.rkp_scope_boot` to `/data/adb/rkp_scope/boot.state` keyed by boot ID, prefer saved stock properties when live values already match the keybox, and skip package scans until Android finishes booting.
- Restore the OMK manufacturer when sync is turned off or the provider changes, revert a previously spoofed vendor manufacturer on hot-apply, and handle BOM and CRLF in OMK TOML.
- Preserve unsaved WebUI settings, queue refreshes, and keep pending force-stops across app policy changes. Protect root managers and WebUI hosts from single-app force-stop.
- Time out companion socket reads and writes after the connection is established so a stuck companion cannot stall app launch.
- Preserve the attested manufacturer on early Android 14 builds that report `Build.MANUFACTURER_FOR_ATTESTATION` as `unknown`.
- Prevent CI NDK installation from failing when `yes` receives SIGPIPE.

## 1.3.0

- Changed default policy to `restore_all_apps=1` and `restore_unscoped=0`: both user apps and non-protected system apps automatically restore stock OEM by default, while preset environment detectors (`detectors.list`), Play Integrity workers, unnamed `com.google.android.gms:*` sub-processes, Keystore-scoped Play Store (`com.android.vending`), and Pixel/GMS `scope.rules` stay protected; OMK/TrickyStore scope sync remains available as an opt-in toggle.
- Added `user_keep.list` (**Keep RKP**) inverse whitelist in both the native policy engine and WebUI (single-app Bottom Sheet and 4-action batch toolbar) to exempt extra apps back to zero-hook RKP pass-through.
- Consolidated 14 preset environment/attestation detectors into shared `detectors.list` read consistently by the Zygisk companion, shell scripts, and WebUI.
- Added **Detectors (N)** and **Scope (N)** filter chips with live counts across all 7 categories (`All`, `Detectors`, `Scope`, `Custom`, `User`, `Google`, `System`), replaced remaining hardcoded `Google` badge/banner labels with dynamic `stock_mfr`, and added WebUI UX upgrades: Settings **Reset Defaults** (`reset-conf`) and **Clear Custom** (`reset-lists`) for seamless upgrades from older configs, real package-list rescan on `#refresh-btn` with spinner/loading/empty states, post-batch **Stop Changed** action (`webui_ctrl.sh restart-apps` skipping protected system/root-manager/WebUI hosts), unsaved-settings indicator, log **Copy** + auto-scroll, and `Escape` sheet dismissal.

## 1.2.0

- Added WebUI **Multi-select** mode in the Apps tab with **Select All** (across the entire active filter/search result), **Invert** selection, and **Clear** controls, plus a contextual bottom action bar to batch-apply `Full (Google)`, `Stealth (Java)`, or `Default` in one operation.
- Added atomic batch `set-apps` command to `webui_ctrl.sh` with package validation, deduplication, and protection against modifying locked Play Integrity workers (`com.google.android.gms.unstable`), plus confirmation prompts in WebUI when batch selections include detectors, Keystore-scoped apps, or GMS/Pixel protected rules.

## 1.1.0

- Added built-in KernelSU / APatch / WebUI-X Material You WebUI (`webroot/` + `webui_ctrl.sh`) supporting English and Japanese.
- Manage per-app stock OEM overrides (`user_full.list` and `user_stealth.list`) visually with search by app name, package name, or UID (including `u0_a*` aliases), category filters, Keystore scope indicators, detector safety warnings, one-tap root manager restoration, and direct app force-stop.
- Added WebUI Settings toggles for `user.conf` (`sync_omk`, `protect_gms`, `protect_pixel`, `restore_unscoped`, `spoof_vendor`, `debug`), live hot-apply, Pixel app scope rescanning, and live `status.log` / `companion.log` inspection.
- Enabled `restore_unscoped=1` (**Restore all unscoped apps to stock OEM**) by default to automatically restore stock OEM for apps outside OMK `scoop` or TrickyStore / TEESimulator `target.txt` while keeping Play Integrity workers (`gms.unstable`), GMS Phenotype (`attest_mfr=RKP`), and in-scope Pixel apps protected.
- Synchronized `companion.log` writes in `log_decision()` with a `pthread_mutex_t` guard for concurrent companion invocations.

## 1.0.0

- Initial release with Keystore scope-aware OEM restoration via Zygisk companion and `libandroid_runtime.so` PLT proxy.
- ITU-T X.690 ASN.1 DER structural walker and RFC 8949 CBOR decoder for extracting RKP ProvisioningInfo (`1.3.6.1.4.1.11129.2.1.30`) `map[3]` manufacturer from Oh My Keymint, TrickyStore, and TEESimulator keyboxes.
- Atomic `[device].manufacturer` synchronization for Oh My Keymint preserving ownership (`1017:1017`) and SELinux context.
- Dynamic OMK `config.toml` / `injector.toml` and `target.txt` evaluation at app launch to keep Play Integrity STRONG while restoring stock `manufacturer_for_attestation` for out-of-scope System KeyMint callers such as Google VPN (`com.google.android.apps.privacy.wildlife`), Private Compute Services (`com.google.android.as.oss`), Pixel Satellite (`com.google.android.apps.stargate`), and Pixel Camera.
- Stock `manufacturer` restoration for `com.google.android.gms` and `com.google.android.gms:persistent` preserving GMS Phenotype flags and non-US/Japanese Magic Cue (`pixel_pearl`) eligibility without hooking `com.google.android.gms.unstable` or detector processes.
