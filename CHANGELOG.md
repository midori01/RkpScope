# Changelog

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
