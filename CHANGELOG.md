# Changelog

## 1.0.0

- Initial release with Keystore scope-aware OEM restoration via Zygisk companion and `libandroid_runtime.so` PLT proxy.
- ITU-T X.690 ASN.1 DER structural walker and RFC 8949 CBOR decoder for extracting RKP ProvisioningInfo (`1.3.6.1.4.1.11129.2.1.30`) `map[3]` manufacturer from Oh My Keymint, TrickyStore, and TEESimulator keyboxes.
- Atomic `[device].manufacturer` synchronization for Oh My Keymint preserving ownership (`1017:1017`) and SELinux context.
- Dynamic OMK `config.toml` / `injector.toml` and `target.txt` evaluation at app launch to keep Play Integrity STRONG while restoring stock `manufacturer_for_attestation` for out-of-scope System KeyMint callers such as Google VPN (`com.google.android.apps.privacy.wildlife`), Private Compute Services (`com.google.android.as.oss`), Pixel Satellite (`com.google.android.apps.stargate`), and Pixel Camera.
- Stock `manufacturer` restoration for `com.google.android.gms` and `com.google.android.gms:persistent` preserving GMS Phenotype flags and non-US/Japanese Magic Cue (`pixel_pearl`) eligibility without hooking `com.google.android.gms.unstable` or detector processes.
