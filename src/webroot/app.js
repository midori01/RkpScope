(() => {
  "use strict";

  const ROOT_MANAGERS = new Set([
    "com.midori.supermanager",
    "me.weishu.kernelsu",
    "com.rifsxd.ksunext",
    "me.bmax.apatch",
    "com.topjohnwu.magisk",
    "io.github.vvb2060.magisk",
    "io.github.huskydg.magisk",
  ]);

  const WEBUI_HOSTS = new Set([
    "com.dergoogler.mmrl",
    "com.dergoogler.mmrl.wx",
    "io.github.a13e300.webui",
  ]);

  const LOCKED_PROCESSES = new Set([
    "com.google.android.gms.unstable",
  ]);

  const DEFAULT_DETECTOR_PACKAGES = [
    "com.chunqiunativecheck",
    "com.eltavine.duckdetector",
    "io.github.vvb2060.keyattestation",
    "com.byxiaorun.detector",
    "icu.nullptr.nativetest",
    "icu.nullptr.applistdetector",
    "io.github.huskydg.memorydetector",
    "rikka.safetynetchecker",
    "gr.nikolasspyr.integritycheck",
    "com.reveny.nativecheck",
    "luna.safe.luna",
    "io.github.vvb2060.mahoshojo",
    "me.garfieldhan.holmes",
    "com.zhenxi.hunter",
  ];

  const CRITICAL_SYSTEM = new Set([
    "android",
    "com.android.systemui",
    "com.android.phone",
    "com.google.android.gms",
  ]);

  const STRINGS = {
    en: {
      navApps: "Apps",
      navOverview: "Scope",
      navKeybox: "Keybox",
      navSettings: "Settings",
      active: "Active",
      inactive: "Inactive",
      hotApply: "Hot Apply",
      scanApps: "Rescan Pixel Apps",
      searchPlaceholder: "Search app name, package, or UID...",
      filterAll: "All",
      filterDetector: "Detectors",
      filterGreen: "Green RKP",
      filterScope: "Scope",
      filterCustom: "Custom",
      filterUser: "User",
      filterPixel: "Google",
      filterSystem: "System",
      ovIdentityTitle: "Runtime Manufacturer State",
      ovScopeTitle: "Keystore Scope & Alignment",
      ovScopeDesc: "RKP Scope inspects your Keystore routing rules at launch so ordinary apps display the stock OEM without hooks, GMS/Pixel rules restore stock with hooks aligned to KeyMint scope, and detectors keep the keybox OEM.",
      ovActionsTitle: "Live Actions",
      ovActionsDesc: "Re-read keybox map[3], refresh OMK alignment, and regenerate scope rules. Force-stop running apps to apply changes (system_server keeps its boot value). After switching keyboxes, scoped apps may need to sign in or re-enroll biometrics/payments, and a reboot is recommended for detection-sensitive use.",
      cfgTitle: "Module Configuration",
      cfgDesc: "Most users do not need to change these. Saved to /data/adb/rkp_scope/user.conf and applied via Hot Apply.",
      confDirtyNote: "Unsaved changes — tap Save & Apply to write and activate.",
      saveConf: "Save & Apply",
      resetConf: "Reset Defaults",
      resetLists: (n) => `Clear Custom (${n})`,
      confirmResetConf: "Reset module settings to defaults (OMK sync on, vendor override off, debug log off) and apply immediately?",
      confirmResetLists: (n) => `Clear all ${n} custom rules in user_stealth / user_keep / user_full so every app follows automatic policy?`,
      toastResetConf: "Settings reset to defaults and applied.",
      toastResetLists: "Cleared custom app lists. Force-stop changed apps to apply.",
      logTitle: "Logs",
      copyLog: "Copy",
      refreshLog: "Refresh",
      clearLog: "Clear",
      close: "Close",
      restartApp: "Force-stop App",
      heroInactive: "No active RKP map[3] manufacturer",
      heroHeadline: (rkp, stock) => `${rkp || "-"} RKP → Stock ${stock || "-"}`,
      appsCount: (shown, total) => `Showing ${shown} of ${total} apps (tap any app to configure)`,
      appsCountBatch: (shown, total) => `Showing ${shown} of ${total} apps (tap card to select)`,
      showMore: "Show more apps",
      loadingState: "Loading runtime state...",
      loadFailed: "Could not read the module state",
      loadingApps: "Loading installed apps...",
      emptyApps: "No apps match the current filter or search.",
      resetFilter: "Reset Filter",
      batchMode: "Multi-select",
      batchDone: "Done",
      batchCount: (sel, eligible) => `${sel} selected · ${eligible} in filter`,
      selectAll: "Select All",
      invertSelection: "Invert",
      clearSelection: "Clear",
      batchStealth: "Force stock",
      batchKeep: "Keep keybox",
      batchDefault: "Auto",
      batchRestartTitle: (n) => `${n} app(s) updated`,
      batchRestartDesc: "Force-stop changed apps now so the new policy applies on next launch (system services & root managers are skipped).",
      batchRestartBtn: "Stop Changed",
      confirmBatchRisk: (total, mode, detCnt, scopeCnt, protCnt) =>
        `Apply "${mode}" to ${total} app(s)?\n\nIncludes ${detCnt} detector(s), ${scopeCnt} Keystore-scoped app(s), and ${protCnt} GMS/Pixel protected app(s). Overriding those can cause attestation or Play Integrity mismatches. Continue?`,
      confirmBatchKeepProtected: (total, protCnt) =>
        `Apply "Keep keybox" to ${total} app(s)?\n\nIncludes ${protCnt} GMS/Pixel protected app(s). Keeping the keybox OEM on those overrides automatic Pixel/GMS fixes. Continue?`,
      confirmBatchPlain: (total, mode, sysCnt) =>
        sysCnt > 0
          ? `Apply "${mode}" to ${total} app(s), including ${sysCnt} system app(s)?`
          : `Apply "${mode}" to ${total} selected app(s)?`,
      toastBatchSaved: (total, mode) => `Updated ${total} app(s) → ${mode}. Force-stop changed apps to apply.`,
      toastBatchRestarted: (stopped, skipped) =>
        skipped > 0
          ? `Force-stopped ${stopped} app(s) (${skipped} protected skipped).`
          : `Force-stopped ${stopped} app(s).`,
      toastBatchRestartFailed: (stopped, skipped, failed) =>
        skipped > 0
          ? `Force-stopped ${stopped} app(s); ${failed} failed (${skipped} protected skipped).`
          : `Force-stopped ${stopped} app(s); ${failed} failed.`,
      sbTitle: "StrongBox",
      sbCardDesc: "Oh My Keymint only.",
      sbOffTitle: "Disable StrongBox",
      sbOffDesc: "Turn off hardware-backed StrongBox after reboot.",
      sbOffStatus: { off: "Off", pending: "Starting", active: "Active", partial: "Partial", conflict: "Conflict", unsupported: "Unsupported", failed: "Failed", auto_off: "Automatically turned off" },
      sbOffGating: {
        root: "Requires KernelSU. APatch and Magisk are not supported.",
        device: "Supported on Pixel devices with a Titan security chip (citadel), devices with a HIDL StrongBox Keymaster 4.x service (for example Galaxy S21 with Snapdragon) and devices with a dedicated AIDL StrongBox KeyMint service (for example Xiaomi 17 Ultra).",
        omk: "Oh My Keymint is not active.",
        module: "Remove the standalone Disable StrongBox module first.",
        wrapper: "/data/adb/omk/keymint is managed by something else.",
        wrapperFailed: "Could not install the OMK keymint wrapper.",
        omk_layout: "Oh My Keymint's layout is not recognized (OMK may have been updated). No keys were purged.",
        helpers: "RKP Scope's StrongBox helpers are missing. Reinstall the module.",
        overlay: "Could not prepare the vendor overlay.",
        manifest: "The vendor manifest could not be filtered safely.",
        mount: "The overlay was not mounted. Disable StrongBox needs a KernelSU metamodule that supports whiteouts.",
        db: "Could not back up or clean the OMK database; no keys were purged.",
        citadel: "Could not stop the StrongBox KeyMint service (citadel).",
        hal: "Could not stop the StrongBox HAL service.",
        keystore2: "keystore2 did not come back after the restart.",
      },
      sbOffReboot: "Reboot to apply",
      sbOffRestoreReboot: "Reboot to restore StrongBox.",
      sbOffAuto: "Disable StrongBox was turned off automatically because the previous boot did not complete.",
      confirmSbOff: "Disable StrongBox after reboot?\n\nSome apps that require StrongBox may stop working. Apps will lose StrongBox-backed keys. Legacy StrongBox keys in OMK keymaster.db will be purged, including keys created under a StrongBox keybox. A backup is saved to /data/adb/omk/keymaster.db.pre_nosb.bak right before purging. Turning StrongBox back on does not bring those keys back.\n\nkeybox_strongbox.xml is kept but unused. Disable StrongBox turns itself off if a boot does not complete or an overlay or database step fails.",
      sbKeyboxTitle: "StrongBox keybox",
      sbKeyboxUnused: "StrongBox is disabled, so this keybox is not used. The file is kept and is used again after StrongBox is re-enabled.",
      sbDesc: "Optional separate keybox for StrongBox (/data/misc/keystore/omk/keybox_strongbox.xml).",
      sbStatusLabel: "Status",
      sbStatusNone: "Not set: StrongBox follows the TEE keybox",
      sbStatusLocal: "Local self-signed chain",
      sbStatusRkp: (mfr) => `RKP keybox (${mfr})`,
      sbStatusCustom: "Custom keybox",
      sbPillNone: "TEE",
      sbPillLocal: "Local",
      sbPillRkp: "RKP",
      sbPillCustom: "Custom",
      sbMfrWarn: "StrongBox and TEE keyboxes report different manufacturers; attestation can only match one.",
      sbGenerateBtn: "Generate self-signed",
      sbRemoveBtn: "Remove",
      sbRestoreBtn: "Restore backup",
      sbGatingDefault: "Oh My Keymint is not the active keybox provider.",
      sbGatingModule: "The Oh My Keymint module is missing or disabled.",
      sbGatingDir: "The Oh My Keymint directory (/data/misc/keystore/omk) was not found.",
      confirmSbGenerate: "Generate a local self-signed StrongBox keybox (EC P-256 + RSA 2048)?\n\nAny existing non-local keybox_strongbox.xml is backed up first. OMK retires keys created under the previous StrongBox identity and restoring the XML later does not bring those keys back.",
      confirmSbRemove: "Remove keybox_strongbox.xml so StrongBox follows the TEE keybox?\n\nOMK retires keys created under the previous StrongBox identity and restoring the XML later does not bring those keys back.",
      confirmSbRestore: "Restore keybox_strongbox.xml from backup?\n\nOMK retires keys created under the previous StrongBox identity and restoring the XML later does not bring those keys back.",
      toastSbGenerated: "Generated local StrongBox keybox.",
      toastSbRemoved: "Removed StrongBox keybox.",
      toastSbRestored: "Restored StrongBox keybox from backup.",
      kbActiveTitle: "Active keybox",
      kbProviderLabel: "Keystore Provider",
      kbPathLabel: "Keybox Path",
      kbRkpMfrLabel: "RKP Manufacturer",
      kbRkpUnknown: "RKP, manufacturer unknown",
      kbNotRkp: "Not an RKP keybox",
      kbLiveMismatch: (live, applied) =>
        `The keybox on disk reports ${live}, but ${applied || "none"} is applied. Run Hot Apply.`,
      kbCheckRevBtn: "Check revocation",
      kbCheckingRev: "Checking revocation list...",
      kbRevNoMatch: (rel, checked, skipped) =>
        `${rel ? `Last checked ${rel}: ` : ""}No match in Google's revocation list (${checked} certificate(s) checked, ${skipped} local certificate(s) skipped)`,
      kbRevNoCheckable: (skipped) =>
        skipped > 0
          ? `No checkable certificates (${skipped} local certificate(s) skipped)`
          : "No checkable certificates",
      kbRevOnlyLocal: "Only local self-signed keys; nothing to check",
      kbRevUnsupported: (n) => `${n} certificate(s) could not be checked (unsupported serial)`,
      kbRevRevokedTitle: (rel, n) =>
        `${rel ? `Last checked ${rel}: ` : ""}${n} revoked/suspended cert(s)`,
      kbRevFailed: (msg) => `Revocation check failed: ${msg}`,
      kbRevUnknownError: "Unknown error",
      kbJustNow: "just now",
      kbMinutesAgo: (n) => `${n}m ago`,
      kbHoursAgo: (n) => `${n}h ago`,
      kbDaysAgo: (n) => `${n}d ago`,
      kbCertsTitle: "Certificates",
      kbCertsLoading: "Inspecting keybox certificates...",
      kbCertsEmpty: "No active keybox files found.",
      kbCertsErrPrefix: (msg) => `Could not inspect certificates: ${msg}`,
      kbInspectFileFailed: "Failed to inspect file",
      kbNoKeysFound: "No keys found",
      kbDeviceId: (id) => `DeviceID: ${id || "-"}`,
      kbLeafSubject: "Leaf subject",
      kbSerial: "Serial",
      kbChainExpiry: "Chain expiry",
      kbExpired: (d) => `${d} (expired)`,
      kbDaysLeft: (d, n) => `${d} (${n}d left)`,
      kbNotYetValid: "not yet valid",
      kbChainSummary: (n) => `Certificate chain (${n})`,
      kbCertIssuer: "Issuer",
      kbCertValid: "Valid",
      kbProvTitle: "Provisioning info",
      kbProvCertsIssued: "Certificates issued",
      kbProvManufacturer: "Manufacturer",
      kbProvBuildApproval: "Build approval",
      kbProvPatchLevel: "Patch level",
      kbProvBootState: "Verified boot state",
      kbProvBootWarn: "Provisioned with a non-green verified boot state; detectors such as Duck Detector may flag this keybox.",
      kbProvUnknownKey: (k) => `Key ${k}`,
      badgeCustomFull: (mfr) => `Custom: ${mfr || "Stock"} + Hooks`,
      badgeCustomStealth: (mfr) => `Custom: Force ${mfr || "Stock"}`,
      badgeCustomKeep: (rkp) => `Custom: Keep ${rkp || "keybox"}`,
      badgeGms: (mfr) => `Auto: ${mfr || "Stock"} + Hooks (GMS)`,
      badgePixelSys: (mfr) => `Auto: ${mfr || "Stock"} + Hooks (System KeyMint)`,
      badgePixelRkp: (mfr) => `Auto: ${mfr || "Stock"} + Hooks (RKP Attest)`,
      badgeAutoStock: (mfr) => `Auto: ${mfr || "Stock"}`,
      badgeKeepAuto: (rkp) => `Auto: Keep ${rkp || "keybox"}`,
      badgeInScope: "In Keystore Scope",
      badgeDetector: (rkp) => `Detector: Keep ${rkp || "keybox"}`,
      badgeGreen: "Green RKP",
      badgeGreenDer: "Green RKP · DER",
      badgeLocked: "Protected Worker",
      advancedLabel: "Advanced",
      modeDefaultTitle: "Auto (recommended)",
      modeDefaultDescAuto: (stock, rkp, omkScoped) => omkScoped
        ? `Built-in policy: shows ${stock || "stock OEM"} via Java Build fields (no hooks) and keeps ${rkp || "keybox OEM"} for attestation in OMK scope.`
        : `Built-in policy: restores ${stock || "stock OEM"} via Java Build fields with no hooks.`,
      modeDefaultDescDetector: (rkp) => `Built-in policy: preset detector kept on ${rkp || "keybox OEM"} with no hooks.`,
      modeDefaultDescVendingScope: (rkp) => `Built-in policy: Play Store in Keystore scope kept on ${rkp || "keybox OEM"} with no hooks.`,
      modeDefaultDescGms: (stock, rkp, keepRkpAttest) => keepRkpAttest
        ? `Built-in policy: GMS Phenotype shows ${stock || "stock OEM"} with SystemProperties hooks and keeps ${rkp || "keybox OEM"} for attestation.`
        : `Built-in policy: GMS Phenotype shows ${stock || "stock OEM"} with SystemProperties hooks and restores ${stock || "stock OEM"} for attestation (outside OMK scope).`,
      modeDefaultDescPixel: (stock, rkp, inScope) => inScope
        ? `Built-in policy: Pixel app in Keystore scope shows ${stock || "stock OEM"} with SystemProperties hooks while keeping ${rkp || "keybox OEM"} for attestation.`
        : `Built-in policy: Pixel app outside Keystore scope restores display and attestation to ${stock || "stock OEM"} with SystemProperties hooks.`,
      modeDefaultDescLocked: (rkp) => `Built-in policy: Play Integrity / DroidGuard worker permanently kept on ${rkp || "keybox OEM"} with no hooks.`,
      modeStealthTitle: "Force stock OEM",
      modeStealthDesc: (stock) => `Always show ${stock || "stock OEM"} via Java Build fields with no hooks; useful for detectors or apps otherwise kept on the keybox OEM.`,
      modeKeepTitle: "Keep keybox OEM",
      modeKeepDesc: (rkp) => `Always show ${rkp || "keybox OEM"} with no hooks, exempting this app from automatic restoration.`,
      modeFullTitle: "Stock OEM + SystemProperties hooks",
      modeFullDesc: (stock, rkp) => `Also hooks Android's SystemProperties in libandroid_runtime to return ${stock || "stock OEM"}. Leaves the module loaded and hooks visible; app native code reading properties directly still sees ${rkp || "keybox OEM"}.`,
      warnDetector: "Warning: this app is a detector, GMS, Pixel app, or inside Keystore scope. Forcing overrides here can cause attestation or Play Integrity mismatches.",
      confirmDetector: "This app is a detector, GMS, Pixel app, or inside Keystore scope. Overriding it may break attestation checks or expose hooks. Continue anyway?",
      confirmKeepProtected: "This app has an automatic GMS/Pixel protection rule. Keeping the keybox OEM will bypass that rule. Continue anyway?",
      lockedNote: "Play Integrity / DroidGuard workers are permanently excluded in native policy for safety.",
      inScopeNote: (prov) => `Detected inside ${prov || "Keystore"} target list (attestation uses RKP keybox).`,
      outScopeNote: "Outside Keystore target list (Keystore calls fall back to hardware System KeyMint).",
      toastSaved: "Updated rule. Force-stop app to apply.",
      toastGreenOn: "Added to green RKP whitelist.",
      toastGreenOff: "Removed from green RKP whitelist.",
      toastGreenModeOctet: "Green RKP mode set to Octet. Restart app to apply.",
      toastGreenModeDer: "Green RKP mode set to DER. Restart app to apply.",
      toastConfSaved: "Configuration saved and applied.",
      hotApplied: "Hot-apply completed.",
      toastScanned: "Pixel app scope rescanned.",
      toastRestarted: (pkg) => `Force-stopped ${pkg}.`,
      toastCleared: "Companion log cleared.",
      toastLogCopied: "Logs copied to clipboard.",
      toastDebugOn: "Debug log enabled.",
      toastDebugOff: "Debug log disabled.",
      toastError: (msg) => `Error: ${msg}`,
      customCounts: (stealth, keep, full) => `${stealth} stock / ${keep} keybox / ${full} hooks`,
      logHintOff: "companion.log is disabled (turn on Companion debug log to trace process names and decisions).",
      logHintOn: "Showing module status.log and companion.log tail.",
      noCompanionLog: "(companion.log is empty)",
      noStatusLog: "(status.log is empty)",
      mockNotice: "Preview mode (window.ksu unavailable)",
      confLabels: {
        sync_omk: ["Sync OMK config.toml", "Align [device].manufacturer with the active RKP keybox. Turning this off can make OMK's manufacturer differ from the keybox and break ID attestation."],
        spoof_vendor: ["Override vendor manufacturer", "Changes ro.product.vendor.manufacturer globally (keep off unless specifically needed)."],
        green_vbstate: ["Green RKP boot state", "Master switch for rewriting the RKP verified-boot state to green for apps in the green whitelist. Requires kernel support (rkpvb); no effect on stock kernels."],
        debug: ["Companion debug log", "Logs process names and policy decisions to /data/adb/rkp_scope/companion.log."],
      },
      rkpDiagTitle: "RKP Boot Status",
      rkpDiagRecheck: "Recheck",
      rkpDiagChecking: "Checking...",
      rkpDiagKernel: "Kernel version",
      rkpDiagSource: "Support source",
      rkpDiagInterface: "Diagnostic interface",
      rkpDiagWritable: "Control interface",
      rkpDiagDeviceBoot: "Current device boot state",
      rkpDiagCertBoot: "Boot state at cert issuance",
      rkpDiagCheckedAt: "Last checked",
      rkpDiagDetails: "View details",
      rkpDiagStale: "Refresh failed; showing previous result.",
      rkpDiagFailed: "Diagnostic check failed.",
      rkpDiagUnknown: "Unknown",
      rkpDiagNotSelected: "No certificate selected",
      rkpDiagNoBootState: "Not recorded",
      rkpDiagWritableYes: "Writable",
      rkpDiagWritableNo: "Read-only / denied",
      rkpDiagWritableUnknown: "Unavailable",
      rkpDiagSources: {
        builtin: "Built-in",
        lkm_loaded: "LKM loaded",
        unsupported: "Unsupported",
        unknown: "Unknown",
      },
      rkpDiagInterfaces: {
        available: "Readable",
        denied: "Permission denied",
        missing: "Not detected",
        invalid: "Unrecognized format",
        unknown: "Unknown",
      },
      rkpDiagReasons: {
        builtin_config_and_interface: "CONFIG_RKPVB=y found in kernel config and /proc/rkpvb/status is readable.",
        builtin_config: "CONFIG_RKPVB=y found in kernel config.",
        builtin_interface_only: "/proc/rkpvb/status is readable and no rkpvb module is loaded (built into the kernel).",
        lkm_loaded_and_interface: "rkpvb module is loaded in the running kernel and /proc/rkpvb/status is readable.",
        lkm_loaded: "rkpvb module is loaded in the running kernel.",
        lkm_not_loaded: "Kernel config indicates a module (CONFIG_RKPVB=m), but it is not loaded in this boot.",
        config_disabled_and_no_module: "CONFIG_RKPVB is disabled in kernel config, no module is loaded, and no interface exists.",
        source_conflict: "Conflicting evidence: kernel config says built-in while a module is also loaded.",
        source_unverified: "Interface is readable, but kernel config / module source could not be verified.",
        status_format_invalid: "/proc/rkpvb/status was read, but its format was not recognized.",
        status_read_denied: "Permission denied when reading /proc/rkpvb/status.",
        status_node_missing: "/proc/rkpvb exists, but the status node was not found.",
        proc_dir_denied: "Permission denied when accessing /proc/rkpvb.",
        interface_missing: "No rkpvb interface detected in this boot.",
      },
      rkpDiagEvidenceConfig: "Kernel config (CONFIG_RKPVB)",
      rkpDiagEvidenceModules: "Loaded modules (/proc/modules)",
      rkpDiagEvidenceReason: "Reason",
      rkpDiagEvidenceCounters: "Status counters",
      rkpDiagLoadLkm: (kmi) => (kmi ? `Load LKM (${kmi})` : "Load LKM"),
      rkpDiagReenableLkm: "Enable auto-load",
      rkpDiagLoadingLkm: "Loading LKM...",
      rkpDiagUnloadLkm: "Unload LKM",
      rkpDiagUnloadingLkm: "Unloading...",
      rkpDiagConfirmUnload: "Disable rkpvb now and stop auto-loading the LKM on future reboots?",
      rkpDiagLkmHintReady: "Not built into this kernel. Load the bundled LKM to enable (auto-loads after reboot).",
      rkpDiagLkmHintMissing: (kmi) => `No bundled rkpvb LKM for ${kmi || "this kernel"}.`,
      rkpDiagLkmHintLoaded: "LKM active and set to auto-load on boot.",
      rkpDiagLkmHintDisabledReboot: "rkpvb is stopped and auto-load is off. Reboot to remove the permanent module from memory.",
      rkpDiagSafeModeWarn: "Safe mode: previous boot did not finish after loading LKM. Auto-load paused; tap Load LKM to retry.",
      rkpDiagLkmLoadedToast: "rkpvb LKM loaded (auto-load enabled)",
      rkpDiagLkmUnloadedToast: "rkpvb LKM unloaded",
      rkpDiagLkmDisabledToast: "rkpvb disarmed; auto-load disabled for next reboot",
      rkpDiagAutoload: "Boot auto-load",
      rkpDiagAutoloadOn: "Enabled",
      rkpDiagAutoloadOff: "Disabled",
      rkpDiagAutoloadSafe: "Paused (safe mode)",
      rkpDiagBadgeReady: "LKM Available",
      rkpDiagBadgeNotLoaded: "Not Loaded",
      rkpDiagBadgePendingUnload: "Reboot to unload",
      rkpDiagSwitchOnToast: "Green RKP boot state enabled",
      rkpDiagSwitchOffToast: "Green RKP boot state disabled",
      greenSheetTitle: "Green RKP boot state",
      greenSheetDesc: "Include this app in the rkpvb green whitelist (independent of keybox scoping). Restart the app after toggling.",
      greenModeOctet: "Octet (Default)",
      greenModeDer: "DER (getEncoded)",
      greenModeHintOctet: "Octet: rewrites extension reads only (safe for Duck Detector / GRANT checks).",
      greenModeHintDer: "DER: rewrites full certificate DER and verification consistency (for getEncoded() consumers).",
      greenModeHintBrpLow: "DER mode requires at least 5 hardware breakpoint slots (brps >= 5).",
      kvLabels: {
        stock_mfr: "Captured Stock Mfr",
        stock_attest: "Stock Attest Mfr",
        prop_mfr: "Global prop Mfr",
        prop_attest: "Global prop Attest",
        omk_mfr: "OMK [device].mfr",
        scope_mode: "Provider Routing",
        rules_count: "Auto Scope Rules",
        custom_count: "User Custom Lists",
      },
    },
    ja: {
      navApps: "アプリ",
      navOverview: "状態",
      navKeybox: "Keybox",
      navSettings: "設定",
      active: "有効",
      inactive: "停止中",
      hotApply: "即時適用",
      scanApps: "Pixel アプリ再スキャン",
      searchPlaceholder: "アプリ名・パッケージ名・UIDで検索...",
      filterAll: "すべて",
      filterDetector: "検出",
      filterGreen: "Green RKP",
      filterScope: "スコープ",
      filterCustom: "カスタム",
      filterUser: "ユーザー",
      filterPixel: "Google",
      filterSystem: "システム",
      ovIdentityTitle: "メーカー整合状態",
      ovScopeTitle: "Keystore スコープと同期状況",
      ovScopeDesc: "起動時に Keystore のルーティング設定を参照し、通常アプリはフックなしで純正メーカーを表示、GMS / Pixel ルールは KeyMint スコープに合わせてフック復元、検出アプリは keybox のメーカーを維持します。",
      ovActionsTitle: "クイック操作",
      ovActionsDesc: "RKP keybox の再読込、OMK 同期、スコープルール更新を実行します。新しいメーカー名を反映するには実行中のアプリを強制停止してください（system_server は起動時の値を維持）。keybox 切り替え後はスコープ内アプリの再ログインや生体認証・決済の再登録が必要になる場合があり、検出対策には再起動を推奨します。",
      cfgTitle: "モジュール設定",
      cfgDesc: "通常は変更不要です。/data/adb/rkp_scope/user.conf に保存し、即時適用（Hot Apply）で反映します。",
      confDirtyNote: "未保存の変更があります。「保存して適用」をタップして反映してください。",
      saveConf: "保存して適用",
      resetConf: "既定値に戻す",
      resetLists: (n) => `カスタム解除 (${n})`,
      confirmResetConf: "モジュール設定を既定値（OMK 同期オン・vendor 上書きオフ・デバッグログオフ）に戻して適用しますか？",
      confirmResetLists: (n) => `user_stealth / user_keep / user_full に登録された ${n} 件のカスタム指定をすべて解除して自動ルールに戻しますか？`,
      toastResetConf: "設定を既定値に戻して適用しました。",
      toastResetLists: "カスタム一覧を解除しました。対象アプリを再起動すると反映されます。",
      logTitle: "動作ログ",
      copyLog: "コピー",
      refreshLog: "更新",
      clearLog: "消去",
      close: "閉じる",
      restartApp: "アプリを強制停止",
      heroInactive: "有効な RKP map[3] が見つかりません",
      heroHeadline: (rkp, stock) => `RKP: ${rkp || "-"} / 純正: ${stock || "-"}`,
      appsCount: (shown, total) => `${total} 件中 ${shown} 件を表示（タップして個別設定）`,
      appsCountBatch: (shown, total) => `${total} 件中 ${shown} 件を表示（タップして選択）`,
      showMore: "さらに表示",
      loadingState: "実行状態を読み込み中...",
      loadFailed: "モジュールの状態を読み取れませんでした",
      loadingApps: "インストール済みアプリを読み込み中...",
      emptyApps: "条件に一致するアプリがありません。",
      resetFilter: "フィルタをリセット",
      batchMode: "一括選択",
      batchDone: "完了",
      batchCount: (sel, eligible) => `${sel} 件選択中（対象 ${eligible} 件）`,
      selectAll: "すべて選択",
      invertSelection: "選択反転",
      clearSelection: "選択解除",
      batchStealth: "純正を強制",
      batchKeep: "keybox維持",
      batchDefault: "自動",
      batchRestartTitle: (n) => `${n} 件の設定を更新しました`,
      batchRestartDesc: "変更したアプリをまとめて強制停止して反映します（システム中核や Root 管理アプリは除外）。",
      batchRestartBtn: "変更アプリを停止",
      confirmBatchRisk: (total, mode, detCnt, scopeCnt, protCnt) =>
        `${total} 件のアプリに「${mode}」を一括適用しますか？\n\n検出アプリ ${detCnt} 件・Keystore スコープ対象 ${scopeCnt} 件・GMS/Pixel 保護対象 ${protCnt} 件が含まれています。これらを上書きすると構成証明の不整合を招く恐れがあります。続行しますか？`,
      confirmBatchKeepProtected: (total, protCnt) =>
        `${total} 件のアプリに「keybox のメーカーを維持」を適用しますか？\n\nGMS/Pixel 保護対象 ${protCnt} 件が含まれています。自動保護ルールが上書きされます。続行しますか？`,
      confirmBatchPlain: (total, mode, sysCnt) =>
        sysCnt > 0
          ? `システムアプリ ${sysCnt} 件を含む ${total} 件に「${mode}」を適用しますか？`
          : `選択中の ${total} 件に「${mode}」を適用しますか？`,
      toastBatchSaved: (total, mode) => `${total} 件を「${mode}」に更新しました。対象アプリを再起動すると反映されます。`,
      toastBatchRestarted: (stopped, skipped) =>
        skipped > 0
          ? `${stopped} 件を強制停止しました（保護対象 ${skipped} 件スキップ）。`
          : `${stopped} 件を強制停止しました。`,
      toastBatchRestartFailed: (stopped, skipped, failed) =>
        skipped > 0
          ? `${stopped} 件を強制停止、${failed} 件失敗しました（保護対象 ${skipped} 件スキップ）。`
          : `${stopped} 件を強制停止、${failed} 件失敗しました。`,
      sbTitle: "StrongBox",
      sbCardDesc: "Oh My Keymint 専用です。",
      sbOffTitle: "StrongBox を無効化",
      sbOffDesc: "再起動後にハードウェアの StrongBox を無効にします。",
      sbOffStatus: { off: "オフ", pending: "起動中", active: "適用済み", partial: "一部適用", conflict: "競合", unsupported: "非対応", failed: "失敗", auto_off: "自動でオフ" },
      sbOffGating: {
        root: "KernelSU が必要です。APatch と Magisk には対応していません。",
        device: "Titan セキュリティチップ（citadel）搭載の Pixel、HIDL の StrongBox Keymaster 4.x サービスを持つ端末（Snapdragon 版 Galaxy S21 など）、専用の AIDL StrongBox KeyMint サービスを持つ端末（Xiaomi 17 Ultra など）に対応しています。",
        omk: "Oh My Keymint が有効になっていません。",
        module: "先に単体版の Disable StrongBox モジュールを削除してください。",
        wrapper: "/data/adb/omk/keymint は他のモジュールなどによって管理されています。",
        wrapperFailed: "OMK keymint ラッパーをインストールできませんでした。",
        omk_layout: "Oh My Keymint の構成を認識できません（OMK が更新された可能性があります）。鍵は削除していません。",
        helpers: "RKP Scope の StrongBox ヘルパーが見つかりません。モジュールを再インストールしてください。",
        overlay: "ベンダーオーバーレイを準備できませんでした。",
        manifest: "ベンダーマニフェストを安全に加工できませんでした。",
        mount: "オーバーレイがマウントされませんでした。ホワイトアウトに対応した KernelSU メタモジュールが必要です。",
        db: "OMK データベースのバックアップまたは整理に失敗したため、鍵は削除していません。",
        citadel: "StrongBox KeyMint サービス（citadel）を停止できませんでした。",
        hal: "StrongBox HAL サービスを停止できませんでした。",
        keystore2: "再起動後に keystore2 が復帰しませんでした。",
      },
      sbOffReboot: "再起動して適用",
      sbOffRestoreReboot: "再起動して StrongBox を元に戻してください。",
      sbOffAuto: "前回の起動が完了しなかったため、StrongBox の無効化を自動でオフにしました。",
      confirmSbOff: "再起動後に StrongBox を無効化しますか？\n\nStrongBox を必須とする一部のアプリは動作しなくなる場合があります。アプリは StrongBox で保護された鍵を失います。StrongBox keybox で作成した鍵を含め、OMK の keymaster.db にある既存の StrongBox 鍵が削除されます。削除の直前に /data/adb/omk/keymaster.db.pre_nosb.bak にバックアップを保存します。StrongBox を再度有効にしても鍵は戻りません。\n\nkeybox_strongbox.xml は保持されますが、無効化中は使用されません。起動が完了しない場合や、オーバーレイまたはデータベースの処理に失敗した場合、この設定は自動でオフになります。",
      sbKeyboxTitle: "StrongBox keybox",
      sbKeyboxUnused: "StrongBox が無効なため、この keybox は使用されません。ファイルは保持され、StrongBox を再度有効にすると使用されます。",
      sbDesc: "StrongBox 用の個別 keybox（/data/misc/keystore/omk/keybox_strongbox.xml）を管理します。",
      sbStatusLabel: "状態",
      sbStatusNone: "未設定: StrongBox は TEE keybox に追従します",
      sbStatusLocal: "ローカル自己署名チェーン",
      sbStatusRkp: (mfr) => `RKP keybox (${mfr})`,
      sbStatusCustom: "カスタム keybox",
      sbPillNone: "TEE",
      sbPillLocal: "ローカル",
      sbPillRkp: "RKP",
      sbPillCustom: "カスタム",
      sbMfrWarn: "StrongBox と TEE の keybox でメーカー名が異なります。構成証明は片方にしか一致させられません。",
      sbGenerateBtn: "自己署名を生成",
      sbRemoveBtn: "削除",
      sbRestoreBtn: "バックアップから復元",
      sbGatingDefault: "Oh My Keymint が現在の keybox プロバイダではありません。",
      sbGatingModule: "Oh My Keymint モジュールが未導入または無効です。",
      sbGatingDir: "Oh My Keymint のディレクトリ（/data/misc/keystore/omk）が見つかりません。",
      confirmSbGenerate: "ローカル自己署名の StrongBox keybox（EC P-256 + RSA 2048）を生成しますか？\n\n既存の非ローカル keybox_strongbox.xml がある場合はバックアップされます。OMK は以前の StrongBox ID で作成された鍵を無効化するため、後で XML を復元してもそれらの鍵は戻りません。",
      confirmSbRemove: "keybox_strongbox.xml を削除し、StrongBox が TEE keybox に追従するようにしますか？\n\nOMK は以前の StrongBox ID で作成された鍵を無効化するため、後で XML を復元してもそれらの鍵は戻りません。",
      confirmSbRestore: "バックアップから keybox_strongbox.xml を復元しますか？\n\nOMK は以前の StrongBox ID で作成された鍵を無効化するため、後で XML を復元してもそれらの鍵は戻りません。",
      toastSbGenerated: "ローカル StrongBox keybox を生成しました。",
      toastSbRemoved: "StrongBox keybox を削除しました。",
      toastSbRestored: "バックアップから StrongBox keybox を復元しました。",
      kbActiveTitle: "有効な keybox",
      kbProviderLabel: "プロバイダ",
      kbPathLabel: "keybox パス",
      kbRkpMfrLabel: "RKP メーカー",
      kbRkpUnknown: "RKP（メーカー不明）",
      kbNotRkp: "非 RKP keybox",
      kbLiveMismatch: (live, applied) =>
        `ディスク上の keybox は ${live} を示していますが、適用されているのは ${applied || "なし"} です。即時適用を実行してください。`,
      kbCheckRevBtn: "失効チェック",
      kbCheckingRev: "失効リストを確認中...",
      kbRevNoMatch: (rel, checked, skipped) =>
        `${rel ? `最終確認 ${rel}: ` : ""}Google の失効リストに一致なし（${checked} 件の証明書を確認・ローカル証明書 ${skipped} 件をスキップ）`,
      kbRevNoCheckable: (skipped) =>
        skipped > 0
          ? `確認可能な証明書がありません（ローカル証明書 ${skipped} 件をスキップ）`
          : "確認可能な証明書がありません",
      kbRevOnlyLocal: "ローカル自己署名鍵のみのため確認対象はありません",
      kbRevUnsupported: (n) => `${n} 件の証明書は確認できませんでした（非対応のシリアル）`,
      kbRevRevokedTitle: (rel, n) =>
        `${rel ? `最終確認 ${rel}: ` : ""}${n} 件の失効・停止証明書`,
      kbRevFailed: (msg) => `失効チェックに失敗しました: ${msg}`,
      kbRevUnknownError: "不明なエラー",
      kbJustNow: "たった今",
      kbMinutesAgo: (n) => `${n}分前`,
      kbHoursAgo: (n) => `${n}時間前`,
      kbDaysAgo: (n) => `${n}日前`,
      kbCertsTitle: "証明書一覧",
      kbCertsLoading: "証明書を検査中...",
      kbCertsEmpty: "有効な keybox ファイルが見つかりません。",
      kbCertsErrPrefix: (msg) => `証明書の検査に失敗しました: ${msg}`,
      kbInspectFileFailed: "ファイルの検査に失敗しました",
      kbNoKeysFound: "鍵が見つかりません",
      kbDeviceId: (id) => `DeviceID: ${id || "-"}`,
      kbLeafSubject: "リーフ Subject",
      kbSerial: "シリアル",
      kbChainExpiry: "チェーン有効期限",
      kbExpired: (d) => `${d}（期限切れ）`,
      kbDaysLeft: (d, n) => `${d}（残り${n}日）`,
      kbNotYetValid: "まだ有効期間前",
      kbChainSummary: (n) => `証明書チェーン（${n} 件）`,
      kbCertIssuer: "発行者",
      kbCertValid: "有効期間",
      kbProvTitle: "プロビジョニング情報",
      kbProvCertsIssued: "発行証明書数",
      kbProvManufacturer: "メーカー",
      kbProvBuildApproval: "ビルド承認",
      kbProvPatchLevel: "パッチレベル",
      kbProvBootState: "ブート検証状態",
      kbProvBootWarn: "検証済みブート状態が green ではない状態でプロビジョニングされています。Duck Detector などの検出アプリに警告される可能性があります。",
      kbProvUnknownKey: (k) => `キー ${k}`,
      badgeCustomFull: (mfr) => `カスタム: ${mfr || "純正"} + フック`,
      badgeCustomStealth: (mfr) => `カスタム: ${mfr || "純正"} 強制`,
      badgeCustomKeep: (rkp) => `カスタム: ${rkp || "keybox"} 維持`,
      badgeGms: (mfr) => `自動: ${mfr || "純正"} + フック (GMS)`,
      badgePixelSys: (mfr) => `自動: ${mfr || "純正"} + フック (System KeyMint)`,
      badgePixelRkp: (mfr) => `自動: ${mfr || "純正"} + フック (RKP証明)`,
      badgeAutoStock: (mfr) => `自動: ${mfr || "純正"}`,
      badgeKeepAuto: (rkp) => `自動: ${rkp || "keybox"} 維持`,
      badgeInScope: "Keystore スコープ対象",
      badgeDetector: (rkp) => `検出: ${rkp || "keybox"} 維持`,
      badgeGreen: "Green RKP",
      badgeGreenDer: "Green RKP · DER",
      badgeLocked: "保護対象プロセス",
      advancedLabel: "詳細",
      modeDefaultTitle: "自動（推奨）",
      modeDefaultDescAuto: (stock, rkp, omkScoped) => omkScoped
        ? `組み込みポリシー: フックなしで Java Build 表示を ${stock || "純正メーカー"} に戻し、OMK スコープ内のため構成証明は ${rkp || "keybox のメーカー"} を維持します。`
        : `組み込みポリシー: フックなしで Java Build フィールドを ${stock || "純正メーカー"} に復元します。`,
      modeDefaultDescDetector: (rkp) => `組み込みポリシー: プリセット検出アプリのためフックなしで ${rkp || "keybox のメーカー"} を維持します。`,
      modeDefaultDescVendingScope: (rkp) => `組み込みポリシー: Keystore スコープ内の Play ストアのためフックなしで ${rkp || "keybox のメーカー"} を維持します。`,
      modeDefaultDescGms: (stock, rkp, keepRkpAttest) => keepRkpAttest
        ? `組み込みポリシー: GMS Phenotype 向けに SystemProperties フックで表示を ${stock || "純正メーカー"} に戻し、構成証明は ${rkp || "keybox のメーカー"} を維持します。`
        : `組み込みポリシー: OMK スコープ外のため SystemProperties フックで表示・構成証明ともに ${stock || "純正メーカー"} を復元します。`,
      modeDefaultDescPixel: (stock, rkp, inScope) => inScope
        ? `組み込みポリシー: Keystore スコープ内の Pixel アプリとして SystemProperties フックで表示を ${stock || "純正メーカー"} に戻し、構成証明は ${rkp || "keybox のメーカー"} を維持します。`
        : `組み込みポリシー: Keystore スコープ外の Pixel アプリとして SystemProperties フックで表示・構成証明ともに ${stock || "純正メーカー"} を復元します。`,
      modeDefaultDescLocked: (rkp) => `組み込みポリシー: Play Integrity / DroidGuard ワーカーのためフックなしで常に ${rkp || "keybox のメーカー"} を維持します。`,
      modeStealthTitle: "純正メーカーを強制",
      modeStealthDesc: (stock) => `フックなしで Java Build フィールドに常に ${stock || "純正メーカー"} を表示します。既定で keybox 側になる検出アプリなどにも有効です。`,
      modeKeepTitle: "keybox のメーカーを維持",
      modeKeepDesc: (rkp) => `自動復元から除外し、フックなしで常に ${rkp || "keybox のメーカー"} を表示します。`,
      modeFullTitle: "詳細: 純正 + SystemProperties フック",
      modeFullDesc: (stock, rkp) => `libandroid_runtime の Android SystemProperties もフックして ${stock || "純正メーカー"} を返します。モジュールとフック痕跡が残り、プロパティを直接読むアプリ側のネイティブコードには引き続き ${rkp || "keybox のメーカー"} が見えます。`,
      warnDetector: "警告: 検出アプリ・GMS・Pixel アプリ・Keystore スコープ対象のいずれかです。上書きすると構成証明や Play Integrity の不整合を招く恐れがあります。",
      confirmDetector: "検出系・GMS・Pixel・Keystore スコープ対象のアプリです。設定を上書きすると検証の不整合やフック露出を招く恐れがあります。続行しますか？",
      confirmKeepProtected: "GMS/Pixel の自動保護ルールが設定されています。keybox のメーカーを維持すると自動保護が無効になります。続行しますか？",
      lockedNote: "Play Integrity / DroidGuard ワーカーは安全のため変更不可に固定されています。",
      inScopeNote: (prov) => `${prov || "Keystore"} の対象リストに含まれています（RKP keybox 側で処理）。`,
      outScopeNote: "Keystore 対象外です（実機ハードウェアの System KeyMint にフォールバックします）。",
      toastSaved: "設定を保存しました。アプリを再起動すると反映されます。",
      toastGreenOn: "Green RKP ホワイトリストに追加しました。",
      toastGreenOff: "Green RKP ホワイトリストから削除しました。",
      toastGreenModeOctet: "Green RKP モードを Octet に設定しました。アプリを再起動してください。",
      toastGreenModeDer: "Green RKP モードを DER に設定しました。アプリを再起動してください。",
      toastConfSaved: "設定を保存して適用しました。",
      hotApplied: "即時適用が完了しました。",
      toastScanned: "Pixel スコープを再スキャンしました。",
      toastRestarted: (pkg) => `${pkg} を強制停止しました。`,
      toastCleared: "companion.log を消去しました。",
      toastLogCopied: "ログをクリップボードにコピーしました。",
      toastDebugOn: "デバッグログを有効にしました。",
      toastDebugOff: "デバッグログを無効にしました。",
      toastError: (msg) => `エラー: ${msg}`,
      customCounts: (stealth, keep, full) => `純正 ${stealth} / keybox ${keep} / フック ${full}`,
      logHintOff: "companion.log は現在無効です（「デバッグログ記録」を有効にするとプロセス名と判定結果が記録されます）。",
      logHintOn: "status.log と companion.log の最新行を表示しています。",
      noCompanionLog: "(companion.log は空です)",
      noStatusLog: "(status.log は空です)",
      mockNotice: "プレビューモード (window.ksu 未接続)",
      confLabels: {
        sync_omk: ["OMK config.toml を自動同期", "[device].manufacturer を RKP keybox に一致させます。オフにすると OMK のメーカー名が keybox と食い違い、ID 証明に失敗する原因になります。"],
        spoof_vendor: ["vendor メーカーを上書き", "システム全体で ro.product.vendor.manufacturer を変更します（通常はオフ推奨）。"],
        green_vbstate: ["RKP ブート状態を green 化", "green ホワイトリストのアプリ向けに RKP の verified-boot state を green に書き換えるマスタースイッチです。カーネル側の対応（rkpvb）が必要で、非対応カーネルでは無効です。"],
        debug: ["デバッグログ記録", "プロセス名と判定結果を /data/adb/rkp_scope/companion.log に記録します。"],
      },
      rkpDiagTitle: "RKP ブート状態",
      rkpDiagRecheck: "再検出",
      rkpDiagChecking: "検出中...",
      rkpDiagKernel: "カーネルバージョン",
      rkpDiagSource: "サポート元",
      rkpDiagInterface: "診断インターフェース",
      rkpDiagWritable: "制御インターフェース",
      rkpDiagDeviceBoot: "現在のデバイスブート状態",
      rkpDiagCertBoot: "証明書発行時のブート状態",
      rkpDiagCheckedAt: "最終検出",
      rkpDiagDetails: "詳細・根拠を表示",
      rkpDiagStale: "再検出に失敗しました。前回の結果を表示しています。",
      rkpDiagFailed: "診断に失敗しました。",
      rkpDiagUnknown: "不明",
      rkpDiagNotSelected: "証明書が未選択",
      rkpDiagNoBootState: "記録なし",
      rkpDiagWritableYes: "書き込み可",
      rkpDiagWritableNo: "権限不足",
      rkpDiagWritableUnknown: "取得不可",
      rkpDiagSources: {
        builtin: "カーネル内蔵",
        lkm_loaded: "LKM 読み込み済み",
        unsupported: "非対応",
        unknown: "不明",
      },
      rkpDiagInterfaces: {
        available: "読み取り可",
        denied: "権限不足",
        missing: "未検出",
        invalid: "形式不明",
        unknown: "不明",
      },
      rkpDiagReasons: {
        builtin_config_and_interface: "カーネル設定に CONFIG_RKPVB=y があり、/proc/rkpvb/status を読み取れました。",
        builtin_config: "カーネル設定に CONFIG_RKPVB=y が確認できました。",
        builtin_interface_only: "/proc/rkpvb/status を読み取れ、rkpvb モジュールは未読み込みのためカーネル組み込みと判定しました。",
        lkm_loaded_and_interface: "実行中カーネルで rkpvb モジュールが読み込まれており、/proc/rkpvb/status を読み取れました。",
        lkm_loaded: "実行中カーネルで rkpvb モジュールが読み込まれています。",
        lkm_not_loaded: "カーネル設定はモジュール（CONFIG_RKPVB=m）ですが、今回の起動では未読み込みです。",
        config_disabled_and_no_module: "カーネル設定で無効、モジュール未読み込み、インターフェース未検出です。",
        source_conflict: "根拠が矛盾しています（内蔵設定とモジュール読み込みの両方を検出）。",
        source_unverified: "インターフェースは読み取れますが、内蔵／モジュールの根拠を確認できませんでした。",
        status_format_invalid: "/proc/rkpvb/status は読み取れましたが、形式を認識できませんでした。",
        status_read_denied: "/proc/rkpvb/status の読み取り権限が不足しています。",
        status_node_missing: "/proc/rkpvb は存在しますが status ノードがありません。",
        proc_dir_denied: "/proc/rkpvb へのアクセス権限が不足しています。",
        interface_missing: "今回の起動では rkpvb インターフェースが検出されていません。",
      },
      rkpDiagEvidenceConfig: "カーネル設定 (CONFIG_RKPVB)",
      rkpDiagEvidenceModules: "読み込み済みモジュール (/proc/modules)",
      rkpDiagEvidenceReason: "判定理由",
      rkpDiagEvidenceCounters: "ステータスカウンター",
      rkpDiagLoadLkm: (kmi) => (kmi ? `LKM を読み込み (${kmi})` : "LKM を読み込み"),
      rkpDiagReenableLkm: "自動読み込みを再有効化",
      rkpDiagLoadingLkm: "LKM を読み込み中...",
      rkpDiagUnloadLkm: "LKM をアンロード",
      rkpDiagUnloadingLkm: "アンロード中...",
      rkpDiagConfirmUnload: "rkpvb を今すぐ無効化し、次回再起動以降の自動読み込みを停止しますか？",
      rkpDiagLkmHintReady: "このカーネルには未内蔵です。同梱の LKM を読み込むと有効化できます（再起動後も自動読み込み）。",
      rkpDiagLkmHintMissing: (kmi) => `${kmi || "このカーネル"} 向けの rkpvb LKM は同梱されていません。`,
      rkpDiagLkmHintLoaded: "LKM は有効で、再起動時も自動で読み込まれます。",
      rkpDiagLkmHintDisabledReboot: "rkpvb は停止済みで自動読み込みもオフです。メモリから完全に外すには再起動してください。",
      rkpDiagSafeModeWarn: "セーフモード：前回の起動が LKM 読み込み後に完了しなかったため自動読み込みを一時停止しました。",
      rkpDiagLkmLoadedToast: "rkpvb LKM を読み込みました（自動読み込み有効）",
      rkpDiagLkmUnloadedToast: "rkpvb LKM をアンロードしました",
      rkpDiagLkmDisabledToast: "rkpvb を停止し、次回再起動の自動読み込みを無効にしました",
      rkpDiagAutoload: "起動時の自動読み込み",
      rkpDiagAutoloadOn: "有効",
      rkpDiagAutoloadOff: "無効",
      rkpDiagAutoloadSafe: "一時停止（セーフモード）",
      rkpDiagBadgeReady: "LKM 利用可",
      rkpDiagBadgeNotLoaded: "未読み込み",
      rkpDiagBadgePendingUnload: "再起動で解除",
      rkpDiagSwitchOnToast: "RKP ブート状態の green 化を有効にしました",
      rkpDiagSwitchOffToast: "RKP ブート状態の green 化を無効にしました",
      greenSheetTitle: "RKP ブート状態を green 化",
      greenSheetDesc: "このアプリを rkpvb の green ホワイトリストに含めます（keybox スコープとは独立）。切り替え後はアプリを再起動してください。",
      greenModeOctet: "Octet（標準）",
      greenModeDer: "DER（getEncoded）",
      greenModeHintOctet: "Octet: 拡張値の読み取りのみ書き換えます（Duck Detector / GRANT 検証に安全）。",
      greenModeHintDer: "DER: 証明書全体の DER と署名検証の一貫性を書き換えます（getEncoded() 参照アプリ向け）。",
      greenModeHintBrpLow: "DER モードにはハードウェアブレークポイント 5 スロット以上（brps >= 5）が必要です。",
      kvLabels: {
        stock_mfr: "純正メーカー",
        stock_attest: "純正 Attest 値",
        prop_mfr: "現在 ro.product.manufacturer",
        prop_attest: "現在 attest 用プロパティ",
        omk_mfr: "OMK [device].mfr",
        scope_mode: "スコープ判定モード",
        rules_count: "自動ルール数",
        custom_count: "個別カスタム数",
      },
    },
  };

  const DEFAULT_CONF = {
    sync_omk: "1",
    spoof_vendor: "0",
    green_vbstate: "1",
    debug: "0",
  };

  const DEFAULT_STRONGBOX = {
    omk: "0",
    omk_reason: "provider",
    present: "0",
    kind: "none",
    rkp_mfr: "",
    backup: "0",
  };

  const DEFAULT_STRONGBOX_OFF = {
    enabled: "0",
    state: "off",
    vintf: "",
    pm: "",
    sm: "",
    citadel: "",
    ks2: "",
    preload: "",
    reason: "",
    root_ok: "0",
    device_ok: "0",
    omk_ok: "0",
    conflict: "",
  };

  const PROVIDER_LABELS = {
    omk: "Oh My Keymint",
    tricky_store: "TrickyStore",
    teesim: "TEESimulator",
  };

  function initialLang() {
    try {
      const saved = localStorage.getItem("rkpScopeLang");
      if (STRINGS[saved]) return saved;
    } catch (_) {}
    return (navigator.language || "").toLowerCase().startsWith("ja") ? "ja" : "en";
  }

  const state = {
    lang: initialLang(),
    modDir: "/data/adb/modules/rkp_scope",
    tab: "apps",
    filter: "all",
    search: "",
    renderLimit: 80,
    loaded: false,
    loadFailed: false,
    multiSelect: false,
    mutating: false,
    keyboxInfoLoading: false,
    keyboxInfoErr: "",
    keyboxInfo: null,
    keyboxInfoSeq: 0,
    keyboxInfoPromise: null,
    revocationPending: false,
    revocationSeq: 0,
    revocation: null,
    rkpDiag: {
      loading: false,
      data: null,
      error: "",
      stale: false,
      seq: 0,
    },
    refreshPromise: null,
    queuedRefresh: null,
    packagesLoading: false,
    selectedPkgs: new Set(),
    pendingRestartPkgs: [],
    activePkg: null,
    snapshot: {
      modprop: {},
      runtime: {},
      conf: Object.assign({}, DEFAULT_CONF),
      keybox: { rkp_status: "none", live_rkp_mfr: "" },
      strongbox: Object.assign({}, DEFAULT_STRONGBOX),
      strongbox_off: Object.assign({}, DEFAULT_STRONGBOX_OFF),
      props: {},
      scopeMode: "none",
      omkMfr: "",
      scopeSet: new Set(),
      denySet: new Set(),
      gmsRules: new Set(),
      pixelRules: new Set(),
      fullSet: new Set(),
      stealthSet: new Set(),
      keepSet: new Set(),
      greenMap: new Map(),
      detectorsSet: new Set(DEFAULT_DETECTOR_PACKAGES),
      statusLog: "",
    },
    companionLog: null,
    companionLogSeq: 0,
    packages: [],
    cbSeq: 0,
  };

  const t = () => STRINGS[state.lang] || STRINGS.en;
  const appLabelCollator = new Intl.Collator();

  function shellQuote(val) {
    return `'${String(val).replace(/'/g, `'\\''`)}'`;
  }

  function execRoot(cmd, opts = {}) {
    return new Promise((resolve, reject) => {
      if (!window.ksu || typeof window.ksu.exec !== "function") {
        reject(new Error("window.ksu unavailable"));
        return;
      }
      const cbName = `__rkpScopeCb_${++state.cbSeq}`;
      if (opts.async && typeof window.ksu.spawn === "function") {
        const stdoutLines = [];
        const stderrLines = [];
        let exitCode = null;
        let errObj = null;
        let settled = false;
        let timer = null;
        const settle = () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          try {
            delete window[cbName];
          } catch (_) {
            window[cbName] = undefined;
          }
          if (Number(exitCode) === 0) {
            resolve(stdoutLines.join("\n"));
          } else {
            const out = stdoutLines.join("\n").trim();
            const errOut = stderrLines.join("\n").trim() || ((errObj && errObj.message) || "").trim();
            const err = new Error(errOut || out || `exit ${exitCode}`);
            err.code = Number(exitCode);
            err.stdout = out;
            err.stderr = errOut;
            reject(err);
          }
        };
        window[cbName] = {
          stdout: { emit: (ev, data) => { if (ev === "data") stdoutLines.push(data); } },
          stderr: { emit: (ev, data) => { if (ev === "data") stderrLines.push(data); } },
          emit: (ev, data) => {
            if (ev === "exit") {
              exitCode = data;
              if (Number(data) === 0) settle();
              else {
                clearTimeout(timer);
                timer = setTimeout(settle, 1000);
              }
            } else if (ev === "error") {
              errObj = data;
              if (exitCode === null) exitCode = Number(data && data.exitCode) || -1;
              settle();
            }
          },
        };
        timer = setTimeout(() => {
          if (exitCode === null) exitCode = -1;
          settle();
        }, 60000);
        try {
          window.ksu.spawn(cmd, "[]", "{}", cbName);
          return;
        } catch (_) {
          clearTimeout(timer);
          delete window[cbName];
        }
      }
      window[cbName] = (code, stdout, stderr) => {
        try {
          delete window[cbName];
        } catch (_) {
          window[cbName] = undefined;
        }
        if (Number(code) === 0) {
          resolve(stdout || "");
        } else {
          const out = (stdout || "").trim();
          const errOut = (stderr || "").trim();
          const err = new Error(errOut || out || `exit ${code}`);
          err.code = Number(code);
          err.stdout = out;
          err.stderr = errOut;
          reject(err);
        }
      };
      try {
        window.ksu.exec(cmd, "{}", cbName);
      } catch (err) {
        try {
          window.ksu.exec(cmd, cbName);
        } catch (err2) {
          delete window[cbName];
          reject(err2 || err);
        }
      }
    });
  }

  function nextFrame() {
    return new Promise((resolve) => {
      const later = () => setTimeout(resolve, 0);
      if (typeof requestAnimationFrame === "function") requestAnimationFrame(later);
      else later();
    });
  }

  function ctrlCmd(args) {
    const script = `${state.modDir}/webui_ctrl.sh`;
    const quoted = args.map(shellQuote).join(" ");
    return `RKP_MODDIR=${shellQuote(state.modDir)} sh ${shellQuote(script)} ${quoted}`;
  }

  function validateBatchPkgs(pkgs) {
    const valid = [];
    for (const raw of pkgs) {
      const p = String(raw || "").trim();
      if (!p || p.length > 192 || p.includes("..") || p.startsWith(".") || p.endsWith(".") ||
          !p.includes(".") || !/^[A-Za-z0-9._-]+$/.test(p)) {
        throw new Error(`Invalid package name: ${p}`);
      }
      valid.push(p);
    }
    return valid;
  }

  function batchCtrlCmd(mode, pkgs) {
    const valid = validateBatchPkgs(pkgs);
    const script = `${state.modDir}/webui_ctrl.sh`;
    return `RKP_MODDIR=${shellQuote(state.modDir)} sh ${shellQuote(script)} set-apps ${shellQuote(mode)} <<'__RKP_BATCH__'\n${valid.join("\n")}\n__RKP_BATCH__`;
  }

  function batchRestartCmd(pkgs) {
    const valid = validateBatchPkgs(pkgs);
    const script = `${state.modDir}/webui_ctrl.sh`;
    return `RKP_MODDIR=${shellQuote(state.modDir)} sh ${shellQuote(script)} restart-apps <<'__RKP_BATCH__'\n${valid.join("\n")}\n__RKP_BATCH__`;
  }

  function isRestartProtected(pkg) {
    return CRITICAL_SYSTEM.has(pkg) ||
      pkg.startsWith("com.google.android.gms.") ||
      ROOT_MANAGERS.has(pkg) ||
      WEBUI_HOSTS.has(pkg);
  }

  function showToast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.add("open");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => el.classList.remove("open"), 2600);
  }

  function parseSectionedText(raw) {
    const sections = {};
    let cur = "_";
    sections[cur] = [];
    for (const line of String(raw || "").split(/\r?\n/)) {
      const m = line.match(/^===([A-Z0-9_]+)===$/);
      if (m) {
        cur = m[1];
        if (!sections[cur]) sections[cur] = [];
      } else {
        sections[cur].push(line);
      }
    }
    return sections;
  }

  function parseKvLines(lines) {
    const map = {};
    for (const line of lines || []) {
      const idx = line.indexOf("=");
      if (idx > 0) {
        map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      }
    }
    return map;
  }

  function parseSnapshot(raw) {
    const sec = parseSectionedText(raw);
    const detectorsList = (sec.DETECTORS || []).map((s) => s.trim()).filter(Boolean);
    const snap = {
      modprop: parseKvLines(sec.MODPROP),
      runtime: parseKvLines(sec.STATE),
      conf: Object.assign({}, DEFAULT_CONF, parseKvLines(sec.CONF)),
      keybox: Object.assign({ rkp_status: "none", live_rkp_mfr: "" }, parseKvLines(sec.KEYBOX)),
      strongbox: Object.assign({}, DEFAULT_STRONGBOX, parseKvLines(sec.STRONGBOX)),
      strongbox_off: Object.assign({}, DEFAULT_STRONGBOX_OFF, parseKvLines(sec.STRONGBOX_OFF)),
      props: parseKvLines(sec.PROPS),
      scopeMode: "none",
      omkMfr: "",
      scopeSet: new Set(),
      denySet: new Set(),
      gmsRules: new Set(),
      pixelRules: new Set(),
      fullSet: new Set((sec.FULL || []).map((s) => s.trim()).filter(Boolean)),
      stealthSet: new Set((sec.STEALTH || []).map((s) => s.trim()).filter(Boolean)),
      keepSet: new Set((sec.KEEP || []).map((s) => s.trim()).filter(Boolean)),
      greenMap: (() => {
        const m = new Map();
        for (const raw of sec.GREEN || []) {
          const trimmed = raw.trim();
          if (!trimmed || trimmed.startsWith("#")) continue;
          const parts = trimmed.split(/\s+/);
          const p = parts[0];
          if (!p || m.has(p)) continue;
          m.set(p, parts[1] === "der" ? "der" : "octet");
        }
        return m;
      })(),
      detectorsSet: new Set(detectorsList.length > 0 ? detectorsList : DEFAULT_DETECTOR_PACKAGES),
      statusLog: (sec.STATUS_LOG || []).join("\n").trim(),
    };

    for (const line of sec.SCOPE || []) {
      const idx = line.indexOf("=");
      if (idx <= 0) continue;
      const k = line.slice(0, idx);
      const v = line.slice(idx + 1).trim();
      if (k === "scope_mode") snap.scopeMode = v;
      else if (k === "omk_mfr") snap.omkMfr = v;
      else if (k === "scope" && v) snap.scopeSet.add(v);
      else if (k === "deny" && v) snap.denySet.add(v);
    }

    for (const line of sec.RULES || []) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const parts = trimmed.split("|");
      if (parts.length < 3) continue;
      if (parts[1] === "gms") snap.gmsRules.add(parts[2]);
      else if (parts[1] === "pixel") snap.pixelRules.add(parts[2]);
    }
    state.snapshot = snap;
  }

  function isPkgInProviderScope(pkg) {
    const s = state.snapshot;
    if (s.scopeMode === "all") return true;
    if (s.denySet.has(pkg)) return false;
    if (s.scopeMode === "all_except_deny") return true;
    if (s.scopeMode === "list") return s.scopeSet.has(pkg);
    return false;
  }

  function colorFromPkg(pkg) {
    const palette = ["#2d6a4f", "#1d4ed8", "#7c3aed", "#0f766e", "#b45309", "#be123c", "#4338ca", "#0369a1"];
    let hash = 0;
    for (let i = 0; i < pkg.length; i++) hash = ((hash << 5) - hash + pkg.charCodeAt(i)) | 0;
    return palette[Math.abs(hash) % palette.length];
  }

  function createAppIcon(pkg, label) {
    const wrap = document.createElement("div");
    wrap.className = "app-icon-wrap";
    const letter = ((label || pkg || "?").trim().charAt(0) || "?").toUpperCase();

    const makeMono = () => {
      wrap.textContent = "";
      const div = document.createElement("div");
      div.className = "app-monogram";
      div.style.background = colorFromPkg(pkg);
      div.textContent = letter;
      wrap.appendChild(div);
    };

    if (window.ksu) {
      const img = document.createElement("img");
      img.loading = "lazy";
      img.alt = "";
      img.src = `ksu://icon/${encodeURIComponent(pkg)}`;
      img.onerror = makeMono;
      wrap.appendChild(img);
    } else {
      makeMono();
    }
    return wrap;
  }

  function readBridgePackages(bridge) {
    if (!bridge || typeof bridge.listPackages !== "function") return null;
    try {
      const names = JSON.parse(bridge.listPackages("all"));
      const infoMap = new Map();
      if (typeof bridge.getPackagesInfo === "function") {
        for (let i = 0; i < names.length; i += 100) {
          try {
            const chunk = names.slice(i, i + 100);
            const arr = JSON.parse(bridge.getPackagesInfo(JSON.stringify(chunk)));
            for (const item of arr) {
              if (item && item.packageName && !item.error) infoMap.set(item.packageName, item);
            }
          } catch (_) {}
        }
      }
      return Array.from(new Set(names)).map((pkg) => {
        const info = infoMap.get(pkg);
        const uidVal = info && info.uid != null && info.uid !== "" ? Number(info.uid) : null;
        return {
          packageName: pkg,
          appLabel: (info && info.appLabel) || pkg,
          isSystem: info ? Boolean(info.isSystem) : pkg.startsWith("com.android."),
          uid: Number.isFinite(uidVal) ? uidVal : null,
        };
      });
    } catch (_) {
      return null;
    }
  }

  function loadPackagesFromBridge() {
    const pm = typeof window.ksu.pm === "function" ? window.ksu.pm() : null;
    return readBridgePackages(pm) || readBridgePackages(window.ksu);
  }

  async function loadPackages() {
    if (!window.ksu) {
      return [
        { packageName: "com.midori.supermanager", appLabel: "MidoriSU", isSystem: false, uid: 10301 },
        { packageName: "com.google.android.gms", appLabel: "Google Play services", isSystem: true, uid: 10120 },
        { packageName: "com.google.android.apps.privacy.wildlife", appLabel: "VPN by Google", isSystem: true, uid: 10142 },
        { packageName: "com.google.android.GoogleCamera", appLabel: "Pixel Camera", isSystem: true, uid: 10150 },
        { packageName: "com.chunqiunativecheck", appLabel: "Chunqiu Native Check", isSystem: false, uid: 10310 },
        { packageName: "com.eltavine.duckdetector", appLabel: "Duck Detector", isSystem: false, uid: 10439 },
      ];
    }
    const bridged = loadPackagesFromBridge();
    if (bridged && bridged.length > 0) return bridged;

    const raw = await execRoot(ctrlCmd(["list-pkgs"]));
    const out = [];
    for (const ln of raw.split(/\r?\n/)) {
      if (!ln.trim()) continue;
      const [pkg, sysFlag, uidRaw, greenFlag] = ln.split("\t");
      const uidNum = uidRaw && /^\d+$/.test(uidRaw.trim()) ? Number(uidRaw.trim()) : null;
      if (pkg) {
        const trimmed = pkg.trim();
        out.push({
          packageName: trimmed,
          appLabel: trimmed,
          isSystem: sysFlag === "1",
          uid: uidNum,
          isGreen: greenFlag === "1",
        });
      }
    }
    return out;
  }

  function classifyApp(pkgObj) {
    const pkg = pkgObj.packageName;
    const s = state.snapshot;
    let customMode = "default";
    if (s.fullSet.has(pkg)) customMode = "full";
    else if (s.stealthSet.has(pkg)) customMode = "stealth";
    else if (s.keepSet.has(pkg)) customMode = "keep";

    const inScope = isPkgInProviderScope(pkg);
    const isPixel = s.pixelRules.has(pkg);
    const isGms = s.gmsRules.has(pkg);
    const isDetector = s.detectorsSet.has(pkg);
    const isGreen = s.greenMap.has(pkg) || Boolean(pkgObj.isGreen);
    const greenMode = s.greenMap.get(pkg) || "octet";
    const isLocked = LOCKED_PROCESSES.has(pkg);
    const isRootMgr = ROOT_MANAGERS.has(pkg);

    let priority = 3;
    if (customMode !== "default") priority = 0;
    else if (isRootMgr) priority = 1;
    else if (isDetector) priority = 1.5;
    else if (!pkgObj.isSystem) priority = 2;
    else if (isGms || isPixel) priority = 2.5;

    return { customMode, inScope, isPixel, isGms, isDetector, isGreen, greenMode, isLocked, isRootMgr, priority };
  }

  function renderHeaderAndHero() {
    const strings = t();
    const s = state.snapshot;
    const active = s.runtime.active === "1";
    const rkp = s.runtime.rkp_mfr || "";
    const stock = s.runtime.stock_mfr || "";
    const loading = Boolean(window.ksu) && !state.loaded;
    const loadText = state.loadFailed ? strings.loadFailed : strings.loadingState;
    const stateText = active ? strings.active : strings.inactive;

    document.getElementById("version-badge").textContent = s.modprop.version ? `v${s.modprop.version}` : "";
    document.getElementById("lang-btn").textContent = state.lang === "ja" ? "日本語" : "EN";
    document.getElementById("header-status-line").textContent = loading
      ? loadText
      : (window.ksu ? PROVIDER_LABELS[s.runtime.provider] || s.runtime.provider || "auto" : strings.mockNotice);

    const pill = document.getElementById("hero-state-pill");
    pill.textContent = loading ? "" : stateText;
    pill.className = `pill pill-state ${active ? "pill-ok" : "pill-muted"}`;

    document.getElementById("hero-headline").textContent = loading
      ? loadText
      : (active ? strings.heroHeadline(rkp, stock) : strings.heroInactive);
    document.getElementById("btn-hot-apply-top").textContent = strings.hotApply;

    const customTotal = s.fullSet.size + s.stealthSet.size + s.keepSet.size;

    const meta = document.getElementById("hero-meta");
    meta.textContent = "";
    if (loading) return;
    const tags = [
      ["OMK", s.omkMfr || "-"],
      ["GMS", s.gmsRules.size],
      ["Pixel", s.pixelRules.size],
      ["Custom", customTotal],
    ];
    for (const [label, value] of tags) {
      const span = document.createElement("span");
      span.className = "hero-tag";
      const val = document.createElement("strong");
      val.textContent = value;
      span.append(`${label} `, val);
      meta.appendChild(span);
    }
  }

  function renderFilterChips() {
    const strings = t();
    const counts = { all: 0, detector: 0, green: 0, scope: 0, custom: 0, user: 0, pixel: 0, system: 0 };
    for (const pkgObj of state.packages) {
      const info = classifyApp(pkgObj);
      counts.all++;
      if (info.isDetector) counts.detector++;
      if (info.isGreen) counts.green++;
      if (info.inScope) counts.scope++;
      if (info.customMode !== "default") counts.custom++;
      if (pkgObj.isSystem) counts.system++;
      else counts.user++;
      if (info.isPixel || info.isGms) counts.pixel++;
    }
    const labels = {
      all: strings.filterAll,
      detector: strings.filterDetector,
      green: strings.filterGreen,
      scope: strings.filterScope,
      custom: strings.filterCustom,
      user: strings.filterUser,
      pixel: strings.filterPixel,
      system: strings.filterSystem,
    };
    document.querySelectorAll(".filter-chip").forEach((btn) => {
      const f = btn.dataset.filter;
      btn.textContent = counts.all > 0 ? `${labels[f]} (${counts[f]})` : labels[f];
      btn.classList.toggle("active", state.filter === f);
      btn.setAttribute("aria-pressed", state.filter === f ? "true" : "false");
    });
  }

  function formatAndroidUidAlias(uid) {
    if (uid == null || !Number.isFinite(uid) || uid < 0) return "";
    const user = Math.floor(uid / 100000);
    const appId = uid % 100000;
    if (appId >= 10000 && appId <= 19999) {
      return `u${user}_a${appId - 10000}`;
    }
    if (appId >= 99000) {
      return `u${user}_i${appId - 99000}`;
    }
    return "";
  }

  function matchesSearchQuery(pkgObj, q) {
    if (!q) return true;
    if (pkgObj.appLabel.toLowerCase().includes(q)) return true;
    if (pkgObj.packageName.toLowerCase().includes(q)) return true;
    if (pkgObj.uid == null) return false;

    const uidStr = String(pkgObj.uid);
    if (uidStr.includes(q) || `uid ${uidStr}`.includes(q) || `uid:${uidStr}`.includes(q)) {
      return true;
    }
    const alias = formatAndroidUidAlias(pkgObj.uid);
    return Boolean(alias && /^u\d+_/.test(q) && alias.includes(q));
  }

  function getFilteredPackages() {
    const q = state.search.trim().toLowerCase();
    const list = [];
    for (const pkgObj of state.packages) {
      const info = classifyApp(pkgObj);
      if (state.filter === "detector" && !info.isDetector) continue;
      if (state.filter === "green" && !info.isGreen) continue;
      if (state.filter === "scope" && !info.inScope) continue;
      if (state.filter === "custom" && info.customMode === "default") continue;
      if (state.filter === "user" && pkgObj.isSystem) continue;
      if (state.filter === "pixel" && !info.isPixel && !info.isGms) continue;
      if (state.filter === "system" && !pkgObj.isSystem) continue;
      if (!matchesSearchQuery(pkgObj, q)) continue;
      list.push({ pkgObj, info });
    }
    list.sort((a, b) => {
      if (a.info.priority !== b.info.priority) return a.info.priority - b.info.priority;
      return appLabelCollator.compare(a.pkgObj.appLabel, b.pkgObj.appLabel);
    });
    return list;
  }

  function makeCheckIconSvg() {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "14");
    svg.setAttribute("height", "14");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "3");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    const poly = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
    poly.setAttribute("points", "20 6 9 17 4 12");
    svg.appendChild(poly);
    return svg;
  }

  function renderBatchRestartBanner() {
    const strings = t();
    const banner = document.getElementById("batch-restart-banner");
    const btn = document.getElementById("btn-batch-restart");
    btn.disabled = state.mutating;
    const count = state.pendingRestartPkgs.length;
    if (count === 0 || state.multiSelect) {
      banner.classList.add("hidden");
      return;
    }
    banner.classList.remove("hidden");
    document.getElementById("batch-restart-title").textContent = strings.batchRestartTitle(count);
    document.getElementById("batch-restart-desc").textContent = strings.batchRestartDesc;
    btn.textContent = strings.batchRestartBtn;
  }

  function renderBatchControls(filteredOpt) {
    const strings = t();
    if (state.tab !== "apps" && state.multiSelect) {
      state.multiSelect = false;
    }
    const inAppsMulti = state.multiSelect && state.tab === "apps";
    const batchBtn = document.getElementById("btn-batch-mode");
    batchBtn.textContent = inAppsMulti ? strings.batchDone : strings.batchMode;
    batchBtn.classList.toggle("active", inAppsMulti);
    batchBtn.disabled = state.mutating;

    document.getElementById("batch-bar").classList.toggle("hidden", !inAppsMulti);
    document.getElementById("batch-action-bar").classList.toggle("hidden", !inAppsMulti);
    document.querySelector(".bottom-nav").classList.toggle("hidden", inAppsMulti);
    renderBatchRestartBanner();

    if (!inAppsMulti) {
      document.getElementById("btn-batch-default").disabled = true;
      document.getElementById("btn-batch-stealth").disabled = true;
      document.getElementById("btn-batch-keep").disabled = true;
      document.getElementById("btn-select-all").disabled = true;
      document.getElementById("btn-invert-sel").disabled = true;
      document.getElementById("btn-clear-sel").disabled = true;
      return;
    }

    const filtered = filteredOpt || getFilteredPackages();
    let eligible = 0;
    for (const item of filtered) {
      if (!item.info.isLocked) eligible++;
    }
    document.getElementById("batch-count").textContent = strings.batchCount(state.selectedPkgs.size, eligible);
    document.getElementById("btn-select-all").textContent = strings.selectAll;
    document.getElementById("btn-invert-sel").textContent = strings.invertSelection;
    document.getElementById("btn-clear-sel").textContent = strings.clearSelection;

    const defaultBtn = document.getElementById("btn-batch-default");
    const stealthBtn = document.getElementById("btn-batch-stealth");
    const keepBtn = document.getElementById("btn-batch-keep");
    defaultBtn.textContent = strings.batchDefault;
    stealthBtn.textContent = strings.batchStealth;
    keepBtn.textContent = strings.batchKeep;

    const noneSelected = state.selectedPkgs.size === 0 || state.mutating;
    defaultBtn.disabled = noneSelected;
    stealthBtn.disabled = noneSelected;
    keepBtn.disabled = noneSelected;
    document.getElementById("btn-select-all").disabled = state.mutating || eligible === 0;
    document.getElementById("btn-invert-sel").disabled = state.mutating || eligible === 0;
    document.getElementById("btn-clear-sel").disabled = state.mutating || state.selectedPkgs.size === 0;
  }

  function updateSelectionVisuals() {
    const cards = document.querySelectorAll("#apps-list .app-card");
    for (const card of cards) {
      const pkg = card.dataset.pkg;
      const selected = Boolean(state.multiSelect && pkg && state.selectedPkgs.has(pkg));
      card.classList.toggle("is-selected", selected);
      if (state.multiSelect) {
        card.setAttribute("aria-pressed", selected ? "true" : "false");
        const box = card.querySelector(".app-check");
        if (box) {
          box.textContent = "";
          if (selected) box.appendChild(makeCheckIconSvg());
        }
      }
    }
  }

  // Brings the first result back under the pinned search row.
  function scrollToResults() {
    const row = document.querySelector(".apps-toolbar-row").getBoundingClientRect();
    const sticky = document.querySelector(".apps-sticky");
    const pinned = parseFloat(getComputedStyle(sticky).top) + sticky.offsetHeight;
    if (row.top < pinned) window.scrollBy(0, row.top - pinned);
  }

  // Reusing unchanged cards keeps icons from reloading after every action.
  const cardCache = new Map();

  function getAppCard(pkgObj, info) {
    const { stock_mfr: stock, rkp_mfr: rkp } = state.snapshot.runtime;
    const key = JSON.stringify([state.lang, state.multiSelect, stock, rkp, info]);
    const cached = cardCache.get(pkgObj.packageName);
    if (cached && cached.key === key && cached.pkgObj === pkgObj) return cached.card;
    const card = createAppCard(pkgObj, info, stock || "Stock", rkp || "RKP");
    cardCache.set(pkgObj.packageName, { key, pkgObj, card });
    return card;
  }

  function createAppCard(pkgObj, info, stock, rkp) {
    const strings = t();
    const card = document.createElement("button");
    card.type = "button";
    card.dataset.pkg = pkgObj.packageName;
    card.className = `app-card${info.customMode !== "default" ? " is-custom" : ""}`;
    if (state.multiSelect) {
      card.disabled = info.isLocked;
      card.onclick = () => {
        if (info.isLocked || state.mutating) return;
        if (state.selectedPkgs.has(pkgObj.packageName)) state.selectedPkgs.delete(pkgObj.packageName);
        else state.selectedPkgs.add(pkgObj.packageName);
        updateSelectionVisuals();
        renderBatchControls();
      };
    } else {
      card.onclick = () => openSheet(pkgObj);
    }

    card.appendChild(createAppIcon(pkgObj.packageName, pkgObj.appLabel));

    const body = document.createElement("div");
    body.className = "app-body";

    const title = document.createElement("div");
    title.className = "app-title";
    title.textContent = pkgObj.appLabel;

    const pkgLine = document.createElement("div");
    pkgLine.className = "app-pkg";
    pkgLine.textContent = pkgObj.uid != null ? `${pkgObj.packageName} · uid ${pkgObj.uid}` : pkgObj.packageName;

    const badges = document.createElement("div");
    badges.className = "app-badges";

    const addBadge = (text, cls) => {
      const b = document.createElement("span");
      b.className = `pill ${cls}`;
      b.textContent = text;
      badges.appendChild(b);
    };

    if (info.customMode === "full") addBadge(strings.badgeCustomFull(stock), "pill-ok");
    else if (info.customMode === "stealth") addBadge(strings.badgeCustomStealth(stock), "pill-ok");
    else if (info.customMode === "keep") addBadge(strings.badgeCustomKeep(rkp), "pill-ok");
    else if (info.isLocked) addBadge(strings.badgeLocked, "pill-muted");
    else if (info.isGms) addBadge(strings.badgeGms(stock), "pill-muted");
    else if (info.isPixel) {
      addBadge(info.inScope ? strings.badgePixelRkp(stock) : strings.badgePixelSys(stock), "pill-muted");
    } else if (info.isDetector) {
      addBadge(strings.badgeDetector(rkp), "pill-caution");
    } else if (pkgObj.packageName === "com.android.vending" && info.inScope) {
      addBadge(strings.badgeKeepAuto(rkp), "pill-muted");
    } else {
      addBadge(strings.badgeAutoStock(stock), "pill-muted");
    }

    if (info.inScope) addBadge(strings.badgeInScope, "pill-tonal");
    if (info.isGreen) addBadge(info.greenMode === "der" ? strings.badgeGreenDer : strings.badgeGreen, "pill-ok");

    body.append(title, pkgLine, badges);
    card.appendChild(body);
    if (state.multiSelect) {
      const chk = document.createElement("span");
      chk.className = "app-check";
      chk.setAttribute("aria-hidden", "true");
      card.appendChild(chk);
    }
    return card;
  }

  function renderAppsList() {
    const strings = t();
    const container = document.getElementById("apps-list");
    const moreBtn = document.getElementById("load-more-btn");

    if (state.packagesLoading && state.packages.length === 0) {
      document.getElementById("apps-summary").textContent = strings.loadingApps;
      renderBatchControls([]);
      container.textContent = "";
      for (let i = 0; i < 6; i++) {
        const placeholder = document.createElement("div");
        placeholder.className = "app-card app-skeleton";
        placeholder.setAttribute("aria-hidden", "true");
        container.appendChild(placeholder);
      }
      moreBtn.classList.add("hidden");
      return;
    }

    const filtered = getFilteredPackages();
    const visible = filtered.slice(0, state.renderLimit);

    document.getElementById("apps-summary").textContent = state.multiSelect
      ? strings.appsCountBatch(visible.length, filtered.length)
      : strings.appsCount(visible.length, filtered.length);
    renderBatchControls(filtered);

    if (filtered.length === 0) {
      container.textContent = "";
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const p = document.createElement("p");
      p.textContent = strings.emptyApps;
      empty.appendChild(p);
      if (state.filter !== "all" || state.search.trim()) {
        const resetBtn = document.createElement("button");
        resetBtn.type = "button";
        resetBtn.className = "btn-tonal-sm";
        resetBtn.textContent = strings.resetFilter;
        resetBtn.onclick = () => {
          state.filter = "all";
          state.search = "";
          state.renderLimit = 80;
          const searchInput = document.getElementById("app-search");
          searchInput.value = "";
          document.getElementById("clear-search").classList.add("hidden");
          renderFilterChips();
          renderAppsList();
        };
        empty.appendChild(resetBtn);
      }
      container.appendChild(empty);
      moreBtn.classList.add("hidden");
      return;
    }

    container.replaceChildren(...visible.map(({ pkgObj, info }) => getAppCard(pkgObj, info)));
    if (state.multiSelect) updateSelectionVisuals();

    moreBtn.textContent = strings.showMore;
    moreBtn.classList.toggle("hidden", visible.length >= filtered.length);
  }

  function fillKvGrid(elId, items) {
    const grid = document.getElementById(elId);
    grid.textContent = "";
    for (const [k, v] of items) {
      const cell = document.createElement("div");
      cell.className = "kv-item";
      const keyEl = document.createElement("div");
      keyEl.className = "kv-key";
      keyEl.textContent = k;
      const valEl = document.createElement("div");
      valEl.className = "kv-val";
      valEl.textContent = v || "-";
      cell.append(keyEl, valEl);
      grid.appendChild(cell);
    }
  }

  function renderOverview() {
    const strings = t();
    const s = state.snapshot;
    document.getElementById("ov-identity-title").textContent = strings.ovIdentityTitle;
    document.getElementById("ov-scope-title").textContent = strings.ovScopeTitle;
    document.getElementById("ov-scope-desc").textContent = strings.ovScopeDesc;
    document.getElementById("ov-actions-title").textContent = strings.ovActionsTitle;
    document.getElementById("ov-actions-desc").textContent = strings.ovActionsDesc;
    document.getElementById("btn-hot-apply").textContent = strings.hotApply;
    document.getElementById("btn-scan-apps").textContent = strings.scanApps;

    fillKvGrid("ov-identity-grid", [
      [strings.kvLabels.stock_mfr, s.runtime.stock_mfr || "-"],
      [strings.kvLabels.stock_attest, s.runtime.stock_attest_mfr || "-"],
      [strings.kvLabels.prop_mfr, s.props["ro.product.manufacturer"] || "-"],
      [strings.kvLabels.prop_attest, s.props["ro.product.manufacturer_for_attestation"] || "-"],
    ]);

    fillKvGrid("ov-scope-grid", [
      [strings.kvLabels.omk_mfr, s.omkMfr || "-"],
      [strings.kvLabels.scope_mode, s.scopeMode],
      [strings.kvLabels.rules_count, String(s.gmsRules.size + s.pixelRules.size)],
      [strings.kvLabels.custom_count, strings.customCounts(s.stealthSet.size, s.keepSet.size, s.fullSet.size)],
    ]);
  }

  function updateConfDirtyState() {
    const strings = t();
    const inputs = document.querySelectorAll("#cfg-list input[data-conf-key]");
    const dirty = Array.from(inputs).some((el) => el.checked !== el.defaultChecked);
    const bar = document.getElementById("conf-dirty-bar");
    bar.textContent = strings.confDirtyNote;
    bar.classList.toggle("hidden", !dirty);
    document.getElementById("btn-save-conf").classList.toggle("hidden", !dirty);
  }

  function syncMutatingState() {
    const busy = state.mutating;
    const sb = state.snapshot.strongbox;
    const hasRevTarget = Boolean(state.snapshot.runtime.keybox_path) ||
      (sb.omk === "1" && sb.present === "1");
    document.getElementById("refresh-btn").disabled = busy;
    document.getElementById("btn-hot-apply-top").disabled = busy;
    document.getElementById("btn-hot-apply").disabled = busy;
    document.getElementById("btn-hot-apply-kb").disabled = busy;
    document.getElementById("btn-scan-apps").disabled = busy;
    document.getElementById("btn-save-conf").disabled = busy;
    const dbgToggle = document.getElementById("log-debug-toggle");
    dbgToggle.disabled = busy;
    if (!busy) {
      const dbg = state.snapshot.conf.debug === "1";
      dbgToggle.defaultChecked = dbg;
      dbgToggle.checked = dbg;
    }
    document.getElementById("btn-reset-conf").disabled = busy;
    document.getElementById("btn-reset-lists").disabled = busy;
    document.querySelectorAll("#cfg-list input[data-conf-key]").forEach((el) => {
      el.disabled = busy;
    });
    const sbOff = state.snapshot.strongbox_off;
    const sbEnabled = sbOff.enabled === "1";
    const sbApplied = sbOff.state === "active" || (sbOff.state === "partial" && sbOff.preload === "ACTIVE");
    const sbToggle = document.getElementById("sb-off-toggle");
    sbToggle.disabled = busy || (!sbEnabled && (sbOff.root_ok !== "1" || sbOff.device_ok !== "1" || sbOff.omk_ok !== "1" || Boolean(sbOff.conflict)));
    if (!busy) {
      sbToggle.defaultChecked = sbEnabled;
      sbToggle.checked = sbEnabled;
    }
    document.getElementById("btn-sb-generate").disabled = busy || sbApplied;
    document.getElementById("btn-sb-remove").disabled = busy || sbApplied || sb.present !== "1";
    document.getElementById("btn-sb-restore").disabled = busy || sbApplied || sb.backup !== "1";
    document.getElementById("btn-check-revocation").disabled = busy || !hasRevTarget;
    document.getElementById("btn-clear-log").disabled = busy;
    const activePkg = state.activePkg;
    const activeLocked = Boolean(activePkg && LOCKED_PROCESSES.has(activePkg.packageName));
    const activeRestartHidden = !activePkg || isRestartProtected(activePkg.packageName);
    document.querySelectorAll("#sheet-options .mode-opt").forEach((btn) => {
      btn.disabled = busy || (activeLocked && btn.dataset.mode !== "default");
    });
    const sheetGreenToggle = document.getElementById("sheet-green-toggle");
    if (sheetGreenToggle) {
      sheetGreenToggle.disabled = busy || !activePkg;
    }
    const brps = state.rkpDiag.data?.counters?.brps;
    const derBlocked = typeof brps === "number" && brps > 0 && brps < 5;
    const sheetGreenOctet = document.getElementById("sheet-green-mode-octet");
    const sheetGreenDer = document.getElementById("sheet-green-mode-der");
    if (sheetGreenOctet) sheetGreenOctet.disabled = busy || !activePkg;
    if (sheetGreenDer) sheetGreenDer.disabled = busy || !activePkg || derBlocked || state.rkpDiag.loading;
    document.getElementById("sheet-restart-btn").disabled = busy || activeRestartHidden;
    renderRkpDiagCard();
    renderBatchControls();
  }

  function formatEpochDate(sec) {
    if (sec == null || sec === "") return "-";
    const n = Number(sec);
    if (!Number.isFinite(n) || n <= 0) return "-";
    const d = new Date(n * 1000);
    return Number.isFinite(d.getTime()) ? d.toISOString().slice(0, 10) : "-";
  }

  function formatRelativeTime(fetchedSec, strings) {
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - Number(fetchedSec || 0));
    if (diff < 60) return strings.kbJustNow;
    if (diff < 3600) return strings.kbMinutesAgo(Math.floor(diff / 60));
    if (diff < 86400) return strings.kbHoursAgo(Math.floor(diff / 3600));
    return strings.kbDaysAgo(Math.floor(diff / 86400));
  }

  function formatProvisioningValue(val, maxLen) {
    const raw = typeof val === "string" ? val : JSON.stringify(val);
    if (raw.length <= maxLen) return { text: raw, full: null };
    return { text: raw.slice(0, maxLen) + "\u2026", full: raw };
  }

  function formatPatchLevel(val) {
    const s = String(val);
    if (/^\d{8}$/.test(s)) {
      return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}`;
    }
    return s;
  }

  function buildProvisioningBlock(prov, strings) {
    if (!prov || typeof prov !== "object" || Array.isArray(prov)) return null;
    const keys = Object.keys(prov).sort((a, b) => Number(a) - Number(b));
    if (keys.length === 0) return null;

    const wrap = document.createElement("div");
    wrap.className = "kb-prov-block";
    const title = document.createElement("div");
    title.className = "kb-prov-title";
    title.textContent = strings.kbProvTitle;
    wrap.appendChild(title);

    for (const k of keys) {
      const v = prov[k];
      const line = document.createElement("div");
      line.className = "kb-cert-line";

      if (k === "1") {
        line.textContent = `${strings.kbProvCertsIssued}: ${v}`;
      } else if (k === "3") {
        line.textContent = `${strings.kbProvManufacturer}: ${v}`;
      } else if (k === "5") {
        const label = document.createElement("span");
        label.textContent = `${strings.kbProvBuildApproval}: `;
        line.appendChild(label);
        if (v && typeof v === "object" && !Array.isArray(v)) {
          const subKeys = Object.keys(v).sort((a, b) => Number(a) - Number(b));
          subKeys.forEach((sk, i) => {
            if (i > 0) line.appendChild(document.createTextNode(", "));
            const sv = v[sk];
            if (sk === "1") {
              const statusStr = String(sv);
              const badge = document.createElement("span");
              badge.textContent = statusStr;
              if (statusStr !== "APPROVED") {
                badge.className = "pill pill-caution";
              }
              line.appendChild(badge);
            } else {
              const fmt = formatProvisioningValue(sv, 16);
              const part = document.createElement("span");
              part.textContent = `${sk}: ${fmt.text}`;
              if (fmt.full !== null) part.title = fmt.full;
              line.appendChild(part);
            }
          });
        } else {
          const fmt = formatProvisioningValue(v, 16);
          const span = document.createElement("span");
          span.textContent = fmt.text;
          if (fmt.full !== null) span.title = fmt.full;
          line.appendChild(span);
        }
      } else if (k === "7") {
        line.textContent = `${strings.kbProvPatchLevel}: ${formatPatchLevel(v)}`;
      } else if (k === "8") {
        const stateStr = String(v);
        const label = document.createElement("span");
        label.textContent = `${strings.kbProvBootState}: `;
        const valSpan = document.createElement("span");
        valSpan.textContent = stateStr;
        if (stateStr !== "green") {
          valSpan.className = "pill pill-caution";
        }
        line.append(label, valSpan);
        wrap.appendChild(line);
        if (stateStr !== "green") {
          const warn = document.createElement("div");
          warn.className = "kb-prov-warn pill-caution";
          warn.textContent = strings.kbProvBootWarn;
          wrap.appendChild(warn);
        }
        continue;
      } else {
        const fmt = formatProvisioningValue(v, 16);
        line.textContent = `${strings.kbProvUnknownKey(k)}: ${fmt.text}`;
        if (fmt.full !== null) line.title = fmt.full;
      }
      wrap.appendChild(line);
    }
    return wrap;
  }

  function renderKeyboxTab() {
    const strings = t();
    const s = state.snapshot;
    const provSlug = s.runtime.provider || "";
    const provLabel = PROVIDER_LABELS[provSlug] || provSlug || "-";
    const kbPath = s.runtime.keybox_path || "-";
    const appliedRkp = s.runtime.rkp_mfr || "";
    const liveRkp = s.keybox.live_rkp_mfr || "";
    const displayRkp = appliedRkp || liveRkp;
    let rkpText = "-";
    if (displayRkp) rkpText = displayRkp;
    else if (s.keybox.rkp_status === "unknown") rkpText = strings.kbRkpUnknown;
    else if (s.keybox.rkp_status === "non_rkp") rkpText = strings.kbNotRkp;

    document.getElementById("kb-active-title").textContent = strings.kbActiveTitle;
    fillKvGrid("kb-active-grid", [
      [strings.kbProviderLabel, provLabel],
      [strings.kbRkpMfrLabel, rkpText],
      [strings.kbPathLabel, kbPath],
    ]);

    const liveMismatch = Boolean(liveRkp) && liveRkp !== appliedRkp;
    const liveWarnEl = document.getElementById("kb-live-warn");
    liveWarnEl.classList.toggle("hidden", !liveMismatch);
    document.getElementById("kb-live-warn-text").textContent = liveMismatch
      ? strings.kbLiveMismatch(liveRkp, appliedRkp)
      : "";
    document.getElementById("btn-hot-apply-kb").textContent = strings.hotApply;

    const revBtn = document.getElementById("btn-check-revocation");
    revBtn.textContent = strings.kbCheckRevBtn;

    const revBox = document.getElementById("kb-revocation-box");
    const revStatusEl = document.getElementById("kb-revocation-status");
    const revUnsupportedEl = document.getElementById("kb-revocation-unsupported");
    const revMatchesEl = document.getElementById("kb-revocation-matches");
    const revErrorsEl = document.getElementById("kb-revocation-errors");
    revUnsupportedEl.textContent = "";
    revUnsupportedEl.classList.add("hidden");
    revMatchesEl.textContent = "";
    revMatchesEl.classList.add("hidden");
    revErrorsEl.textContent = "";
    revErrorsEl.classList.add("hidden");
    revBox.className = "kb-rev-box hidden";

    const renderFileErrors = (errors) => {
      if (!Array.isArray(errors) || errors.length === 0) return false;
      revErrorsEl.classList.remove("hidden");
      for (const entry of errors) {
        const line = document.createElement("div");
        const path = entry && entry.path ? String(entry.path) : "";
        const msg = entry && entry.error ? String(entry.error) : strings.kbRevUnknownError;
        line.textContent = path ? `${path}: ${msg}` : msg;
        revErrorsEl.appendChild(line);
      }
      return true;
    };

    if (state.revocationPending) {
      revBox.className = "kb-rev-box";
      revStatusEl.textContent = strings.kbCheckingRev;
    } else if (state.revocation) {
      if (state.revocation.state === "error") {
        revBox.className = "kb-rev-box kb-rev-danger";
        revStatusEl.textContent = strings.kbRevFailed(state.revocation.error);
        renderFileErrors(state.revocation.errors);
      } else if (state.revocation.data && state.revocation.data.ok === true) {
        const rev = state.revocation.data;
        const rel = Number(rev.fetched) > 0 ? formatRelativeTime(rev.fetched, strings) : "";
        const matches = Array.isArray(rev.matches) ? rev.matches : [];
        const errors = Array.isArray(rev.errors) ? rev.errors : [];
        const checked = Number(rev.checked || 0);
        const skippedLocal = Number(rev.skipped_local || 0);
        const unsupported = Number(rev.unsupported || 0);

        if (unsupported > 0) {
          revUnsupportedEl.textContent = strings.kbRevUnsupported(unsupported);
          revUnsupportedEl.classList.remove("hidden");
        }
        const hasErrors = renderFileErrors(errors);

        if (matches.length > 0) {
          revBox.className = "kb-rev-box kb-rev-danger";
          revStatusEl.textContent = strings.kbRevRevokedTitle(rel, matches.length);
          revMatchesEl.classList.remove("hidden");
          for (const m of matches) {
            const line = document.createElement("div");
            const reason = m.reason ? ` (${m.reason})` : "";
            const pathPart = m.path ? ` - ${m.path}` : "";
            line.textContent = `${m.status || "REVOKED"}: ${m.serial || "-"}${reason}${pathPart}`;
            revMatchesEl.appendChild(line);
          }
        } else if (checked === 0 && unsupported === 0 && !hasErrors && skippedLocal > 0) {
          revBox.className = "kb-rev-box";
          revStatusEl.textContent = strings.kbRevOnlyLocal;
        } else if (checked === 0) {
          revBox.className = "kb-rev-box kb-rev-warn";
          revStatusEl.textContent = strings.kbRevNoCheckable(skippedLocal);
        } else {
          revBox.className = (unsupported > 0 || hasErrors) ? "kb-rev-box kb-rev-warn" : "kb-rev-box kb-rev-ok";
          revStatusEl.textContent = strings.kbRevNoMatch(rel, checked, skippedLocal);
        }
      } else {
        revBox.className = "kb-rev-box kb-rev-danger";
        revStatusEl.textContent = strings.kbRevFailed(
          (state.revocation.data && state.revocation.data.error) || state.revocation.error || strings.kbRevUnknownError
        );
        renderFileErrors(state.revocation.data && state.revocation.data.errors);
      }
    }

    document.getElementById("kb-certs-title").textContent = strings.kbCertsTitle;
    const errEl = document.getElementById("kb-certs-error");
    const listEl = document.getElementById("kb-certs-list");
    listEl.textContent = "";
    errEl.classList.toggle("hidden", !state.keyboxInfoErr);
    if (state.keyboxInfoErr) {
      errEl.textContent = strings.kbCertsErrPrefix(state.keyboxInfoErr);
    }

    if (state.keyboxInfoLoading && !state.keyboxInfo && !state.keyboxInfoErr) {
      const p = document.createElement("p");
      p.className = "card-desc";
      p.textContent = strings.kbCertsLoading;
      listEl.appendChild(p);
    } else {
      const files = (!state.keyboxInfoErr && state.keyboxInfo && Array.isArray(state.keyboxInfo.files))
        ? state.keyboxInfo.files
        : [];
      if (files.length === 0 && !state.keyboxInfoErr) {
        const p = document.createElement("p");
        p.className = "card-desc";
        p.textContent = strings.kbCertsEmpty;
        listEl.appendChild(p);
      } else {
        const nowSec = Math.floor(Date.now() / 1000);
        for (const f of files) {
          if (!f || typeof f !== "object" || Array.isArray(f)) continue;
          const block = document.createElement("div");
          block.className = "kb-file-block";
          const head = document.createElement("div");
          head.className = "kb-file-head";
          head.textContent = f.path || "-";
          block.appendChild(head);

          if (!f.ok) {
            const warn = document.createElement("div");
            warn.className = "warn-box";
            warn.textContent = f.error || strings.kbInspectFileFailed;
            block.appendChild(warn);
            listEl.appendChild(block);
            continue;
          }

          const kbBlocks = (Array.isArray(f.keyboxes) && f.keyboxes.length > 0)
            ? f.keyboxes
            : [{ device_id: f.device_id, keys: f.keys }];

          for (const kb of kbBlocks) {
            if (!kb || typeof kb !== "object" || Array.isArray(kb)) continue;
            const kbEl = document.createElement("div");
            kbEl.className = "kb-keybox-block";
            const kbHead = document.createElement("div");
            kbHead.className = "kb-keybox-head";
            kbHead.textContent = strings.kbDeviceId(kb.device_id);
            kbEl.appendChild(kbHead);

            const keys = Array.isArray(kb.keys) ? kb.keys : [];
            if (keys.length === 0) {
              const p = document.createElement("p");
              p.className = "card-desc";
              p.textContent = strings.kbNoKeysFound;
              kbEl.appendChild(p);
              block.appendChild(kbEl);
              continue;
            }

            for (const key of keys) {
              const card = document.createElement("div");
              card.className = "kb-key-card";

              const khead = document.createElement("div");
              khead.className = "kb-key-head";
              const algStrong = document.createElement("strong");
              algStrong.textContent = String(key.alg || "").toUpperCase();

              const badges = document.createElement("div");
              badges.className = "kb-key-badges";

              const dateStr = formatEpochDate(key.chain_not_after);
              const hasNotAfter = dateStr !== "-";
              const notAfter = hasNotAfter ? Number(key.chain_not_after) : NaN;
              const hasNotBefore = formatEpochDate(key.chain_not_before) !== "-";
              const notBefore = hasNotBefore ? Number(key.chain_not_before) : NaN;

              const expPill = document.createElement("span");
              if (!hasNotAfter) {
                expPill.className = "pill pill-muted";
                expPill.textContent = "-";
              } else {
                const daysLeft = Math.floor((notAfter - nowSec) / 86400);
                if (notAfter <= nowSec) {
                  expPill.className = "pill pill-warn";
                  expPill.textContent = strings.kbExpired(dateStr);
                } else if (daysLeft <= 3) {
                  expPill.className = "pill pill-warn";
                  expPill.textContent = strings.kbDaysLeft(dateStr, daysLeft);
                } else if (daysLeft <= 7) {
                  expPill.className = "pill pill-caution";
                  expPill.textContent = strings.kbDaysLeft(dateStr, daysLeft);
                } else {
                  expPill.className = "pill pill-ok";
                  expPill.textContent = strings.kbDaysLeft(dateStr, daysLeft);
                }
              }
              badges.appendChild(expPill);

              if (hasNotBefore && notBefore > nowSec) {
                const nyv = document.createElement("span");
                nyv.className = "pill pill-caution";
                nyv.textContent = strings.kbNotYetValid;
                badges.appendChild(nyv);
              }
              khead.append(algStrong, badges);
              card.appendChild(khead);

              const certs = Array.isArray(key.certs) ? key.certs : [];
              const leaf = certs[0] || {};
              const meta = document.createElement("div");
              meta.className = "kb-key-meta";

              const subjLine = document.createElement("div");
              subjLine.textContent = `${strings.kbLeafSubject}: ${leaf.subject || "-"}`;
              meta.appendChild(subjLine);
              const provCert = certs.find((c) => c && c.provisioning && typeof c.provisioning === "object" && !Array.isArray(c.provisioning));
              const provEl = provCert ? buildProvisioningBlock(provCert.provisioning, strings) : null;
              if (provEl) meta.appendChild(provEl);
              const serLine = document.createElement("div");
              serLine.className = "kb-key-mono";
              serLine.textContent = `${strings.kbSerial}: ${leaf.serial || "-"}`;
              const expLine = document.createElement("div");
              expLine.className = "kb-key-mono";
              expLine.textContent = `${strings.kbChainExpiry}: ${dateStr}`;
              meta.append(serLine, expLine);
              card.appendChild(meta);

              if (certs.length > 0) {
                const details = document.createElement("details");
                details.className = "kb-chain-details";
                const summary = document.createElement("summary");
                summary.textContent = strings.kbChainSummary(certs.length);
                details.appendChild(summary);

                const chainList = document.createElement("div");
                chainList.className = "kb-chain-list";
                certs.forEach((c, idx) => {
                  const item = document.createElement("div");
                  item.className = "kb-cert-item";
                  const subEl = document.createElement("div");
                  subEl.className = "kb-cert-sub";
                  subEl.textContent = `[${idx}] ${c.subject || "-"}`;
                  const issEl = document.createElement("div");
                  issEl.className = "kb-cert-line";
                  issEl.textContent = `${strings.kbCertIssuer}: ${c.issuer || "-"}`;
                  const cSerEl = document.createElement("div");
                  cSerEl.className = "kb-cert-line";
                  cSerEl.textContent = `${strings.kbSerial}: ${c.serial || "-"}`;
                  const valEl = document.createElement("div");
                  valEl.className = "kb-cert-line";
                  valEl.textContent = `${strings.kbCertValid}: ${formatEpochDate(c.not_before)} → ${formatEpochDate(c.not_after)}`;
                  item.append(subEl, issEl, cSerEl, valEl);
                  chainList.appendChild(item);
                });
                details.appendChild(chainList);
                card.appendChild(details);
              }

              kbEl.appendChild(card);
            }
            block.appendChild(kbEl);
          }
          listEl.appendChild(block);
        }
      }
    }

    renderStrongBoxCard();
  }

  function renderStrongBoxCard() {
    const strings = t();
    const s = state.snapshot;
    const sb = s.strongbox;
    const visible = sb.omk === "1";

    document.getElementById("sb-title").textContent = strings.sbTitle;
    document.getElementById("sb-card-desc").textContent = strings.sbCardDesc;
    const off = s.strongbox_off;
    const enabled = off.enabled === "1";
    const applied = off.state === "active" || (off.state === "partial" && off.preload === "ACTIVE");
    let gate = off.conflict;
    if (gate !== "module") {
      if (off.root_ok !== "1") gate = "root";
      else if (off.device_ok !== "1") gate = "device";
      else if (off.omk_ok !== "1") gate = "omk";
    }
    document.getElementById("sb-off-title").textContent = strings.sbOffTitle;
    document.getElementById("sb-off-desc").textContent = strings.sbOffDesc;
    document.getElementById("sb-off-row").classList.toggle("sb-dimmed", !enabled && Boolean(gate));
    document.getElementById("sb-off-status").textContent =
      `${strings.sbOffStatus[off.state]} · VINTF=${off.vintf || "-"}, PM=${off.pm || "-"}, SM=${off.sm || "-"}, hal=${off.citadel || "-"}, keystore2=${off.ks2 || "-"}, preload=${off.preload || "-"}`;
    const gateNote = document.getElementById("sb-off-gating");
    const reason = ["unsupported", "conflict", "failed"].includes(off.state) ? off.reason || gate : gate;
    gateNote.textContent = strings.sbOffGating[off.state === "failed" && reason === "wrapper" ? "wrapperFailed" : reason] || "";
    gateNote.classList.toggle("hidden", !reason);
    const rebootNote = document.getElementById("sb-off-reboot");
    const restore = (!enabled && ["active", "partial", "pending"].includes(off.state)) ||
      (off.state === "failed" && ["mount", "db", "wrapper", "citadel", "hal", "keystore2"].includes(off.reason));
    const apply = enabled && !applied && !gate && off.state !== "pending";
    rebootNote.textContent = restore ? strings.sbOffRestoreReboot : strings.sbOffReboot;
    rebootNote.classList.toggle("hidden", !restore && !apply);
    const autoNote = document.getElementById("sb-off-auto");
    autoNote.textContent = strings.sbOffAuto;
    autoNote.classList.toggle("hidden", off.state !== "auto_off");
    const unusedNote = document.getElementById("sb-keybox-unused");
    unusedNote.textContent = strings.sbKeyboxUnused;
    unusedNote.classList.toggle("hidden", !applied);
    document.getElementById("sb-keybox").classList.toggle("sb-dimmed", applied);
    document.getElementById("sb-keybox-title").textContent = strings.sbKeyboxTitle;
    document.getElementById("sb-desc").textContent = strings.sbDesc;
    document.getElementById("sb-kind-pill").classList.toggle("hidden", !visible);
    document.getElementById("sb-gating-note").classList.toggle("hidden", visible);
    document.getElementById("sb-content").classList.toggle("hidden", !visible);
    syncMutatingState();

    if (!visible) {
      let msg = strings.sbGatingDefault;
      if (sb.omk_reason === "module") msg = strings.sbGatingModule;
      else if (sb.omk_reason === "dir") msg = strings.sbGatingDir;
      document.getElementById("sb-gating-note").textContent = msg;
      return;
    }

    document.getElementById("sb-status-label").textContent = strings.sbStatusLabel;

    let statusText = strings.sbStatusNone;
    let pillText = strings.sbPillNone;
    let pillCls = "pill-muted";
    if (sb.kind === "local") {
      statusText = strings.sbStatusLocal;
      pillText = strings.sbPillLocal;
      pillCls = "pill-ok";
    } else if (sb.kind === "rkp") {
      statusText = strings.sbStatusRkp(sb.rkp_mfr || "-");
      pillText = strings.sbPillRkp;
      pillCls = "pill-tonal";
    } else if (sb.kind === "custom") {
      statusText = strings.sbStatusCustom;
      pillText = strings.sbPillCustom;
      pillCls = "pill-tonal";
    }
    document.getElementById("sb-status-text").textContent = statusText;
    const pillEl = document.getElementById("sb-kind-pill");
    pillEl.textContent = pillText;
    pillEl.className = `pill ${pillCls}`;

    const mfrMismatch = sb.kind === "rkp" && Boolean(sb.rkp_mfr) && Boolean(s.runtime.rkp_mfr) && sb.rkp_mfr !== s.runtime.rkp_mfr;
    const warnEl = document.getElementById("sb-mfr-warn");
    warnEl.textContent = strings.sbMfrWarn;
    warnEl.classList.toggle("hidden", !mfrMismatch);

    document.getElementById("btn-sb-generate").textContent = strings.sbGenerateBtn;
    document.getElementById("btn-sb-remove").textContent = strings.sbRemoveBtn;
    const restoreBtn = document.getElementById("btn-sb-restore");
    restoreBtn.textContent = strings.sbRestoreBtn;
    restoreBtn.classList.toggle("hidden", sb.backup !== "1");
  }

  function renderSettingsAndLogs(companionText) {
    const strings = t();
    const s = state.snapshot;

    const customTotal = s.fullSet.size + s.stealthSet.size + s.keepSet.size;
    document.getElementById("cfg-title").textContent = strings.cfgTitle;
    document.getElementById("cfg-desc").textContent = strings.cfgDesc;
    document.getElementById("btn-save-conf").textContent = strings.saveConf;
    document.getElementById("btn-reset-conf").textContent = strings.resetConf;
    const resetListsBtn = document.getElementById("btn-reset-lists");
    resetListsBtn.textContent = strings.resetLists(customTotal);
    resetListsBtn.classList.toggle("hidden", customTotal === 0);
    document.getElementById("log-title").textContent = strings.logTitle;
    document.getElementById("btn-copy-log").textContent = strings.copyLog;
    document.getElementById("btn-refresh-log").textContent = strings.refreshLog;
    document.getElementById("btn-clear-log").textContent = strings.clearLog;
    const [debugTitle, debugDesc] = strings.confLabels.debug;
    document.getElementById("log-debug-title").textContent = debugTitle;
    document.getElementById("log-debug-desc").textContent = debugDesc;
    const dbgToggle = document.getElementById("log-debug-toggle");
    if (!state.mutating) {
      dbgToggle.defaultChecked = s.conf.debug === "1";
      dbgToggle.checked = s.conf.debug === "1";
    }

    const list = document.getElementById("cfg-list");
    const edits = new Map();
    list.querySelectorAll("input[data-conf-key]").forEach((el) => {
      if (el.checked !== el.defaultChecked) edits.set(el.dataset.confKey, el.checked);
    });
    list.textContent = "";
    const keys = [
      "sync_omk",
      "spoof_vendor",
    ];
    for (const key of keys) {
      const [title, desc] = strings.confLabels[key];
      const row = document.createElement("label");
      row.className = "switch-row";
      const textWrap = document.createElement("div");
      textWrap.className = "switch-label";
      const strong = document.createElement("strong");
      strong.textContent = title;
      const span = document.createElement("span");
      span.textContent = desc;
      textWrap.append(strong, span);

      const input = document.createElement("input");
      input.type = "checkbox";
      input.dataset.confKey = key;
      input.defaultChecked = s.conf[key] === "1";
      input.checked = edits.get(key) ?? input.defaultChecked;
      input.disabled = state.mutating;
      input.onchange = () => {
        if (state.mutating) {
          input.checked = !input.checked;
          return;
        }
        updateConfDirtyState();
      };

      row.append(textWrap, input);
      list.appendChild(row);
    }
    updateConfDirtyState();
    syncMutatingState();

    document.getElementById("log-status-hint").textContent = s.conf.debug === "1" ? strings.logHintOn : strings.logHintOff;
    const statusBox = document.getElementById("status-log-box");
    statusBox.textContent = s.statusLog || strings.noStatusLog;
    statusBox.scrollTop = statusBox.scrollHeight || 0;

    if (typeof companionText === "string") {
      state.companionLog = companionText;
    }
    const logVal = typeof state.companionLog === "string" ? state.companionLog.trim() : "";
    const compBox = document.getElementById("companion-log-box");
    compBox.textContent = logVal || strings.noCompanionLog;
    compBox.scrollTop = compBox.scrollHeight || 0;
  }

  function openSheet(pkgObj) {
    const strings = t();
    state.activePkg = pkgObj;
    const info = classifyApp(pkgObj);

    const iconSlot = document.getElementById("sheet-icon-slot");
    iconSlot.replaceWith(createAppIcon(pkgObj.packageName, pkgObj.appLabel));
    document.querySelector(".sheet-header .app-icon-wrap").id = "sheet-icon-slot";

    document.getElementById("sheet-app-name").textContent = pkgObj.appLabel;
    document.getElementById("sheet-pkg-name").textContent =
      pkgObj.uid != null ? `${pkgObj.packageName} · uid ${pkgObj.uid}` : pkgObj.packageName;

    const noteEl = document.getElementById("sheet-scope-note");
    if (info.isLocked) noteEl.textContent = strings.lockedNote;
    else if (info.inScope) noteEl.textContent = strings.inScopeNote(state.snapshot.runtime.provider);
    else noteEl.textContent = strings.outScopeNote;

    const warnEl = document.getElementById("sheet-detector-warn");
    const riskyRestore = info.isDetector || info.inScope || info.isGms || info.isPixel;
    warnEl.textContent = strings.warnDetector;
    warnEl.classList.toggle("hidden", !riskyRestore || info.isLocked);

    document.getElementById("sheet-green-title").textContent = strings.greenSheetTitle;
    document.getElementById("sheet-green-desc").textContent = strings.greenSheetDesc;
    const greenToggle = document.getElementById("sheet-green-toggle");
    greenToggle.defaultChecked = info.isGreen;
    greenToggle.checked = info.isGreen;
    greenToggle.disabled = state.mutating;
    greenToggle.onchange = () => togglePackageGreen(pkgObj, greenToggle.checked);

    const modeBox = document.getElementById("sheet-green-mode-box");
    const btnOctet = document.getElementById("sheet-green-mode-octet");
    const btnDer = document.getElementById("sheet-green-mode-der");
    const modeHint = document.getElementById("sheet-green-mode-hint");
    if (modeBox && btnOctet && btnDer && modeHint) {
      const brps = state.rkpDiag.data?.counters?.brps;
      const derBlocked = typeof brps === "number" && brps > 0 && brps < 5;
      modeBox.classList.toggle("hidden", !info.isGreen);
      btnOctet.textContent = strings.greenModeOctet;
      btnDer.textContent = strings.greenModeDer;
      btnOctet.classList.toggle("active", info.greenMode !== "der");
      btnDer.classList.toggle("active", info.greenMode === "der");
      btnOctet.disabled = state.mutating;
      btnDer.disabled = state.mutating || derBlocked || state.rkpDiag.loading;
      modeHint.textContent = derBlocked
        ? strings.greenModeHintBrpLow
        : (info.greenMode === "der" ? strings.greenModeHintDer : strings.greenModeHintOctet);
      btnOctet.onclick = () => {
        if (info.greenMode !== "octet") setPackageGreenMode(pkgObj, "octet");
      };
      btnDer.onclick = () => {
        if (!derBlocked && info.greenMode !== "der") setPackageGreenMode(pkgObj, "der");
      };
    }

    const opts = document.getElementById("sheet-options");
    opts.textContent = "";

    const stock = state.snapshot.runtime.stock_mfr || "Stock";
    const rkp = state.snapshot.runtime.rkp_mfr || "RKP";
    const isOmk = state.snapshot.runtime.provider === "omk";

    let defaultDesc;
    if (info.isLocked) {
      defaultDesc = strings.modeDefaultDescLocked(rkp);
    } else if (info.isGms) {
      defaultDesc = strings.modeDefaultDescGms(stock, rkp, !isOmk || info.inScope);
    } else if (info.isPixel) {
      defaultDesc = strings.modeDefaultDescPixel(stock, rkp, info.inScope);
    } else if (info.isDetector) {
      defaultDesc = strings.modeDefaultDescDetector(rkp);
    } else if (pkgObj.packageName === "com.android.vending" && info.inScope) {
      defaultDesc = strings.modeDefaultDescVendingScope(rkp);
    } else {
      defaultDesc = strings.modeDefaultDescAuto(stock, rkp, isOmk && info.inScope);
    }

    const buildModeButton = (mode, title, desc, secondary) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.dataset.mode = mode;
      btn.className = `mode-opt${secondary ? " mode-opt-secondary" : ""}${info.customMode === mode ? " selected" : ""}`;
      btn.disabled = state.mutating || (info.isLocked && mode !== "default");

      const strong = document.createElement("strong");
      strong.textContent = title;
      const span = document.createElement("span");
      span.textContent = desc;
      btn.append(strong, span);

      let confirmMsg = "";
      if (info.customMode !== mode) {
        if ((mode === "full" || mode === "stealth") && riskyRestore) {
          confirmMsg = strings.confirmDetector;
        } else if (mode === "keep" && (info.isGms || info.isPixel)) {
          confirmMsg = strings.confirmKeepProtected;
        }
      }
      btn.onclick = () => selectPackageMode(pkgObj.packageName, mode, confirmMsg);
      return btn;
    };

    const primaryChoices = [
      ["default", strings.modeDefaultTitle, defaultDesc],
      ["stealth", strings.modeStealthTitle, strings.modeStealthDesc(stock)],
      ["keep", strings.modeKeepTitle, strings.modeKeepDesc(rkp)],
    ];
    for (const [mode, title, desc] of primaryChoices) {
      opts.appendChild(buildModeButton(mode, title, desc, false));
    }

    const advWrap = document.createElement("div");
    advWrap.className = "mode-advanced-group";
    const advLabel = document.createElement("div");
    advLabel.className = "mode-advanced-label";
    advLabel.textContent = strings.advancedLabel;
    advWrap.appendChild(advLabel);
    advWrap.appendChild(buildModeButton("full", strings.modeFullTitle, strings.modeFullDesc(stock, rkp), true));
    opts.appendChild(advWrap);

    const restartBtn = document.getElementById("sheet-restart-btn");
    restartBtn.textContent = strings.restartApp;
    const restartHidden = isRestartProtected(pkgObj.packageName);
    restartBtn.classList.toggle("hidden", restartHidden);
    restartBtn.disabled = state.mutating || restartHidden;

    document.getElementById("sheet-close-btn").textContent = strings.close;
    const backdrop = document.getElementById("sheet-backdrop");
    if (backdrop.classList.contains("open")) return;
    backdrop.classList.add("open");
    document.documentElement.classList.add("sheet-open");
    const sheet = backdrop.querySelector(".sheet");
    sheet.style.transform = "";
    sheet.scrollTop = 0;
    sheet.focus({ preventScroll: true });
    document.querySelector(".app-shell").inert = true;
    if (!sheetHistory.leaving) enterSheetHistory();
    // The DER option depends on the breakpoint count from the diagnostics.
    const diag = state.rkpDiag;
    if (window.ksu && !diag.data && !diag.loading) loadRkpDiag();
  }

  // A history entry lets the system back gesture close the sheet.
  const sheetHistory = { entered: false, leaving: false };

  function enterSheetHistory() {
    if (sheetHistory.entered) return;
    sheetHistory.entered = true;
    history.pushState({ sheet: true }, "");
  }

  function onHistoryBack() {
    sheetHistory.entered = false;
    if (!sheetHistory.leaving) {
      hideSheet();
      return;
    }
    // Our own back() has landed; a sheet opened meanwhile needs its entry now.
    sheetHistory.leaving = false;
    if (state.activePkg) enterSheetHistory();
  }

  function hideSheet() {
    if (!state.activePkg) return;
    const pkg = state.activePkg.packageName;
    state.activePkg = null;
    document.getElementById("sheet-backdrop").classList.remove("open");
    document.documentElement.classList.remove("sheet-open");
    document.querySelector(".app-shell").inert = false;
    cardCache.get(pkg)?.card.focus({ preventScroll: true });
  }

  function closeSheet() {
    hideSheet();
    if (sheetHistory.entered && !sheetHistory.leaving) {
      sheetHistory.leaving = true;
      history.back();
    }
  }

  function bindSheetDrag() {
    const sheet = document.querySelector(".sheet");
    const grip = document.getElementById("sheet-grip");
    let startY = null;
    let offset = 0;
    grip.onpointerdown = (ev) => {
      if (!ev.isPrimary) return;
      startY = ev.clientY;
      offset = 0;
      grip.setPointerCapture(ev.pointerId);
      sheet.classList.add("dragging");
    };
    grip.onpointermove = (ev) => {
      if (startY === null || !ev.isPrimary) return;
      offset = Math.max(0, ev.clientY - startY);
      sheet.style.transform = `translateY(${offset}px)`;
    };
    const finish = (ev) => {
      if (startY === null || !ev.isPrimary) return;
      startY = null;
      sheet.classList.remove("dragging");
      sheet.style.transform = "";
      if (offset > 90) closeSheet();
    };
    grip.onpointerup = finish;
    grip.onpointercancel = (ev) => {
      if (ev.isPrimary) offset = 0;
      finish(ev);
    };
  }

  async function togglePackageGreen(pkgObj, next) {
    if (state.mutating) return;
    const strings = t();
    const pkg = pkgObj.packageName;
    const brps = state.rkpDiag.data?.counters?.brps;
    const derBlocked = typeof brps === "number" && brps > 0 && brps < 5;
    const defaultMode = (pkg === "com.chunqiunativecheck" && !derBlocked) ? "der" : "octet";
    state.mutating = true;
    syncMutatingState();
    try {
      if (window.ksu) {
        await execRoot(ctrlCmd(["green-set", pkg, next ? defaultMode : "0"]));
      }
      if (next) state.snapshot.greenMap.set(pkg, defaultMode);
      else state.snapshot.greenMap.delete(pkg);
      pkgObj.isGreen = next;
      renderAll();
      showToast(next ? strings.toastGreenOn : strings.toastGreenOff);
    } catch (err) {
      showToast(strings.toastError(err.message));
    } finally {
      state.mutating = false;
      syncMutatingState();
      if (state.activePkg) openSheet(state.activePkg);
    }
  }

  async function setPackageGreenMode(pkgObj, mode) {
    if (state.mutating) return;
    const strings = t();
    const pkg = pkgObj.packageName;
    const norm = mode === "der" ? "der" : "octet";
    state.mutating = true;
    syncMutatingState();
    try {
      if (window.ksu) {
        await execRoot(ctrlCmd(["green-set", pkg, norm]));
      }
      state.snapshot.greenMap.set(pkg, norm);
      pkgObj.isGreen = true;
      renderAll();
      showToast(norm === "der" ? strings.toastGreenModeDer : strings.toastGreenModeOctet);
    } catch (err) {
      showToast(strings.toastError(err.message));
    } finally {
      state.mutating = false;
      syncMutatingState();
      if (state.activePkg) openSheet(state.activePkg);
    }
  }

  async function selectPackageMode(pkg, mode, confirmMsg) {
    if (state.mutating) return;
    const strings = t();
    if (confirmMsg && !window.confirm(confirmMsg)) return;
    state.mutating = true;
    syncMutatingState();
    try {
      if (window.ksu) {
        await execRoot(ctrlCmd(["set-app", pkg, mode]));
      }
      state.snapshot.fullSet.delete(pkg);
      state.snapshot.stealthSet.delete(pkg);
      state.snapshot.keepSet.delete(pkg);
      if (mode === "full") state.snapshot.fullSet.add(pkg);
      else if (mode === "stealth") state.snapshot.stealthSet.add(pkg);
      else if (mode === "keep") state.snapshot.keepSet.add(pkg);

      renderAll();
      showToast(strings.toastSaved);
    } catch (err) {
      showToast(strings.toastError(err.message));
    } finally {
      state.mutating = false;
      syncMutatingState();
      if (state.activePkg) openSheet(state.activePkg);
    }
  }

  async function applyBatchMode(mode) {
    if (state.mutating) return;
    const strings = t();
    const targets = Array.from(state.selectedPkgs).filter((pkg) => !LOCKED_PROCESSES.has(pkg));
    if (targets.length === 0) return;

    const modeLabel = mode === "stealth"
      ? strings.batchStealth
      : (mode === "keep" ? strings.batchKeep : strings.batchDefault);
    const pkgMap = new Map(state.packages.map((p) => [p.packageName, p]));
    if (mode === "stealth") {
      let detectorCount = 0;
      let inScopeCount = 0;
      let protectedRuleCount = 0;
      let systemCount = 0;

      for (const pkg of targets) {
        const obj = pkgMap.get(pkg);
        if (obj && obj.isSystem) systemCount++;
        if (state.snapshot.detectorsSet.has(pkg)) detectorCount++;
        if (isPkgInProviderScope(pkg)) inScopeCount++;
        if (state.snapshot.gmsRules.has(pkg) || state.snapshot.pixelRules.has(pkg) || CRITICAL_SYSTEM.has(pkg)) {
          protectedRuleCount++;
        }
      }

      if (detectorCount > 0 || inScopeCount > 0 || protectedRuleCount > 0) {
        if (!window.confirm(strings.confirmBatchRisk(targets.length, modeLabel, detectorCount, inScopeCount, protectedRuleCount))) {
          return;
        }
      } else if (systemCount > 0 || targets.length >= 20) {
        if (!window.confirm(strings.confirmBatchPlain(targets.length, modeLabel, systemCount))) {
          return;
        }
      }
    } else if (mode === "keep") {
      let protectedRuleCount = 0;
      let systemCount = 0;
      for (const pkg of targets) {
        const obj = pkgMap.get(pkg);
        if (obj && obj.isSystem) systemCount++;
        if (state.snapshot.gmsRules.has(pkg) || state.snapshot.pixelRules.has(pkg) || CRITICAL_SYSTEM.has(pkg)) {
          protectedRuleCount++;
        }
      }
      if (protectedRuleCount > 0) {
        if (!window.confirm(strings.confirmBatchKeepProtected(targets.length, protectedRuleCount))) {
          return;
        }
      } else if (systemCount > 0 || targets.length >= 20) {
        if (!window.confirm(strings.confirmBatchPlain(targets.length, modeLabel, systemCount))) {
          return;
        }
      }
    }

    state.mutating = true;
    syncMutatingState();
    try {
      if (window.ksu) {
        await execRoot(batchCtrlCmd(mode, targets));
      }
      for (const pkg of targets) {
        state.snapshot.fullSet.delete(pkg);
        state.snapshot.stealthSet.delete(pkg);
        state.snapshot.keepSet.delete(pkg);
        if (mode === "stealth") state.snapshot.stealthSet.add(pkg);
        else if (mode === "keep") state.snapshot.keepSet.add(pkg);
      }
      state.pendingRestartPkgs = Array.from(new Set([
        ...state.pendingRestartPkgs,
        ...targets.filter((pkg) => !isRestartProtected(pkg)),
      ]));
      state.multiSelect = false;
      state.selectedPkgs.clear();
      renderAll();
      showToast(strings.toastBatchSaved(targets.length, modeLabel));
    } catch (err) {
      showToast(strings.toastError(err.message));
    } finally {
      state.mutating = false;
      syncMutatingState();
    }
  }

  async function copyLogsToClipboard() {
    const strings = t();
    const statusText = state.snapshot.statusLog || strings.noStatusLog;
    const compText = (typeof state.companionLog === "string" && state.companionLog.trim())
      ? state.companionLog.trim()
      : strings.noCompanionLog;
    const payload = `=== status.log ===\n${statusText}\n\n=== companion.log ===\n${compText}\n`;

    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(payload);
        showToast(strings.toastLogCopied);
        return;
      }
    } catch (_) {}

    try {
      const ta = document.createElement("textarea");
      ta.value = payload;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = typeof document.execCommand === "function" && document.execCommand("copy");
      ta.remove();
      if (ok) {
        showToast(strings.toastLogCopied);
        return;
      }
      throw new Error("clipboard unavailable");
    } catch (err) {
      showToast(strings.toastError(err.message || "clipboard unavailable"));
    }
  }

  async function readCompanionLog() {
    if (!window.ksu) return undefined;
    const seq = ++state.companionLogSeq;
    const text = await execRoot(ctrlCmd(["read-log"])).catch(() => undefined);
    if (seq !== state.companionLogSeq) return undefined;
    return text;
  }

  function refreshAll(withLogs, forceRescanPkgs = false) {
    const queued = state.queuedRefresh;
    state.queuedRefresh = {
      withLogs: withLogs || queued?.withLogs,
      forceRescanPkgs: forceRescanPkgs || queued?.forceRescanPkgs,
    };
    if (state.refreshPromise) return state.refreshPromise;

    state.refreshPromise = Promise.resolve().then(async () => {
      const refreshBtn = document.getElementById("refresh-btn");
      refreshBtn.classList.add("spinning");
      let refreshed = true;
      try {
        while (state.queuedRefresh) {
          const next = state.queuedRefresh;
          state.queuedRefresh = null;
          let compLog = undefined;
          try {
            if (window.ksu) {
              if (typeof window.ksu.moduleInfo === "function") {
                try {
                  const info = JSON.parse(window.ksu.moduleInfo());
                  if (info && info.moduleDir) state.modDir = info.moduleDir;
                } catch (_) {}
              }
              const raw = await execRoot(ctrlCmd(["snapshot"]));
              parseSnapshot(raw);
              state.loaded = true;
            }
            if (next.forceRescanPkgs || state.packages.length === 0) {
              state.packagesLoading = true;
              if (state.packages.length === 0) {
                renderAll();
                await nextFrame();
              }
              state.packages = await loadPackages();
              state.packagesLoading = false;
            }
            const available = new Set(state.packages.map((p) => p.packageName));
            if (state.selectedPkgs.size > 0) {
              for (const pkg of Array.from(state.selectedPkgs)) {
                if (!available.has(pkg) || LOCKED_PROCESSES.has(pkg)) state.selectedPkgs.delete(pkg);
              }
            }
            if (state.pendingRestartPkgs.length > 0) {
              state.pendingRestartPkgs = state.pendingRestartPkgs.filter((pkg) => available.has(pkg) && !isRestartProtected(pkg));
            }
            if (next.withLogs && window.ksu) {
              compLog = await readCompanionLog();
            }
          } catch (err) {
            refreshed = false;
            showToast(t().toastError(err.message));
          } finally {
            state.packagesLoading = false;
            state.loadFailed = !state.loaded;
            renderAll(compLog);
          }
        }
      } finally {
        state.refreshPromise = null;
        refreshBtn.classList.remove("spinning");
      }
      return refreshed;
    });
    return state.refreshPromise;
  }

  function renderStaticI18n() {
    const strings = t();
    document.documentElement.lang = state.lang;
    document.getElementById("app-search").placeholder = strings.searchPlaceholder;
    document.querySelectorAll(".nav-item span[data-i18n]").forEach((el) => {
      const k = el.dataset.i18n;
      if (strings[k]) el.textContent = strings[k];
    });
  }

  function getSelectedCertBootState() {
    const info = state.keyboxInfo;
    if (!info || !Array.isArray(info.files) || info.files.length === 0) {
      return { kind: "none", value: null };
    }
    const activePath = (state.snapshot && state.snapshot.runtime && state.snapshot.runtime.keybox_path) || "";
    const file = info.files.find((f) => f && f.path && f.path === activePath) || info.files[0];
    if (!file || !Array.isArray(file.keys)) return { kind: "missing", value: null };
    for (const key of file.keys) {
      const certs = key && Array.isArray(key.certs) ? key.certs : [];
      for (const c of certs) {
        if (c && c.provisioning && typeof c.provisioning === "object" && !Array.isArray(c.provisioning)) {
          if (c.provisioning["8"] !== undefined && c.provisioning["8"] !== null && String(c.provisioning["8"]) !== "") {
            return { kind: "ok", value: String(c.provisioning["8"]) };
          }
        }
      }
    }
    return { kind: "missing", value: null };
  }

  function renderRkpDiagCard() {
    const titleEl = document.getElementById("rkp-diag-title");
    if (!titleEl) return;
    const strings = t();
    const diag = state.rkpDiag;
    const data = diag.data;

    titleEl.textContent = strings.rkpDiagTitle;
    const supported = state.snapshot && state.snapshot.conf && state.snapshot.conf.rkpvb_supported === "1";
    const isBuiltin = Boolean(data) && data.source === "builtin";
    const isLkmLoaded = Boolean(data) && data.source === "lkm_loaded";
    const hasActiveSupport = supported || isBuiltin || isLkmLoaded || (Boolean(data) && data.interface === "available");

    const badgeEl = document.getElementById("rkp-diag-badge");
    const pendingRebootUnload = isLkmLoaded && data.autoload === false && data.permanent === true;
    if (badgeEl) {
      if (isBuiltin) {
        badgeEl.className = "pill pill-ok";
        badgeEl.textContent = strings.rkpDiagSources.builtin;
      } else if (pendingRebootUnload) {
        badgeEl.className = "pill pill-muted";
        badgeEl.textContent = strings.rkpDiagBadgePendingUnload;
      } else if (isLkmLoaded) {
        badgeEl.className = "pill pill-ok";
        badgeEl.textContent = strings.rkpDiagSources.lkm_loaded;
      } else if (data && data.lkm_available) {
        badgeEl.className = "pill pill-tonal";
        badgeEl.textContent = strings.rkpDiagBadgeReady;
      } else if (data && data.source === "unsupported") {
        badgeEl.className = "pill pill-muted";
        badgeEl.textContent = strings.rkpDiagSources.unsupported;
      } else if (data) {
        badgeEl.className = "pill pill-muted";
        badgeEl.textContent = strings.rkpDiagBadgeNotLoaded;
      } else {
        badgeEl.className = "pill pill-muted hidden";
        badgeEl.textContent = "";
      }
    }
    const recheckBtn = document.getElementById("btn-rkp-diag-recheck");
    recheckBtn.textContent = diag.loading ? strings.rkpDiagChecking : strings.rkpDiagRecheck;
    recheckBtn.disabled = diag.loading || state.mutating;

    const [vbTitle, vbDesc] = strings.confLabels.green_vbstate;
    const vbTitleEl = document.getElementById("rkp-vbstate-title");
    const vbDescEl = document.getElementById("rkp-vbstate-desc");
    const vbToggle = document.getElementById("rkp-vbstate-toggle");
    if (vbTitleEl && vbDescEl && vbToggle) {
      vbTitleEl.textContent = vbTitle;
      vbDescEl.textContent = vbDesc;
      const vbEnabled = state.snapshot.conf.green_vbstate === "1" && !pendingRebootUnload;
      if (!state.mutating) {
        vbToggle.defaultChecked = vbEnabled;
        vbToggle.checked = vbEnabled;
      }
      vbToggle.disabled = state.mutating || !supported || pendingRebootUnload;
    }

    const lkmRow = document.getElementById("rkp-diag-lkm-row");
    const lkmBtn = document.getElementById("btn-rkp-load-lkm");
    const unloadBtn = document.getElementById("btn-rkp-unload-lkm");
    const lkmHint = document.getElementById("rkp-diag-lkm-hint");
    if (lkmRow && lkmBtn && unloadBtn && lkmHint) {
      lkmBtn.classList.add("hidden");
      unloadBtn.classList.add("hidden");
      lkmHint.classList.add("hidden");
      if (isBuiltin) {
        lkmRow.classList.add("hidden");
      } else if (isLkmLoaded) {
        lkmRow.classList.remove("hidden");
        if (!data.autoload && data.permanent) {
          lkmBtn.classList.remove("hidden");
          lkmBtn.textContent = strings.rkpDiagReenableLkm;
          lkmBtn.disabled = diag.loading || state.mutating;
          lkmHint.textContent = strings.rkpDiagLkmHintDisabledReboot;
        } else if (!data.autoload) {
          unloadBtn.classList.remove("hidden");
          unloadBtn.textContent = strings.rkpDiagUnloadLkm;
          unloadBtn.disabled = diag.loading || state.mutating;
          lkmBtn.classList.remove("hidden");
          lkmBtn.textContent = strings.rkpDiagReenableLkm;
          lkmBtn.disabled = diag.loading || state.mutating;
          lkmHint.textContent = strings.rkpDiagLkmHintDisabledReboot;
        } else {
          unloadBtn.classList.remove("hidden");
          unloadBtn.textContent = strings.rkpDiagUnloadLkm;
          unloadBtn.disabled = diag.loading || state.mutating;
          lkmHint.textContent = strings.rkpDiagLkmHintLoaded;
        }
        lkmHint.classList.remove("hidden");
      } else if (data && !hasActiveSupport) {
        lkmRow.classList.remove("hidden");
        lkmBtn.classList.remove("hidden");
        lkmBtn.textContent = strings.rkpDiagLoadLkm(data.kmi || "");
        lkmBtn.disabled = !data.lkm_available || diag.loading || state.mutating;
        lkmHint.textContent = data.lkm_available
          ? strings.rkpDiagLkmHintReady
          : strings.rkpDiagLkmHintMissing(data.kmi || "");
        lkmHint.classList.remove("hidden");
      } else {
        lkmRow.classList.add("hidden");
      }
    }

    const warnEl = document.getElementById("rkp-diag-warn");
    if (diag.error) {
      warnEl.textContent = diag.stale ? strings.rkpDiagStale : `${strings.rkpDiagFailed} ${diag.error}`;
      warnEl.classList.remove("hidden");
    } else if (data && data.safe_mode && !isBuiltin) {
      warnEl.textContent = strings.rkpDiagSafeModeWarn;
      warnEl.classList.remove("hidden");
    } else {
      warnEl.textContent = "";
      warnEl.classList.add("hidden");
    }

    const certBoot = getSelectedCertBootState();
    let certBootText = strings.rkpDiagNotSelected;
    if (certBoot.kind === "ok") certBootText = certBoot.value;
    else if (certBoot.kind === "missing") certBootText = strings.rkpDiagNoBootState;

    const sourceText = data
      ? (strings.rkpDiagSources[data.source] || strings.rkpDiagUnknown)
      : (diag.loading ? strings.rkpDiagChecking : strings.rkpDiagUnknown);
    const ifaceText = data
      ? (strings.rkpDiagInterfaces[data.interface] || strings.rkpDiagUnknown)
      : (diag.loading ? strings.rkpDiagChecking : strings.rkpDiagUnknown);
    let writableText = strings.rkpDiagWritableUnknown;
    if (data) {
      if (data.writable === true) writableText = strings.rkpDiagWritableYes;
      else if (data.writable === false) writableText = strings.rkpDiagWritableNo;
    }
    const devBootText = (data && data.device_boot_state) ? String(data.device_boot_state) : strings.rkpDiagUnknown;
    const checkedText = (data && data.checked_at) ? String(data.checked_at) : "-";

    const rows = [
      [strings.rkpDiagKernel, (data && data.kernel_release) || "-"],
      [strings.rkpDiagSource, sourceText],
    ];
    if (data && !isBuiltin) {
      const autoText = data.safe_mode
        ? strings.rkpDiagAutoloadSafe
        : (data.autoload ? strings.rkpDiagAutoloadOn : strings.rkpDiagAutoloadOff);
      rows.push([strings.rkpDiagAutoload, autoText]);
    }
    rows.push([strings.rkpDiagCertBoot, certBootText]);
    fillKvGrid("rkp-diag-grid", rows);

    const detailsEl = document.getElementById("rkp-diag-details");
    const summaryEl = document.getElementById("rkp-diag-details-summary");
    const evEl = document.getElementById("rkp-diag-evidence");
    summaryEl.textContent = strings.rkpDiagDetails;
    evEl.textContent = "";
    if (data) {
      detailsEl.classList.remove("hidden");
      const addLine = (label, value) => {
        const div = document.createElement("div");
        div.className = "kb-cert-line";
        div.textContent = `${label}: ${value}`;
        evEl.appendChild(div);
      };
      addLine(strings.rkpDiagInterface, ifaceText);
      addLine(strings.rkpDiagWritable, writableText);
      addLine(strings.rkpDiagDeviceBoot, devBootText);
      addLine(strings.rkpDiagCheckedAt, checkedText);
      const reasonText = strings.rkpDiagReasons[data.reason] || data.reason || "-";
      addLine(strings.rkpDiagEvidenceReason, reasonText);
      if (data.evidence && typeof data.evidence === "object") {
        addLine(strings.rkpDiagEvidenceConfig, String(data.evidence.config_rkpvb || "unknown"));
        addLine(strings.rkpDiagEvidenceModules, String(data.evidence.proc_modules || "unknown"));
      }
      if (data.counters && typeof data.counters === "object" && data.counters.enabled !== null) {
        const c = data.counters;
        const summary = `enabled=${c.enabled}, targets=${c.targets}, armed=${c.armed}, patched=${c.patched}, deferred=${c.deferred}, miss=${c.miss_argv}/${c.miss_peek}/${c.miss_poke}/${c.miss_arm}`;
        addLine(strings.rkpDiagEvidenceCounters, summary);
      }
    } else {
      detailsEl.classList.add("hidden");
    }
  }

  async function loadRkpDiag() {
    const seq = ++state.rkpDiag.seq;
    if (!window.ksu) {
      state.rkpDiag.loading = false;
      state.rkpDiag.error = "";
      state.rkpDiag.stale = false;
      state.rkpDiag.data = null;
      renderRkpDiagCard();
      return;
    }
    state.rkpDiag.loading = true;
    state.rkpDiag.error = "";
    renderRkpDiagCard();
    await nextFrame();
    if (seq !== state.rkpDiag.seq) return;
    try {
      const raw = await execRoot(ctrlCmd(["rkpvb-diag"]), { async: true });
      if (seq !== state.rkpDiag.seq) return;
      const data = JSON.parse(raw);
      if (!data || typeof data !== "object" || Array.isArray(data) || data.schema_version !== 1) {
        throw new Error("Invalid rkpvb-diag response");
      }
      state.rkpDiag.data = data;
      state.rkpDiag.error = "";
      state.rkpDiag.stale = false;
    } catch (err) {
      if (seq !== state.rkpDiag.seq) return;
      state.rkpDiag.error = (err && err.message) ? err.message : String(err);
      state.rkpDiag.stale = state.rkpDiag.data !== null;
    } finally {
      if (seq === state.rkpDiag.seq) {
        state.rkpDiag.loading = false;
        renderSettingsAndLogs();
        renderRkpDiagCard();
        if (state.activePkg && !state.mutating) openSheet(state.activePkg);
      }
    }
  }

  function renderAll(compLog) {
    renderStaticI18n();
    renderHeaderAndHero();
    renderFilterChips();
    renderAppsList();
    renderOverview();
    renderKeyboxTab();
    renderSettingsAndLogs(compLog);
    renderRkpDiagCard();
  }

  async function loadKeyboxInfoNow(preserveRevocation = false) {
    const seq = ++state.keyboxInfoSeq;
    const revSeq = state.revocationSeq;
    if (!window.ksu) {
      state.keyboxInfoLoading = false;
      state.keyboxInfoErr = "";
      state.keyboxInfo = { files: [], inspect_error: null, revocation: null };
      if (!preserveRevocation && !state.revocationPending) {
        state.revocation = null;
      }
      renderKeyboxTab();
      return;
    }
    state.keyboxInfoLoading = true;
    state.keyboxInfoErr = "";
    renderKeyboxTab();
    await nextFrame();
    if (seq !== state.keyboxInfoSeq) return;
    try {
      const raw = await execRoot(ctrlCmd(["keybox-info"]), { async: true });
      if (seq !== state.keyboxInfoSeq) return;
      const data = JSON.parse(raw);
      if (!data || typeof data !== "object" || Array.isArray(data)) {
        throw new Error("Invalid keybox-info response");
      }
      if (data.inspect_error || data.ok === false) {
        state.keyboxInfo = null;
        state.keyboxInfoErr = data.inspect_error || data.error || t().kbInspectFileFailed;
      } else {
        state.keyboxInfo = data;
        state.keyboxInfoErr = "";
      }
      if (!preserveRevocation && revSeq === state.revocationSeq && !state.revocationPending) {
        state.revocation = data.revocation ? { state: "ok", data: data.revocation } : null;
      }
    } catch (err) {
      if (seq !== state.keyboxInfoSeq) return;
      state.keyboxInfo = null;
      if (!preserveRevocation && revSeq === state.revocationSeq && !state.revocationPending) {
        state.revocation = null;
      }
      state.keyboxInfoErr = err.message || String(err);
    } finally {
      if (seq === state.keyboxInfoSeq) {
        state.keyboxInfoLoading = false;
        renderKeyboxTab();
        renderRkpDiagCard();
      }
    }
  }

  function loadKeyboxInfo(preserveRevocation = false) {
    const p = loadKeyboxInfoNow(preserveRevocation);
    state.keyboxInfoPromise = p;
    p.finally(() => {
      if (state.keyboxInfoPromise === p) state.keyboxInfoPromise = null;
    });
    return p;
  }

  async function checkRevocation() {
    const revSeq = ++state.revocationSeq;
    state.revocationPending = true;
    renderKeyboxTab();
    let finished = false;
    try {
      if (window.ksu) {
        await nextFrame();
        if (revSeq !== state.revocationSeq) return;
        const raw = await execRoot(ctrlCmd(["revocation-check"]), { async: true });
        if (revSeq !== state.revocationSeq) return;
        const data = JSON.parse(raw);
        if (!data || data.ok !== true) {
          state.revocation = {
            state: "error",
            error: (data && data.error) || t().kbRevUnknownError,
            errors: data && Array.isArray(data.errors) ? data.errors : [],
          };
        } else {
          state.revocation = { state: "ok", data };
        }
      } else {
        state.revocation = { state: "ok", data: { ok: true, fetched: Math.floor(Date.now() / 1000), checked: 0, skipped_local: 0, unsupported: 0, matches: [], errors: [] } };
      }
      finished = true;
    } catch (err) {
      if (revSeq !== state.revocationSeq) return;
      let msg = err.message || String(err);
      let fileErrors = [];
      if (err && err.stdout) {
        try {
          const parsed = JSON.parse(err.stdout);
          if (parsed && parsed.error) msg = parsed.error;
          if (parsed && Array.isArray(parsed.errors)) fileErrors = parsed.errors;
        } catch (_) {}
      }
      state.revocation = { state: "error", error: msg, errors: fileErrors };
      finished = true;
    } finally {
      if (revSeq === state.revocationSeq) {
        state.revocationPending = false;
        renderKeyboxTab();
      }
    }
    if (finished) {
      await loadKeyboxInfo(true);
    }
  }

  function bindMutation(ids, action, prop = "onclick") {
    const buttons = ids.map((id) => document.getElementById(id));
    buttons.forEach((btn) => {
      btn[prop] = async () => {
        if (state.mutating || buttons.some((b) => b.disabled)) {
          if (prop === "onchange" && btn.type === "checkbox") {
            btn.checked = btn.defaultChecked;
          }
          return;
        }
        state.mutating = true;
        syncMutatingState();
        try {
          while (state.keyboxInfoPromise) await state.keyboxInfoPromise;
          await action();
        } catch (err) {
          showToast(t().toastError(err.message));
        } finally {
          state.mutating = false;
          syncMutatingState();
        }
      };
    });
  }

  function bindEvents() {
    const tabScroll = {};
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.onclick = async () => {
        if (btn.dataset.tab === state.tab) {
          window.scrollTo({ top: 0, behavior: "smooth" });
        } else {
          tabScroll[state.tab] = window.scrollY;
        }
        const switched = btn.dataset.tab !== state.tab;
        state.tab = btn.dataset.tab;
        if (state.tab !== "apps" && state.multiSelect) {
          state.multiSelect = false;
          state.selectedPkgs.clear();
        }
        document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b === btn));
        document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${state.tab}`));
        if (switched) window.scrollTo(0, tabScroll[state.tab] || 0);
        renderBatchControls();
        if (state.tab === "keybox") {
          if (!state.keyboxInfoLoading) loadKeyboxInfo();
          if (window.ksu) loadRkpDiag();
        } else if (state.tab === "settings" && window.ksu) {
          const comp = await readCompanionLog();
          renderSettingsAndLogs(comp);
        }
      };
    });

    document.getElementById("lang-btn").onclick = () => {
      state.lang = state.lang === "ja" ? "en" : "ja";
      try {
        localStorage.setItem("rkpScopeLang", state.lang);
      } catch (_) {}
      renderAll();
    };

    document.getElementById("refresh-btn").onclick = async () => {
      if (state.mutating) return;
      const revSeq = state.revocationSeq;
      const revPending = state.revocationPending;
      await refreshAll(true, true);
      if (state.tab === "keybox") {
        await loadKeyboxInfo(revPending || revSeq !== state.revocationSeq);
        await loadRkpDiag();
      }
    };

    const searchInput = document.getElementById("app-search");
    const clearBtn = document.getElementById("clear-search");
    let searchTimer;
    searchInput.oninput = () => {
      state.search = searchInput.value;
      state.renderLimit = 80;
      clearBtn.classList.toggle("hidden", !state.search);
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        renderAppsList();
        scrollToResults();
      }, 150);
    };
    clearBtn.onclick = () => {
      clearTimeout(searchTimer);
      searchInput.value = "";
      state.search = "";
      state.renderLimit = 80;
      clearBtn.classList.add("hidden");
      renderAppsList();
      scrollToResults();
    };

    document.querySelectorAll(".filter-chip").forEach((btn) => {
      btn.onclick = () => {
        state.filter = btn.dataset.filter;
        state.renderLimit = 80;
        renderFilterChips();
        renderAppsList();
        scrollToResults();
        btn.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "center" });
      };
    });

    document.getElementById("load-more-btn").onclick = () => {
      state.renderLimit += 100;
      renderAppsList();
    };

    if (typeof IntersectionObserver === "function") {
      new IntersectionObserver((entries) => {
        if (entries[0].isIntersecting) document.getElementById("load-more-btn").click();
      }, { rootMargin: "600px" }).observe(document.getElementById("load-more-btn"));
    }

    document.getElementById("btn-batch-mode").onclick = () => {
      if (state.mutating) return;
      state.multiSelect = !state.multiSelect;
      if (state.multiSelect) {
        closeSheet();
      } else {
        state.selectedPkgs.clear();
      }
      renderAppsList();
    };

    document.getElementById("btn-select-all").onclick = () => {
      if (state.mutating) return;
      for (const { pkgObj, info } of getFilteredPackages()) {
        if (!info.isLocked) state.selectedPkgs.add(pkgObj.packageName);
      }
      updateSelectionVisuals();
      renderBatchControls();
    };

    document.getElementById("btn-invert-sel").onclick = () => {
      if (state.mutating) return;
      for (const { pkgObj, info } of getFilteredPackages()) {
        if (info.isLocked) continue;
        if (state.selectedPkgs.has(pkgObj.packageName)) state.selectedPkgs.delete(pkgObj.packageName);
        else state.selectedPkgs.add(pkgObj.packageName);
      }
      updateSelectionVisuals();
      renderBatchControls();
    };

    document.getElementById("btn-clear-sel").onclick = () => {
      if (state.mutating) return;
      state.selectedPkgs.clear();
      updateSelectionVisuals();
      renderBatchControls();
    };

    document.getElementById("btn-batch-default").onclick = () => applyBatchMode("default");
    document.getElementById("btn-batch-stealth").onclick = () => applyBatchMode("stealth");
    document.getElementById("btn-batch-keep").onclick = () => applyBatchMode("keep");

    document.getElementById("btn-batch-restart").onclick = async () => {
      if (state.mutating || state.pendingRestartPkgs.length === 0) return;
      const targets = state.pendingRestartPkgs.slice();
      const targetSet = new Set(targets);
      state.mutating = true;
      syncMutatingState();
      try {
        let stopped = targets.length;
        let skipped = 0;
        const failed = new Set();
        if (window.ksu) {
          const out = await execRoot(batchRestartCmd(targets));
          const m = out.match(/stopped=(\d+)\s+skipped=(\d+)/);
          if (m) {
            stopped = Number(m[1]);
            skipped = Number(m[2]);
          }
          for (const ln of out.split(/\r?\n/)) {
            if (ln.startsWith("failed=")) {
              const pkg = ln.slice(7).trim();
              if (pkg) failed.add(pkg);
            }
          }
        }
        state.pendingRestartPkgs = state.pendingRestartPkgs.filter(
          (pkg) => !targetSet.has(pkg) || failed.has(pkg)
        );
        renderBatchRestartBanner();
        showToast(
          failed.size > 0
            ? t().toastBatchRestartFailed(stopped, skipped, failed.size)
            : t().toastBatchRestarted(stopped, skipped)
        );
      } catch (err) {
        showToast(t().toastError(err.message));
      } finally {
        state.mutating = false;
        syncMutatingState();
      }
    };

    document.getElementById("btn-batch-restart-dismiss").onclick = () => {
      state.pendingRestartPkgs = [];
      renderBatchRestartBanner();
    };

    const clearHotApplyOutput = () => {
      document.querySelectorAll(".hot-apply-output").forEach((el) => {
        el.classList.add("hidden");
        el.textContent = "";
      });
    };

    const showHotApplyError = async (err) => {
      const msg = [err?.stderr, err?.stdout].filter(Boolean).join("\n") || err?.message || String(err);
      document.querySelectorAll(".hot-apply-output").forEach((el) => {
        el.classList.remove("hidden");
        el.textContent = msg;
      });
      await refreshAll(true);
      throw err;
    };

    const discardConfEdits = () => {
      document.querySelectorAll("#cfg-list input[data-conf-key]").forEach((el) => {
        el.checked = el.defaultChecked;
      });
    };

    bindMutation(["btn-hot-apply-top", "btn-hot-apply", "btn-hot-apply-kb"], async () => {
      const panels = document.querySelectorAll(".hot-apply-output");
      clearHotApplyOutput();
      try {
        const output = (window.ksu ? (await execRoot(ctrlCmd(["hot-apply"]))).trim() : "") || t().hotApplied;
        panels.forEach((el) => {
          el.classList.remove("hidden");
          el.textContent = output;
        });
        await refreshAll(true);
        await loadKeyboxInfo();
      } catch (err) {
        await showHotApplyError(err);
      }
    });

    bindMutation(["btn-check-revocation"], checkRevocation);

    bindMutation(["btn-scan-apps"], async () => {
      if (window.ksu) await execRoot(ctrlCmd(["scan-apps"]));
      if (await refreshAll(false, true)) showToast(t().toastScanned);
    });

    bindMutation(["btn-save-conf"], async () => {
      clearHotApplyOutput();
      const vals = {};
      document.querySelectorAll("#cfg-list input[data-conf-key]").forEach((el) => {
        vals[el.dataset.confKey] = el.checked ? "1" : "0";
      });
      try {
        if (window.ksu) {
          await execRoot(ctrlCmd([
            "patch-conf",
            `sync_omk=${vals.sync_omk || "1"}`,
            `spoof_vendor=${vals.spoof_vendor || "0"}`,
          ]));
        }
        Object.assign(state.snapshot.conf, vals);
        document.querySelectorAll("#cfg-list input[data-conf-key]").forEach((el) => {
          el.defaultChecked = vals[el.dataset.confKey] === "1";
        });
        if (await refreshAll(true)) showToast(t().toastConfSaved);
      } catch (err) {
        discardConfEdits();
        await showHotApplyError(err);
      }
    });

    bindMutation(["log-debug-toggle"], async () => {
      clearHotApplyOutput();
      const conf = state.snapshot.conf;
      const next = document.getElementById("log-debug-toggle").checked ? "1" : "0";
      try {
        if (window.ksu) {
          await execRoot(ctrlCmd([
            "patch-conf",
            `debug=${next}`,
          ]));
        }
        conf.debug = next;
        document.getElementById("log-debug-toggle").defaultChecked = next === "1";
        if (await refreshAll(true)) {
          showToast(next === "1" ? t().toastDebugOn : t().toastDebugOff);
        }
      } catch (err) {
        document.getElementById("log-debug-toggle").checked = conf.debug === "1";
        await showHotApplyError(err);
      }
    }, "onchange");

    bindMutation(["btn-reset-conf"], async () => {
      const strings = t();
      if (!window.confirm(strings.confirmResetConf)) return;
      clearHotApplyOutput();
      try {
        if (window.ksu) await execRoot(ctrlCmd(["reset-conf"]));
        Object.assign(state.snapshot.conf, DEFAULT_CONF);
        discardConfEdits();
        if (await refreshAll(true)) showToast(t().toastResetConf);
      } catch (err) {
        discardConfEdits();
        await showHotApplyError(err);
      }
    });

    const runSbAction = async (cmdName, confirmMsg, okToast) => {
      if (!window.confirm(confirmMsg)) return;
      const outEl = document.getElementById("sb-output");
      outEl.classList.add("hidden");
      outEl.textContent = "";
      try {
        const output = window.ksu ? (await execRoot(ctrlCmd([cmdName]))).trim() : "";
        if (output) {
          outEl.textContent = output;
          outEl.classList.remove("hidden");
        }
        if (await refreshAll(true)) showToast(okToast);
        await loadKeyboxInfo();
      } catch (err) {
        const msg = [err?.stderr, err?.stdout].filter(Boolean).join("\n") || err?.message || String(err);
        outEl.textContent = msg;
        outEl.classList.remove("hidden");
        await refreshAll(true);
        throw err;
      }
    };

    bindMutation(["sb-off-toggle"], async () => {
      const toggle = document.getElementById("sb-off-toggle");
      const next = toggle.checked;
      if (next && !window.confirm(t().confirmSbOff)) return;
      await execRoot(ctrlCmd(["sb-disable", next ? "1" : "0"]));
      state.snapshot.strongbox_off.enabled = next ? "1" : "0";
      await refreshAll(true);
    }, "onchange");

    bindMutation(["btn-sb-generate"], () =>
      runSbAction("sb-generate", t().confirmSbGenerate, t().toastSbGenerated)
    );

    bindMutation(["btn-sb-remove"], () =>
      runSbAction("sb-remove", t().confirmSbRemove, t().toastSbRemoved)
    );

    bindMutation(["btn-sb-restore"], () =>
      runSbAction("sb-restore", t().confirmSbRestore, t().toastSbRestored)
    );

    bindMutation(["btn-reset-lists"], async () => {
      const strings = t();
      const s = state.snapshot;
      const customTotal = s.fullSet.size + s.stealthSet.size + s.keepSet.size;
      if (customTotal === 0) return;
      if (!window.confirm(strings.confirmResetLists(customTotal))) return;
      const installed = new Set(state.packages.map((p) => p.packageName));
      const changed = [
        ...s.fullSet,
        ...s.stealthSet,
        ...s.keepSet,
      ].filter((pkg) => installed.has(pkg) && !isRestartProtected(pkg));
      if (window.ksu) await execRoot(ctrlCmd(["reset-lists"]));
      state.snapshot.fullSet.clear();
      state.snapshot.stealthSet.clear();
      state.snapshot.keepSet.clear();
      state.pendingRestartPkgs = Array.from(new Set([...state.pendingRestartPkgs, ...changed]));
      if (await refreshAll(false)) showToast(t().toastResetLists);
    });

    document.getElementById("btn-copy-log").onclick = copyLogsToClipboard;

    document.getElementById("btn-refresh-log").onclick = async () => {
      await refreshAll(true);
    };

    const diagRecheckBtn = document.getElementById("btn-rkp-diag-recheck");
    if (diagRecheckBtn) {
      diagRecheckBtn.onclick = () => {
        if (state.mutating || state.rkpDiag.loading) return;
        loadRkpDiag();
      };
    }

    const vbToggleEl = document.getElementById("rkp-vbstate-toggle");
    if (vbToggleEl) {
      bindMutation(["rkp-vbstate-toggle"], async () => {
        const conf = state.snapshot.conf;
        const next = vbToggleEl.checked ? "1" : "0";
        try {
          if (window.ksu) {
            await execRoot(ctrlCmd(["patch-conf", `green_vbstate=${next}`]));
          }
          conf.green_vbstate = next;
          vbToggleEl.defaultChecked = next === "1";
          await refreshAll(true);
          await loadRkpDiag();
          showToast(next === "1" ? t().rkpDiagSwitchOnToast : t().rkpDiagSwitchOffToast);
        } catch (err) {
          vbToggleEl.checked = conf.green_vbstate === "1";
          await showHotApplyError(err);
        }
      }, "onchange");
    }

    const loadLkmBtn = document.getElementById("btn-rkp-load-lkm");
    if (loadLkmBtn) {
      bindMutation(["btn-rkp-load-lkm"], async () => {
        const outEl = document.getElementById("rkp-diag-lkm-output");
        if (outEl) {
          outEl.classList.add("hidden");
          outEl.textContent = "";
        }
        loadLkmBtn.textContent = t().rkpDiagLoadingLkm;
        try {
          if (window.ksu) await execRoot(ctrlCmd(["rkpvb-load-lkm"]), { async: true });
          await refreshAll(true);
          await loadRkpDiag();
          showToast(t().rkpDiagLkmLoadedToast);
        } catch (err) {
          const msg = [err?.stderr, err?.stdout].filter(Boolean).join("\n") || err?.message || String(err);
          if (outEl) {
            outEl.textContent = msg;
            outEl.classList.remove("hidden");
          }
          await loadRkpDiag();
          throw err;
        }
      });
    }

    const unloadLkmBtn = document.getElementById("btn-rkp-unload-lkm");
    if (unloadLkmBtn) {
      bindMutation(["btn-rkp-unload-lkm"], async () => {
        if (!window.confirm(t().rkpDiagConfirmUnload)) return;
        const outEl = document.getElementById("rkp-diag-lkm-output");
        if (outEl) {
          outEl.classList.add("hidden");
          outEl.textContent = "";
        }
        unloadLkmBtn.textContent = t().rkpDiagUnloadingLkm;
        try {
          const output = window.ksu ? (await execRoot(ctrlCmd(["rkpvb-unload-lkm"]), { async: true })).trim() : "";
          await refreshAll(true);
          await loadRkpDiag();
          showToast(output === "unloaded" ? t().rkpDiagLkmUnloadedToast : t().rkpDiagLkmDisabledToast);
        } catch (err) {
          const msg = [err?.stderr, err?.stdout].filter(Boolean).join("\n") || err?.message || String(err);
          if (outEl) {
            outEl.textContent = msg;
            outEl.classList.remove("hidden");
          }
          await loadRkpDiag();
          throw err;
        }
      });
    }

    bindMutation(["btn-clear-log"], async () => {
      if (window.ksu) await execRoot(ctrlCmd(["clear-log"]));
      state.companionLogSeq++;
      renderSettingsAndLogs("");
      showToast(t().toastCleared);
    });

    document.getElementById("sheet-close-btn").onclick = closeSheet;
    document.getElementById("sheet-backdrop").onclick = (ev) => {
      if (ev.target.id === "sheet-backdrop") closeSheet();
    };
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && state.activePkg) closeSheet();
    });
    window.addEventListener("popstate", onHistoryBack);
    bindSheetDrag();

    bindMutation(["sheet-restart-btn"], async () => {
      if (!state.activePkg) return;
      const pkg = state.activePkg.packageName;
      if (isRestartProtected(pkg)) return;
      if (window.ksu) await execRoot(ctrlCmd(["restart-app", pkg]));
      showToast(t().toastRestarted(pkg));
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    state.packagesLoading = Boolean(window.ksu);
    renderAll();
    refreshAll(true).then(() => {
      if (window.ksu && typeof window.ksu.spawn === "function" &&
          state.keyboxInfo === null && !state.keyboxInfoLoading) {
        loadKeyboxInfo();
      }
    });
  });
})();
