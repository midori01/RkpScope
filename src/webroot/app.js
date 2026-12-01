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
      navSettings: "Settings",
      active: "Active",
      inactive: "Inactive",
      hotApply: "Hot Apply",
      scanApps: "Rescan Pixel Apps",
      searchPlaceholder: "Search app name, package, or UID...",
      filterAll: "All",
      filterDetector: "Detectors",
      filterScope: "Scope",
      filterCustom: "Custom",
      filterUser: "User",
      filterPixel: "Google",
      filterSystem: "System",
      ovIdentityTitle: "Runtime Manufacturer State",
      ovScopeTitle: "Keystore Scope & Alignment",
      ovScopeDesc: "RKP Scope inspects your Keystore routing rules at launch so System KeyMint callers restore stock OEM while in-scope apps keep the RKP attestation ID.",
      ovActionsTitle: "Live Actions",
      ovActionsDesc: "Re-read keybox map[3], refresh OMK alignment, and regenerate Pixel scope rules. Force-stop running apps to apply the new manufacturer.",
      cfgTitle: "Module Configuration",
      cfgDesc: "Saved to /data/adb/rkp_scope/user.conf and immediately applied via hot-apply.",
      confDirtyNote: "Unsaved changes — tap Save & Apply to write and activate.",
      saveConf: "Save & Apply",
      resetConf: "Reset Defaults",
      resetLists: (n) => `Clear Custom (${n})`,
      confirmResetConf: "Reset module settings to v1.3.0 defaults (restore all non-protected apps enabled, OMK/TS sync off) and apply immediately?",
      confirmResetLists: (n) => `Clear all ${n} custom rules in user_full / user_stealth / user_keep so every app follows automatic policy?`,
      toastResetConf: "Settings reset to defaults and applied.",
      toastResetLists: "Cleared custom app lists. Force-stop changed apps to apply.",
      logTitle: "Logs",
      copyLog: "Copy",
      refreshLog: "Refresh",
      clearLog: "Clear",
      close: "Close",
      restartApp: "Force-stop App",
      heroInactive: "No active RKP map[3] manufacturer",
      heroHeadline: (rkp, stock) => `${rkp || "-"} RKP -> Stock ${stock || "-"}`,
      appsCount: (shown, total) => `Showing ${shown} of ${total} apps (tap any app to configure)`,
      appsCountBatch: (shown, total) => `Showing ${shown} of ${total} apps (tap card to select)`,
      showMore: "Show more apps",
      loadingApps: "Loading installed apps...",
      emptyApps: "No apps match the current filter or search.",
      resetFilter: "Reset Filter",
      batchMode: "Multi-select",
      batchDone: "Done",
      batchCount: (sel, eligible) => `${sel} selected · ${eligible} in filter`,
      selectAll: "Select All",
      invertSelection: "Invert",
      clearSelection: "Clear",
      batchFull: "Full",
      batchStealth: "Stealth",
      batchKeep: "Keep RKP",
      batchDefault: "Default",
      batchRestartTitle: (n) => `${n} app(s) updated`,
      batchRestartDesc: "Force-stop changed apps now so the new policy applies on next launch (system services & root managers are skipped).",
      batchRestartBtn: "Stop Changed",
      confirmBatchRisk: (total, mode, detCnt, scopeCnt, protCnt) =>
        `Apply "${mode}" to ${total} app(s)?\n\nIncludes ${detCnt} detector(s), ${scopeCnt} Keystore-scoped app(s), and ${protCnt} GMS/Pixel protected app(s). Overriding those can cause attestation or Play Integrity mismatches. Continue?`,
      confirmBatchKeepProtected: (total, protCnt) =>
        `Apply "keep" (Keep RKP) to ${total} app(s)?\n\nIncludes ${protCnt} GMS/Pixel protected app(s). Keeping RKP on those overrides automatic Pixel/GMS fixes. Continue?`,
      confirmBatchPlain: (total, mode, sysCnt) =>
        sysCnt > 0
          ? `Apply "${mode}" to ${total} app(s), including ${sysCnt} system app(s)?`
          : `Apply "${mode}" to ${total} selected app(s)?`,
      toastBatchSaved: (total, mode) => `Updated ${total} app(s) -> ${mode}. Force-stop changed apps to apply.`,
      toastBatchRestarted: (stopped, skipped) =>
        skipped > 0
          ? `Force-stopped ${stopped} app(s) (${skipped} protected skipped).`
          : `Force-stopped ${stopped} app(s).`,
      rootBannerTitle: "Root manager shows spoofed brand?",
      rootBannerDesc: (pkgs) => `Restore stock OEM display in: ${pkgs}`,
      rootBannerBtn: (mfr) => `Restore ${mfr || "Stock"}`,
      badgeCustomFull: (mfr) => `Custom: Full (${mfr || "Stock"})`,
      badgeCustomStealth: "Custom: Stealth (Java)",
      badgeCustomKeep: "Custom: Keep RKP",
      badgeGms: "Auto: GMS Phenotype",
      badgePixelSys: "Auto: Pixel (System KeyMint)",
      badgePixelRkp: "Auto: Pixel (RKP Attest)",
      badgeUnscopedAuto: (mfr) => `Sync: Unscoped (${mfr || "Stock"})`,
      badgeAllAuto: (mfr) => `Auto: Stock (${mfr || "OEM"})`,
      badgeInScope: "In Keystore Scope",
      badgeDetector: "Detector (Keep RKP)",
      badgeLocked: "Protected Worker",
      badgeGlobal: (mfr) => `Default (${mfr || "RKP"})`,
      modeDefaultTitle: "Default Scope Policy",
      modeDefaultDesc: "Follow automatic Pixel/GMS rules and module default policy (keeps RKP with zero Zygisk hook when auto-restore is off).",
      modeDefaultDescDetector: "Preset detector: automatically kept on RKP manufacturer with zero Zygisk hook.",
      modeDefaultDescVendingScope: "Play Store inside Keystore scope: automatically kept on RKP manufacturer with zero Zygisk hook.",
      modeDefaultDescAllAuto: "Default auto-restore active: automatically restores stock OEM for this non-protected app.",
      modeDefaultDescUnscoped: (inScope) => inScope
        ? "Inside OMK/TS target list: stays on RKP manufacturer with zero Zygisk hooks."
        : "Keystore sync active: automatically restores stock OEM because this app is outside your OMK/TS target list.",
      modeFullTitle: "Restore Stock OEM (Full: Native + Java)",
      modeFullDesc: "Write package to user_full.list. Restores ro.product.manufacturer, manufacturer_for_attestation, and android.os.Build.* to stock.",
      modeStealthTitle: "Restore Java Build Only (Stealth)",
      modeStealthDesc: "Write package to user_stealth.list. Updates android.os.Build.* after specialize and calls dlclose immediately without PLT hooks.",
      modeKeepTitle: "Force Keep RKP (Zero Hook)",
      modeKeepDesc: "Write package to user_keep.list. Exempts this app from automatic stock restoration so it keeps global RKP with zero Zygisk hook.",
      warnDetector: "Warning: this app is a detector or currently routed inside your Keystore scope. Restoring stock OEM here can cause RKP manufacturer mismatch!",
      confirmDetector: "This app looks like a detector or is inside your Keystore scope. Restoring stock OEM may break attestation consistency checks. Continue anyway?",
      confirmKeepProtected: "This app has an automatic GMS/Pixel protection rule. Forcing Keep RKP will bypass that rule. Continue anyway?",
      lockedNote: "Play Integrity / DroidGuard workers are permanently excluded in native policy for safety.",
      inScopeNote: (prov) => `Detected inside ${prov || "Keystore"} target list (attestation uses RKP keybox).`,
      outScopeNote: "Outside Keystore target list (Keystore calls fall back to hardware System KeyMint).",
      toastSaved: "Updated rule. Force-stop app to apply.",
      toastConfSaved: "Configuration saved and applied.",
      hotApplied: "Hot-apply completed.",
      toastScanned: "Pixel app scope rescanned.",
      toastRestarted: (pkg) => `Force-stopped ${pkg}.`,
      toastCleared: "Companion log cleared.",
      toastLogCopied: "Logs copied to clipboard.",
      toastError: (msg) => `Error: ${msg}`,
      logHintOff: "companion.log is disabled (enable debug above to trace per-app decisions).",
      logHintOn: "Showing module status.log and companion.log tail.",
      noCompanionLog: "(companion.log is empty)",
      noStatusLog: "(status.log is empty)",
      mockNotice: "Preview mode (window.ksu unavailable)",
      confLabels: {
        sync_omk: ["Sync OMK config.toml", "Keep [device].manufacturer aligned with active RKP keybox."],
        protect_gms: ["Protect GMS Phenotype", "Restore stock OEM brand inside GMS main & :persistent for Magic Cue locales."],
        protect_pixel: ["Protect Pixel System Apps", "Dynamically restore out-of-scope Pixel apps (Google VPN, Camera, PCS, Satellite)."],
        restore_all_apps: ["Restore all non-protected apps to stock OEM", "Enabled by default: restore stock OEM across user and system apps, while keeping preset detectors, Play Integrity, scoped Play Store, and GMS/Pixel rules protected. Use Keep RKP to exempt extra apps."],
        restore_unscoped: ["Sync unscoped apps with OMK/TS target list", "Off by default (opt-in): when enabled, apps outside OMK scoop / TrickyStore target.txt restore stock OEM while in-scope apps keep RKP."],
        spoof_vendor: ["Override vendor manufacturer", "Also override ro.product.vendor.manufacturer (keep off unless specifically needed)."],
        debug: ["Companion debug log", "Trace per-app policy decisions to /data/adb/rkp_scope/companion.log."],
      },
      kvLabels: {
        provider: "Keystore Provider",
        rkp_mfr: "RKP map[3] Mfr",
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
      navSettings: "設定・ログ",
      active: "有効",
      inactive: "停止中",
      hotApply: "即時適用",
      scanApps: "Pixel アプリ再スキャン",
      searchPlaceholder: "アプリ名・パッケージ名・UIDで検索...",
      filterAll: "すべて",
      filterDetector: "検出",
      filterScope: "スコープ",
      filterCustom: "カスタム",
      filterUser: "ユーザー",
      filterPixel: "Google",
      filterSystem: "システム",
      ovIdentityTitle: "メーカー整合状態",
      ovScopeTitle: "Keystore スコープと同期状況",
      ovScopeDesc: "起動時に Keystore のルーティング設定を参照し、System KeyMint 側のアプリのみ純正メーカー名を自動復元します。",
      ovActionsTitle: "クイック操作",
      ovActionsDesc: "RKP keybox の再読込、OMK 同期、Pixel ルール更新を実行します。新しいメーカー名を反映するには、実行中のアプリを強制停止してください。",
      cfgTitle: "モジュール設定",
      cfgDesc: "/data/adb/rkp_scope/user.conf に保存し、即時反映します。",
      confDirtyNote: "未保存の変更があります。「保存して適用」をタップして反映してください。",
      saveConf: "保存して適用",
      resetConf: "既定値に戻す",
      resetLists: (n) => `カスタム解除 (${n})`,
      confirmResetConf: "モジュール設定を v1.3.0 の既定値（非保護アプリの一括純正復元オン・OMK/TS スコープ連動オフ）に戻して適用しますか？",
      confirmResetLists: (n) => `user_full / user_stealth / user_keep に登録された ${n} 件のカスタム指定をすべて解除して自動ルールに戻しますか？`,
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
      loadingApps: "インストール済みアプリを読み込み中...",
      emptyApps: "条件に一致するアプリがありません。",
      resetFilter: "フィルタをリセット",
      batchMode: "一括選択",
      batchDone: "完了",
      batchCount: (sel, eligible) => `${sel} 件選択中（対象 ${eligible} 件）`,
      selectAll: "すべて選択",
      invertSelection: "選択反転",
      clearSelection: "選択解除",
      batchFull: "完全",
      batchStealth: "Java",
      batchKeep: "RKP維持",
      batchDefault: "既定",
      batchRestartTitle: (n) => `${n} 件の設定を更新しました`,
      batchRestartDesc: "変更したアプリをまとめて強制停止して反映します（システム中核や Root 管理アプリは除外）。",
      batchRestartBtn: "変更アプリを停止",
      confirmBatchRisk: (total, mode, detCnt, scopeCnt, protCnt) =>
        `${total} 件のアプリに「${mode}」を一括適用しますか？\n\n検出アプリ ${detCnt} 件・Keystore スコープ対象 ${scopeCnt} 件・GMS/Pixel 保護対象 ${protCnt} 件が含まれています。これらを上書きすると構成証明の不整合を招く恐れがあります。続行しますか？`,
      confirmBatchKeepProtected: (total, protCnt) =>
        `${total} 件のアプリに「RKP維持 (keep)」を適用しますか？\n\nGMS/Pixel 保護対象 ${protCnt} 件が含まれています。自動保護ルールが上書きされます。続行しますか？`,
      confirmBatchPlain: (total, mode, sysCnt) =>
        sysCnt > 0
          ? `システムアプリ ${sysCnt} 件を含む ${total} 件に「${mode}」を適用しますか？`
          : `選択中の ${total} 件に「${mode}」を適用しますか？`,
      toastBatchSaved: (total, mode) => `${total} 件を ${mode} に更新しました。対象アプリを再起動すると反映されます。`,
      toastBatchRestarted: (stopped, skipped) =>
        skipped > 0
          ? `${stopped} 件を強制停止しました（保護対象 ${skipped} 件スキップ）。`
          : `${stopped} 件を強制停止しました。`,
      rootBannerTitle: "Root 管理アプリの表示名が変化していますか？",
      rootBannerDesc: (pkgs) => `純正表示へ戻す候補: ${pkgs}`,
      rootBannerBtn: (mfr) => `${mfr || "純正"} に戻す`,
      badgeCustomFull: (mfr) => `カスタム: 完全復元 (${mfr || "純正"})`,
      badgeCustomStealth: "カスタム: Java のみ復元",
      badgeCustomKeep: "カスタム: RKP 維持",
      badgeGms: "自動: GMS Phenotype",
      badgePixelSys: "自動: Pixel (System KeyMint)",
      badgePixelRkp: "自動: Pixel (RKP 証明)",
      badgeUnscopedAuto: (mfr) => `同期: スコープ外 (${mfr || "純正"})`,
      badgeAllAuto: (mfr) => `自動: 純正 (${mfr || "OEM"})`,
      badgeInScope: "Keystore スコープ対象",
      badgeDetector: "検出アプリ (RKP 維持)",
      badgeLocked: "保護対象プロセス",
      badgeGlobal: (mfr) => `既定 (${mfr || "RKP"})`,
      modeDefaultTitle: "既定ポリシーに従う",
      modeDefaultDesc: "個別リストから削除し、Pixel/GMS ルールおよびモジュールの既定設定に従います。",
      modeDefaultDescDetector: "プリセット検出アプリのため、フックなしで自動的に RKP メーカー値を維持します。",
      modeDefaultDescVendingScope: "Keystore スコープ内の Play ストアのため、フックなしで RKP メーカー値を維持します。",
      modeDefaultDescAllAuto: "一括純正復元が有効のため、非保護アプリとして自動的に純正メーカーへ復元されます。",
      modeDefaultDescUnscoped: (inScope) => inScope
        ? "OMK/TS 対象リスト内のため、フックなしで RKP メーカー値を維持します。"
        : "Keystore 連動が有効で OMK/TS 対象外のため、自動的に純正メーカーへ復元されます。",
      modeFullTitle: "純正メーカーを完全復元 (Native + Java)",
      modeFullDesc: "user_full.list に追加し、システムプロパティと android.os.Build の両方を純正メーカーへ戻します。",
      modeStealthTitle: "Java Build のみ復元 (ステルス)",
      modeStealthDesc: "user_stealth.list に追加し、PLT フックを残さず Build フィールドのみ書き換えて即座にアンロードします。",
      modeKeepTitle: "RKP を強制維持 (フックなし)",
      modeKeepDesc: "user_keep.list に追加し、自動純正復元から除外してフックなしで RKP メーカー値を維持します。",
      warnDetector: "警告: 検出アプリまたは Keystore スコープ内のアプリです。純正へ戻すと RKP 証明書との不整合を招く恐れがあります。",
      confirmDetector: "検出系または Keystore スコープ対象アプリです。純正メーカーに戻すと検証で不整合になる可能性があります。続行しますか？",
      confirmKeepProtected: "GMS/Pixel の自動保護ルールが設定されています。RKP 維持にすると自動保護が無効になります。続行しますか？",
      lockedNote: "Play Integrity / DroidGuard ワーカーは安全のため変更不可に固定されています。",
      inScopeNote: (prov) => `${prov || "Keystore"} の対象リストに含まれています（RKP keybox 側で処理）。`,
      outScopeNote: "Keystore 対象外です（実機ハードウェアの System KeyMint にフォールバックします）。",
      toastSaved: "設定を保存しました。アプリを再起動すると反映されます。",
      toastConfSaved: "設定を保存して適用しました。",
      hotApplied: "即時適用が完了しました。",
      toastScanned: "Pixel スコープを再スキャンしました。",
      toastRestarted: (pkg) => `${pkg} を強制停止しました。`,
      toastCleared: "companion.log を消去しました。",
      toastLogCopied: "ログをクリップボードにコピーしました。",
      toastError: (msg) => `エラー: ${msg}`,
      logHintOff: "companion.log は現在無効です（debug を有効にすると判定履歴が記録されます）。",
      logHintOn: "status.log と companion.log の最新行を表示しています。",
      noCompanionLog: "(companion.log は空です)",
      noStatusLog: "(status.log は空です)",
      mockNotice: "プレビューモード (window.ksu 未接続)",
      confLabels: {
        sync_omk: ["OMK config.toml を自動同期", "[device].manufacturer を RKP keybox に自動一致させます。"],
        protect_gms: ["GMS Phenotype 保護", "Magic Cue 等の地域制限回避のため GMS 本体と :persistent に純正メーカー名を復元します。"],
        protect_pixel: ["Pixel 純正アプリ保護", "Google VPN・カメラ・PCS・衛星通信等のスコープ外アプリを自動復元します。"],
        restore_all_apps: ["非保護アプリをすべて純正復元", "既定で有効: 検出アプリ・Play Integrity・スコープ内 Play ストア・GMS/Pixel ルールを除き、ユーザー・システムアプリを自動で純正メーカーへ戻します（例外は RKP 維持を指定）。"],
        restore_unscoped: ["OMK/TS スコープ外アプリを連動復元", "既定でオフ: 有効時は OMK scoop / target.txt 対象外を純正復元し、対象内は RKP を維持します。"],
        spoof_vendor: ["vendor メーカーも上書き", "ro.product.vendor.manufacturer も同時に書き換えます（通常はオフ推奨）。"],
        debug: ["デバッグログ記録", "各プロセスの判定結果を /data/adb/rkp_scope/companion.log へ記録します。"],
      },
      kvLabels: {
        provider: "プロバイダ",
        rkp_mfr: "RKP map[3]",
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
    protect_gms: "1",
    protect_pixel: "1",
    spoof_vendor: "0",
    restore_unscoped: "0",
    restore_all_apps: "1",
    debug: "0",
  };

  const state = {
    lang: navigator.language && navigator.language.toLowerCase().startsWith("ja") ? "ja" : "en",
    modDir: "/data/adb/modules/rkp_scope",
    tab: "apps",
    filter: "all",
    search: "",
    renderLimit: 80,
    multiSelect: false,
    modeBusy: false,
    batchBusy: false,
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
      detectorsSet: new Set(DEFAULT_DETECTOR_PACKAGES),
      statusLog: "",
    },
    companionLog: null,
    packages: [],
    cbSeq: 0,
  };

  const t = () => STRINGS[state.lang] || STRINGS.en;
  const appLabelCollator = new Intl.Collator();

  function shellQuote(val) {
    return `'${String(val).replace(/'/g, `'\\''`)}'`;
  }

  function execRoot(cmd) {
    return new Promise((resolve, reject) => {
      if (!window.ksu || typeof window.ksu.exec !== "function") {
        reject(new Error("window.ksu unavailable"));
        return;
      }
      const cbName = `__rkpScopeCb_${++state.cbSeq}`;
      window[cbName] = (code, stdout, stderr) => {
        try {
          delete window[cbName];
        } catch (_) {
          window[cbName] = undefined;
        }
        if (Number(code) === 0) {
          resolve(stdout || "");
        } else {
          reject(new Error((stderr || stdout || `exit ${code}`).trim()));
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
    el.classList.remove("hidden");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => el.classList.add("hidden"), 2600);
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
      const [pkg, sysFlag, uidRaw] = ln.split("\t");
      const uidNum = uidRaw && /^\d+$/.test(uidRaw.trim()) ? Number(uidRaw.trim()) : null;
      if (pkg) {
        out.push({ packageName: pkg.trim(), appLabel: pkg.trim(), isSystem: sysFlag === "1", uid: uidNum });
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
    const isLocked = LOCKED_PROCESSES.has(pkg);
    const isRootMgr = ROOT_MANAGERS.has(pkg);

    let priority = 3;
    if (customMode !== "default") priority = 0;
    else if (isRootMgr) priority = 1;
    else if (isDetector) priority = 1.5;
    else if (!pkgObj.isSystem) priority = 2;
    else if (isGms || isPixel) priority = 2.5;

    return { customMode, inScope, isPixel, isGms, isDetector, isLocked, isRootMgr, priority };
  }

  function renderHeaderAndHero() {
    const strings = t();
    const s = state.snapshot;
    const active = s.runtime.active === "1";
    const rkp = s.runtime.rkp_mfr || "";
    const stock = s.runtime.stock_mfr || "";

    document.getElementById("version-badge").textContent = s.modprop.version ? `v${s.modprop.version}` : "v1.3.0";
    document.getElementById("lang-btn").textContent = state.lang === "ja" ? "日本語" : "EN";
    document.getElementById("header-status-line").textContent = window.ksu
      ? `${s.runtime.provider || "auto"} · ${active ? strings.active : strings.inactive}`
      : strings.mockNotice;

    const pill = document.getElementById("hero-state-pill");
    pill.textContent = active ? strings.active : strings.inactive;
    pill.className = `pill ${active ? "pill-ok" : "pill-muted"}`;

    document.getElementById("hero-headline").textContent = active ? strings.heroHeadline(rkp, stock) : strings.heroInactive;
    document.getElementById("btn-hot-apply-top").textContent = strings.hotApply;

    const restoreUnscoped = s.conf.restore_unscoped === "1" && s.scopeMode !== "none";
    const restoreAllApps = s.conf.restore_all_apps === "1";
    const defaultPolicyTag = restoreUnscoped
      ? `Unscoped=${stock || "Stock"}`
      : (restoreAllApps ? `All=${stock || "Stock"}` : `Default=${rkp || "RKP"}`);
    const customTotal = s.fullSet.size + s.stealthSet.size + s.keepSet.size;

    const meta = document.getElementById("hero-meta");
    meta.textContent = "";
    const tags = [
      `OMK=${s.omkMfr || "-"}`,
      `GMS=${s.gmsRules.size}`,
      `Pixel=${s.pixelRules.size}`,
      defaultPolicyTag,
      `Custom=${customTotal}`,
    ];
    for (const tag of tags) {
      const span = document.createElement("span");
      span.className = "hero-tag";
      span.textContent = tag;
      meta.appendChild(span);
    }

    const banner = document.getElementById("root-mgr-banner");
    const installedRootMgrs = state.packages
      .map((p) => p.packageName)
      .filter((pkg) =>
        ROOT_MANAGERS.has(pkg) &&
        !s.fullSet.has(pkg) &&
        !s.stealthSet.has(pkg) &&
        !s.keepSet.has(pkg) &&
        !isPkgInProviderScope(pkg)
      );

    if (!restoreUnscoped && !restoreAllApps && active && rkp && rkp !== stock && installedRootMgrs.length > 0) {
      banner.classList.remove("hidden");
      document.getElementById("root-banner-title").textContent = strings.rootBannerTitle;
      document.getElementById("root-banner-desc").textContent = strings.rootBannerDesc(installedRootMgrs.join(", "));
      document.getElementById("root-banner-action").textContent = strings.rootBannerBtn(stock);
      banner.dataset.targets = JSON.stringify(installedRootMgrs);
    } else {
      banner.classList.add("hidden");
    }
  }

  function renderFilterChips() {
    const strings = t();
    const counts = { all: 0, detector: 0, scope: 0, custom: 0, user: 0, pixel: 0, system: 0 };
    for (const pkgObj of state.packages) {
      const info = classifyApp(pkgObj);
      counts.all++;
      if (info.isDetector) counts.detector++;
      if (info.inScope) counts.scope++;
      if (info.customMode !== "default") counts.custom++;
      if (pkgObj.isSystem) counts.system++;
      else counts.user++;
      if (info.isPixel || info.isGms) counts.pixel++;
    }
    const labels = {
      all: `${strings.filterAll} (${counts.all})`,
      detector: `${strings.filterDetector} (${counts.detector})`,
      scope: `${strings.filterScope} (${counts.scope})`,
      custom: `${strings.filterCustom} (${counts.custom})`,
      user: `${strings.filterUser} (${counts.user})`,
      pixel: `${strings.filterPixel} (${counts.pixel})`,
      system: `${strings.filterSystem} (${counts.system})`,
    };
    document.querySelectorAll(".filter-chip").forEach((btn) => {
      const f = btn.dataset.filter;
      btn.textContent = labels[f] || f;
      btn.classList.toggle("active", state.filter === f);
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
    const count = state.pendingRestartPkgs.length;
    if (count === 0 || state.multiSelect) {
      banner.classList.add("hidden");
      return;
    }
    banner.classList.remove("hidden");
    document.getElementById("batch-restart-title").textContent = strings.batchRestartTitle(count);
    document.getElementById("batch-restart-desc").textContent = strings.batchRestartDesc;
    const btn = document.getElementById("btn-batch-restart");
    btn.textContent = strings.batchRestartBtn;
    btn.disabled = state.batchBusy;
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

    document.getElementById("batch-bar").classList.toggle("hidden", !inAppsMulti);
    document.getElementById("batch-action-bar").classList.toggle("hidden", !inAppsMulti);
    document.querySelector(".bottom-nav").classList.toggle("hidden", inAppsMulti);
    renderBatchRestartBanner();

    if (!inAppsMulti) return;

    const filtered = filteredOpt || getFilteredPackages();
    let eligible = 0;
    for (const item of filtered) {
      if (!item.info.isLocked) eligible++;
    }
    document.getElementById("batch-count").textContent = strings.batchCount(state.selectedPkgs.size, eligible);
    document.getElementById("btn-select-all").textContent = strings.selectAll;
    document.getElementById("btn-invert-sel").textContent = strings.invertSelection;
    document.getElementById("btn-clear-sel").textContent = strings.clearSelection;

    const fullBtn = document.getElementById("btn-batch-full");
    const stealthBtn = document.getElementById("btn-batch-stealth");
    const keepBtn = document.getElementById("btn-batch-keep");
    const defaultBtn = document.getElementById("btn-batch-default");
    fullBtn.textContent = strings.batchFull;
    stealthBtn.textContent = strings.batchStealth;
    keepBtn.textContent = strings.batchKeep;
    defaultBtn.textContent = strings.batchDefault;

    const noneSelected = state.selectedPkgs.size === 0 || state.batchBusy;
    fullBtn.disabled = noneSelected;
    stealthBtn.disabled = noneSelected;
    keepBtn.disabled = noneSelected;
    defaultBtn.disabled = noneSelected;
    document.getElementById("btn-select-all").disabled = state.batchBusy || eligible === 0;
    document.getElementById("btn-invert-sel").disabled = state.batchBusy || eligible === 0;
    document.getElementById("btn-clear-sel").disabled = state.batchBusy || state.selectedPkgs.size === 0;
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

  function renderAppsList() {
    const strings = t();
    const rkp = state.snapshot.runtime.rkp_mfr || "RKP";
    const container = document.getElementById("apps-list");
    const moreBtn = document.getElementById("load-more-btn");

    if (state.packagesLoading && state.packages.length === 0) {
      document.getElementById("apps-summary").textContent = strings.loadingApps;
      renderBatchControls([]);
      container.textContent = "";
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const p = document.createElement("p");
      p.textContent = strings.loadingApps;
      empty.appendChild(p);
      container.appendChild(empty);
      moreBtn.classList.add("hidden");
      return;
    }

    const filtered = getFilteredPackages();
    const visible = filtered.slice(0, state.renderLimit);

    document.getElementById("apps-summary").textContent = state.multiSelect
      ? strings.appsCountBatch(visible.length, filtered.length)
      : strings.appsCount(visible.length, filtered.length);
    renderBatchControls(filtered);

    container.textContent = "";

    if (filtered.length === 0) {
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

    const restoreUnscoped = state.snapshot.conf.restore_unscoped === "1" && state.snapshot.scopeMode !== "none";
    const restoreAllApps = state.snapshot.conf.restore_all_apps === "1";
    const stock = state.snapshot.runtime.stock_mfr || "Stock";

    const frag = document.createDocumentFragment();
    for (const { pkgObj, info } of visible) {
      const isSelected = state.multiSelect && !info.isLocked && state.selectedPkgs.has(pkgObj.packageName);
      const card = document.createElement("button");
      card.type = "button";
      card.dataset.pkg = pkgObj.packageName;
      card.className = `app-card${info.customMode !== "default" ? " is-custom" : ""}${isSelected ? " is-selected" : ""}`;
      if (state.multiSelect) {
        card.disabled = info.isLocked;
        card.setAttribute("aria-pressed", isSelected ? "true" : "false");
        card.onclick = () => {
          if (info.isLocked || state.batchBusy) return;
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
      else if (info.customMode === "stealth") addBadge(strings.badgeCustomStealth, "pill-tonal");
      else if (info.customMode === "keep") addBadge(strings.badgeCustomKeep, "pill-tonal");
      else if (info.isLocked) addBadge(strings.badgeLocked, "pill-warn");
      else if (info.isGms) addBadge(strings.badgeGms, "pill-ok");
      else if (info.isPixel) {
        addBadge(info.inScope ? strings.badgePixelRkp : strings.badgePixelSys, "pill-ok");
      } else if (info.isDetector) {
        addBadge(strings.badgeDetector, "pill-warn");
      } else if (restoreUnscoped) {
        if (!info.inScope) addBadge(strings.badgeUnscopedAuto(stock), "pill-ok");
        else addBadge(strings.badgeGlobal(rkp), "pill-muted");
      } else if (restoreAllApps) {
        if (pkgObj.packageName === "com.android.vending" && info.inScope) addBadge(strings.badgeGlobal(rkp), "pill-muted");
        else addBadge(strings.badgeAllAuto(stock), "pill-ok");
      } else {
        addBadge(strings.badgeGlobal(rkp), "pill-muted");
      }

      if (info.inScope) addBadge(strings.badgeInScope, "pill-tonal");

      body.append(title, pkgLine, badges);
      card.appendChild(body);
      if (state.multiSelect) {
        const chk = document.createElement("span");
        chk.className = "app-check";
        chk.setAttribute("aria-hidden", "true");
        if (isSelected) chk.appendChild(makeCheckIconSvg());
        card.appendChild(chk);
      }
      frag.appendChild(card);
    }
    container.appendChild(frag);

    moreBtn.textContent = strings.showMore;
    moreBtn.classList.toggle("hidden", visible.length >= filtered.length);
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

    const fillGrid = (elId, items) => {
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
    };

    fillGrid("ov-identity-grid", [
      [strings.kvLabels.provider, s.runtime.provider || "-"],
      [strings.kvLabels.rkp_mfr, s.runtime.rkp_mfr || "-"],
      [strings.kvLabels.stock_mfr, s.runtime.stock_mfr || "-"],
      [strings.kvLabels.stock_attest, s.runtime.stock_attest_mfr || "-"],
      [strings.kvLabels.prop_mfr, s.props["ro.product.manufacturer"] || "-"],
      [strings.kvLabels.prop_attest, s.props["ro.product.manufacturer_for_attestation"] || "-"],
    ]);

    fillGrid("ov-scope-grid", [
      [strings.kvLabels.omk_mfr, s.omkMfr || "-"],
      [strings.kvLabels.scope_mode, s.scopeMode],
      [strings.kvLabels.rules_count, String(s.gmsRules.size + s.pixelRules.size)],
      [strings.kvLabels.custom_count, `${s.fullSet.size} full / ${s.stealthSet.size} stealth / ${s.keepSet.size} keep`],
    ]);
  }

  function updateConfDirtyState() {
    const strings = t();
    const inputs = document.querySelectorAll("#cfg-list input[data-conf-key]");
    const dirty = Array.from(inputs).some((el) => el.checked !== el.defaultChecked);
    const bar = document.getElementById("conf-dirty-bar");
    bar.textContent = strings.confDirtyNote;
    bar.classList.toggle("hidden", !dirty);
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

    const list = document.getElementById("cfg-list");
    const edits = new Map();
    list.querySelectorAll("input[data-conf-key]").forEach((el) => {
      if (el.checked !== el.defaultChecked) edits.set(el.dataset.confKey, el.checked);
    });
    list.textContent = "";
    const keys = [
      "sync_omk",
      "protect_gms",
      "protect_pixel",
      "restore_all_apps",
      "restore_unscoped",
      "spoof_vendor",
      "debug",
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
      input.onchange = updateConfDirtyState;

      row.append(textWrap, input);
      list.appendChild(row);
    }
    updateConfDirtyState();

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
    const riskyRestore = info.isDetector || info.inScope || info.isGms;
    warnEl.textContent = strings.warnDetector;
    warnEl.classList.toggle("hidden", !riskyRestore || info.isLocked);

    const opts = document.getElementById("sheet-options");
    opts.textContent = "";

    const restoreUnscoped = state.snapshot.conf.restore_unscoped === "1" && state.snapshot.scopeMode !== "none";
    const restoreAllApps = state.snapshot.conf.restore_all_apps === "1";

    let defaultDesc = strings.modeDefaultDesc;
    if (!info.isLocked && !info.isGms && !info.isPixel) {
      if (info.isDetector) {
        defaultDesc = strings.modeDefaultDescDetector;
      } else if (restoreUnscoped) {
        defaultDesc = strings.modeDefaultDescUnscoped(info.inScope);
      } else if (restoreAllApps) {
        defaultDesc = (pkgObj.packageName === "com.android.vending" && info.inScope)
          ? strings.modeDefaultDescVendingScope
          : strings.modeDefaultDescAllAuto;
      }
    }

    const choices = [
      ["default", strings.modeDefaultTitle, defaultDesc],
      ["full", strings.modeFullTitle, strings.modeFullDesc],
      ["stealth", strings.modeStealthTitle, strings.modeStealthDesc],
      ["keep", strings.modeKeepTitle, strings.modeKeepDesc],
    ];

    for (const [mode, title, desc] of choices) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `mode-opt${info.customMode === mode ? " selected" : ""}`;
      btn.disabled = state.modeBusy || (info.isLocked && mode !== "default");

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
      opts.appendChild(btn);
    }

    const restartBtn = document.getElementById("sheet-restart-btn");
    restartBtn.textContent = strings.restartApp;
    restartBtn.classList.toggle("hidden", isRestartProtected(pkgObj.packageName));

    document.getElementById("sheet-close-btn").textContent = strings.close;
    document.getElementById("sheet-backdrop").classList.remove("hidden");
  }

  function closeSheet() {
    state.activePkg = null;
    document.getElementById("sheet-backdrop").classList.add("hidden");
  }

  async function selectPackageMode(pkg, mode, confirmMsg) {
    if (state.modeBusy) return;
    const strings = t();
    if (confirmMsg && !window.confirm(confirmMsg)) return;
    state.modeBusy = true;
    document.querySelectorAll(".mode-opt").forEach((btn) => { btn.disabled = true; });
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
      state.modeBusy = false;
      if (state.activePkg) openSheet(state.activePkg);
    }
  }

  async function applyBatchMode(mode) {
    if (state.batchBusy) return;
    const strings = t();
    const targets = Array.from(state.selectedPkgs).filter((pkg) => !LOCKED_PROCESSES.has(pkg));
    if (targets.length === 0) return;

    const pkgMap = new Map(state.packages.map((p) => [p.packageName, p]));
    if (mode === "full" || mode === "stealth") {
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
        if (!window.confirm(strings.confirmBatchRisk(targets.length, mode, detectorCount, inScopeCount, protectedRuleCount))) {
          return;
        }
      } else if (systemCount > 0 || targets.length >= 20) {
        if (!window.confirm(strings.confirmBatchPlain(targets.length, mode, systemCount))) {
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
        if (!window.confirm(strings.confirmBatchPlain(targets.length, mode, systemCount))) {
          return;
        }
      }
    }

    state.batchBusy = true;
    renderBatchControls();
    try {
      if (window.ksu) {
        await execRoot(batchCtrlCmd(mode, targets));
      }
      for (const pkg of targets) {
        state.snapshot.fullSet.delete(pkg);
        state.snapshot.stealthSet.delete(pkg);
        state.snapshot.keepSet.delete(pkg);
        if (mode === "full") state.snapshot.fullSet.add(pkg);
        else if (mode === "stealth") state.snapshot.stealthSet.add(pkg);
        else if (mode === "keep") state.snapshot.keepSet.add(pkg);
      }
      state.pendingRestartPkgs = Array.from(new Set([
        ...state.pendingRestartPkgs,
        ...targets.filter((pkg) => !isRestartProtected(pkg)),
      ]));
      state.multiSelect = false;
      state.selectedPkgs.clear();
      renderAll();
      showToast(strings.toastBatchSaved(targets.length, mode));
    } catch (err) {
      showToast(strings.toastError(err.message));
    } finally {
      state.batchBusy = false;
      renderBatchControls();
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
            }
            if (next.forceRescanPkgs || state.packages.length === 0) {
              state.packagesLoading = true;
              if (state.packages.length === 0) renderAll();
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
              compLog = await execRoot(ctrlCmd(["read-log"])).catch(() => undefined);
            }
          } catch (err) {
            refreshed = false;
            showToast(t().toastError(err.message));
          } finally {
            state.packagesLoading = false;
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
    document.getElementById("app-search").placeholder = strings.searchPlaceholder;
    document.querySelectorAll(".nav-item span[data-i18n]").forEach((el) => {
      const k = el.dataset.i18n;
      if (strings[k]) el.textContent = strings[k];
    });
  }

  function renderAll(compLog) {
    renderStaticI18n();
    renderHeaderAndHero();
    renderFilterChips();
    renderAppsList();
    renderOverview();
    renderSettingsAndLogs(compLog);
  }

  function bindMutation(ids, action) {
    const buttons = ids.map((id) => document.getElementById(id));
    const run = async () => {
      if (buttons.some((btn) => btn.disabled)) return;
      buttons.forEach((btn) => { btn.disabled = true; });
      try {
        await action();
      } catch (err) {
        showToast(t().toastError(err.message));
      } finally {
        buttons.forEach((btn) => { btn.disabled = false; });
      }
    };
    buttons.forEach((btn) => { btn.onclick = run; });
  }

  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.onclick = async () => {
        state.tab = btn.dataset.tab;
        if (state.tab !== "apps" && state.multiSelect) {
          state.multiSelect = false;
          state.selectedPkgs.clear();
        }
        document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b === btn));
        document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${state.tab}`));
        renderBatchControls();
        if (state.tab === "settings" && window.ksu) {
          const comp = await execRoot(ctrlCmd(["read-log"])).catch(() => "");
          renderSettingsAndLogs(comp);
        }
      };
    });

    document.getElementById("lang-btn").onclick = () => {
      state.lang = state.lang === "ja" ? "en" : "ja";
      renderAll();
    };

    document.getElementById("refresh-btn").onclick = () => refreshAll(true, true);

    const searchInput = document.getElementById("app-search");
    const clearBtn = document.getElementById("clear-search");
    let searchTimer;
    searchInput.oninput = () => {
      state.search = searchInput.value;
      state.renderLimit = 80;
      clearBtn.classList.toggle("hidden", !state.search);
      clearTimeout(searchTimer);
      searchTimer = setTimeout(renderAppsList, 150);
    };
    clearBtn.onclick = () => {
      clearTimeout(searchTimer);
      searchInput.value = "";
      state.search = "";
      state.renderLimit = 80;
      clearBtn.classList.add("hidden");
      renderAppsList();
    };

    document.querySelectorAll(".filter-chip").forEach((btn) => {
      btn.onclick = () => {
        state.filter = btn.dataset.filter;
        state.renderLimit = 80;
        renderFilterChips();
        renderAppsList();
      };
    });

    document.getElementById("load-more-btn").onclick = () => {
      state.renderLimit += 100;
      renderAppsList();
    };

    document.getElementById("btn-batch-mode").onclick = () => {
      if (state.batchBusy) return;
      state.multiSelect = !state.multiSelect;
      if (state.multiSelect) {
        closeSheet();
      } else {
        state.selectedPkgs.clear();
      }
      renderAppsList();
    };

    document.getElementById("btn-select-all").onclick = () => {
      if (state.batchBusy) return;
      for (const { pkgObj, info } of getFilteredPackages()) {
        if (!info.isLocked) state.selectedPkgs.add(pkgObj.packageName);
      }
      updateSelectionVisuals();
      renderBatchControls();
    };

    document.getElementById("btn-invert-sel").onclick = () => {
      if (state.batchBusy) return;
      for (const { pkgObj, info } of getFilteredPackages()) {
        if (info.isLocked) continue;
        if (state.selectedPkgs.has(pkgObj.packageName)) state.selectedPkgs.delete(pkgObj.packageName);
        else state.selectedPkgs.add(pkgObj.packageName);
      }
      updateSelectionVisuals();
      renderBatchControls();
    };

    document.getElementById("btn-clear-sel").onclick = () => {
      if (state.batchBusy) return;
      state.selectedPkgs.clear();
      updateSelectionVisuals();
      renderBatchControls();
    };

    document.getElementById("btn-batch-full").onclick = () => applyBatchMode("full");
    document.getElementById("btn-batch-stealth").onclick = () => applyBatchMode("stealth");
    document.getElementById("btn-batch-keep").onclick = () => applyBatchMode("keep");
    document.getElementById("btn-batch-default").onclick = () => applyBatchMode("default");

    document.getElementById("btn-batch-restart").onclick = async () => {
      if (state.batchBusy || state.pendingRestartPkgs.length === 0) return;
      const targets = state.pendingRestartPkgs.slice();
      state.batchBusy = true;
      renderBatchRestartBanner();
      try {
        let stopped = targets.length;
        let skipped = 0;
        if (window.ksu) {
          const out = await execRoot(batchRestartCmd(targets));
          const m = out.match(/stopped=(\d+)\s+skipped=(\d+)/);
          if (m) {
            stopped = Number(m[1]);
            skipped = Number(m[2]);
          }
        }
        state.pendingRestartPkgs = [];
        renderBatchRestartBanner();
        showToast(t().toastBatchRestarted(stopped, skipped));
      } catch (err) {
        showToast(t().toastError(err.message));
      } finally {
        state.batchBusy = false;
        renderBatchRestartBanner();
      }
    };

    document.getElementById("btn-batch-restart-dismiss").onclick = () => {
      state.pendingRestartPkgs = [];
      renderBatchRestartBanner();
    };

    document.getElementById("root-banner-action").onclick = async () => {
      try {
        const targets = JSON.parse(document.getElementById("root-mgr-banner").dataset.targets || "[]");
        if (targets.length === 0) return;
        if (window.ksu) await execRoot(batchCtrlCmd("full", targets));
        for (const pkg of targets) {
          state.snapshot.stealthSet.delete(pkg);
          state.snapshot.keepSet.delete(pkg);
          state.snapshot.fullSet.add(pkg);
        }
        renderAll();
        showToast(t().toastSaved);
      } catch (err) {
        showToast(t().toastError(err.message));
      }
    };

    const clearHotApplyOutput = () => {
      document.querySelectorAll(".hot-apply-output").forEach((el) => {
        el.classList.add("hidden");
        el.textContent = "";
      });
    };

    bindMutation(["btn-hot-apply-top", "btn-hot-apply"], async () => {
      const panels = document.querySelectorAll(".hot-apply-output");
      clearHotApplyOutput();
      try {
        const output = (window.ksu ? (await execRoot(ctrlCmd(["hot-apply"]))).trim() : "") || t().hotApplied;
        panels.forEach((el) => {
          el.classList.remove("hidden");
          el.textContent = output;
        });
        await refreshAll(true);
      } catch (err) {
        const msg = err?.message || String(err);
        panels.forEach((el) => {
          el.classList.remove("hidden");
          el.textContent = msg;
        });
        throw err;
      }
    });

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
      if (window.ksu) {
        await execRoot(ctrlCmd([
          "set-conf",
          vals.sync_omk || "1",
          vals.protect_gms || "1",
          vals.protect_pixel || "1",
          vals.spoof_vendor || "0",
          vals.debug || "0",
          vals.restore_unscoped || "0",
          vals.restore_all_apps || "1",
        ]));
      }
      Object.assign(state.snapshot.conf, vals);
      document.querySelectorAll("#cfg-list input[data-conf-key]").forEach((el) => {
        el.defaultChecked = vals[el.dataset.confKey] === "1";
      });
      if (await refreshAll(true)) showToast(t().toastConfSaved);
    });

    bindMutation(["btn-reset-conf"], async () => {
      const strings = t();
      if (!window.confirm(strings.confirmResetConf)) return;
      clearHotApplyOutput();
      if (window.ksu) await execRoot(ctrlCmd(["reset-conf"]));
      Object.assign(state.snapshot.conf, DEFAULT_CONF);
      document.querySelectorAll("#cfg-list input[data-conf-key]").forEach((el) => {
        el.checked = el.defaultChecked;
      });
      if (await refreshAll(true)) showToast(t().toastResetConf);
    });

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

    document.getElementById("btn-clear-log").onclick = async () => {
      try {
        if (window.ksu) await execRoot(ctrlCmd(["clear-log"]));
        renderSettingsAndLogs("");
        showToast(t().toastCleared);
      } catch (err) {
        showToast(t().toastError(err.message));
      }
    };

    document.getElementById("sheet-close-btn").onclick = closeSheet;
    document.getElementById("sheet-backdrop").onclick = (ev) => {
      if (ev.target.id === "sheet-backdrop") closeSheet();
    };
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && state.activePkg) closeSheet();
    });

    document.getElementById("sheet-restart-btn").onclick = async () => {
      if (!state.activePkg) return;
      const pkg = state.activePkg.packageName;
      if (isRestartProtected(pkg)) return;
      try {
        if (window.ksu) await execRoot(ctrlCmd(["restart-app", pkg]));
        showToast(t().toastRestarted(pkg));
      } catch (err) {
        showToast(t().toastError(err.message));
      }
    };
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    refreshAll(true);
  });
})();
