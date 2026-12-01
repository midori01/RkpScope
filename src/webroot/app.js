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

  const LOCKED_PROCESSES = new Set([
    "com.google.android.gms.unstable",
  ]);

  const DETECTOR_PACKAGES = new Set([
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
  ]);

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
      filterCustom: "Custom",
      filterUser: "User",
      filterPixel: "Pixel / GMS",
      filterSystem: "System",
      ovIdentityTitle: "Runtime Manufacturer State",
      ovScopeTitle: "Keystore Scope & Alignment",
      ovScopeDesc: "RKP Scope inspects your Keystore routing rules at launch so System KeyMint callers restore stock OEM while in-scope apps keep the RKP attestation ID.",
      ovActionsTitle: "Live Actions",
      ovActionsDesc: "Re-read keybox map[3], refresh OMK alignment, and regenerate Pixel scope rules without rebooting.",
      cfgTitle: "Module Configuration",
      cfgDesc: "Saved to /data/adb/rkp_scope/user.conf and immediately applied via hot-apply.",
      saveConf: "Save & Apply",
      logTitle: "Logs",
      refreshLog: "Refresh",
      clearLog: "Clear",
      close: "Close",
      restartApp: "Stop & Restart App",
      heroInactive: "No active RKP map[3] manufacturer",
      heroHeadline: (rkp, stock) => `${rkp || "-"} RKP -> Stock ${stock || "-"}`,
      appsCount: (shown, total) => `Showing ${shown} of ${total} apps (tap any app to configure)`,
      appsCountBatch: (shown, total) => `Showing ${shown} of ${total} apps (tap card to select)`,
      showMore: "Show more apps",
      batchMode: "Multi-select",
      batchDone: "Done",
      batchCount: (sel, eligible) => `${sel} selected · ${eligible} in filter`,
      selectAll: "Select All",
      invertSelection: "Invert",
      clearSelection: "Clear",
      batchFull: "Full (Google)",
      batchStealth: "Stealth (Java)",
      batchDefault: "Default",
      confirmBatchRisk: (total, mode, detCnt, scopeCnt, protCnt) =>
        `Apply "${mode}" to ${total} app(s)?\n\nIncludes ${detCnt} detector(s), ${scopeCnt} Keystore-scoped app(s), and ${protCnt} GMS/Pixel protected app(s). Overriding those can cause attestation or Play Integrity mismatches. Continue?`,
      confirmBatchPlain: (total, mode, sysCnt) =>
        sysCnt > 0
          ? `Apply "${mode}" to ${total} app(s), including ${sysCnt} system app(s)?`
          : `Apply "${mode}" to ${total} selected app(s)?`,
      toastBatchSaved: (total, mode) => `Updated ${total} app(s) -> ${mode}. Force-stop changed apps to apply.`,
      rootBannerTitle: "Root manager shows spoofed brand?",
      rootBannerDesc: (pkgs) => `Restore stock OEM display in: ${pkgs}`,
      rootBannerBtn: "Restore Google",
      badgeCustomFull: "Custom: Full (Google)",
      badgeCustomStealth: "Custom: Stealth (Java)",
      badgeGms: "Auto: GMS Phenotype",
      badgePixelSys: "Auto: Pixel (System KeyMint)",
      badgePixelRkp: "Auto: Pixel (RKP Attest)",
      badgeUnscopedAuto: "Sync: Unscoped (Google)",
      badgeUnscopedWarn: "Not in Scope! (Warning)",
      badgeInScope: "In Keystore Scope",
      badgeDetector: "Detector (Keep RKP)",
      badgeLocked: "Protected Worker",
      badgeGlobal: (mfr) => `Default (${mfr || "RKP"})`,
      modeDefaultTitle: "Default Scope Policy",
      modeDefaultDesc: "Follow automatic Pixel/GMS rules and Keystore sync policy (or keep global RKP with zero Zygisk hook).",
      modeDefaultDescUnscoped: (inScope) => inScope
        ? "Currently inside OMK/TS target list: stays on RKP manufacturer with zero Zygisk hooks."
        : "Sync mode active: automatically restores stock OEM because this app is outside your OMK/TS target list.",
      modeFullTitle: "Restore Stock OEM (Full: Native + Java)",
      modeFullDesc: "Write package to user_full.list. Restores ro.product.manufacturer, manufacturer_for_attestation, and android.os.Build.* to stock.",
      modeStealthTitle: "Restore Java Build Only (Stealth)",
      modeStealthDesc: "Write package to user_stealth.list. Updates android.os.Build.* after specialize and calls dlclose immediately without PLT hooks.",
      warnDetector: "Warning: this app is a detector or currently routed inside your Keystore scope. Restoring stock OEM here can cause RKP manufacturer mismatch!",
      confirmDetector: "This app looks like a detector or is inside your Keystore scope. Restoring stock OEM may break attestation consistency checks. Continue anyway?",
      lockedNote: "Play Integrity / DroidGuard workers are permanently excluded in native policy for safety.",
      inScopeNote: (prov) => `Detected inside ${prov || "Keystore"} target list (attestation uses RKP keybox).`,
      outScopeNote: "Outside Keystore target list (Keystore calls fall back to hardware System KeyMint).",
      toastSaved: "Updated rule. Force-stop app to apply.",
      toastConfSaved: "Configuration saved and applied.",
      toastHotApplied: "Hot-apply completed.",
      toastScanned: "Pixel app scope rescanned.",
      toastRestarted: (pkg) => `Force-stopped ${pkg}.`,
      toastCleared: "Companion log cleared.",
      toastError: (msg) => `Error: ${msg}`,
      logHintOff: "companion.log is disabled (enable debug above to trace per-app decisions).",
      logHintOn: "Showing module status.log and companion.log tail.",
      noCompanionLog: "(companion.log is empty)",
      noStatusLog: "(status.log is empty)",
      mockNotice: "Preview mode (window.ksu unavailable)",
      confLabels: {
        sync_omk: ["Sync OMK config.toml", "Keep [device].manufacturer aligned with active RKP keybox."],
        protect_gms: ["Protect GMS Phenotype", "Restore Google brand inside GMS main & :persistent for Magic Cue locales."],
        protect_pixel: ["Protect Pixel System Apps", "Dynamically restore out-of-scope Pixel apps (Google VPN, Camera, PCS, Satellite)."],
        restore_unscoped: ["Restore all unscoped apps to stock OEM", "Sync with OMK scoop / TrickyStore target.txt (enabled by default): apps outside Keystore scope restore stock OEM (Play Integrity, GMS Phenotype, and Pixel in-scope rules remain protected)."],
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
      filterCustom: "カスタム",
      filterUser: "ユーザー",
      filterPixel: "Pixel / GMS",
      filterSystem: "システム",
      ovIdentityTitle: "メーカー整合状態",
      ovScopeTitle: "Keystore スコープと同期状況",
      ovScopeDesc: "起動時に Keystore のルーティング設定を参照し、System KeyMint 側のアプリのみ純正メーカー名を自動復元します。",
      ovActionsTitle: "クイック操作",
      ovActionsDesc: "再起動せずに RKP keybox の再読込、OMK 同期、Pixel ルール更新を実行します。",
      cfgTitle: "モジュール設定",
      cfgDesc: "/data/adb/rkp_scope/user.conf に保存し、即時反映します。",
      saveConf: "保存して適用",
      logTitle: "動作ログ",
      refreshLog: "更新",
      clearLog: "消去",
      close: "閉じる",
      restartApp: "アプリを強制停止",
      heroInactive: "有効な RKP map[3] が見つかりません",
      heroHeadline: (rkp, stock) => `RKP: ${rkp || "-"} / 純正: ${stock || "-"}`,
      appsCount: (shown, total) => `${total} 件中 ${shown} 件を表示（タップして個別設定）`,
      appsCountBatch: (shown, total) => `${total} 件中 ${shown} 件を表示（タップして選択）`,
      showMore: "さらに表示",
      batchMode: "一括選択",
      batchDone: "完了",
      batchCount: (sel, eligible) => `${sel} 件選択中（対象 ${eligible} 件）`,
      selectAll: "すべて選択",
      invertSelection: "選択反転",
      clearSelection: "選択解除",
      batchFull: "完全復元 (Full)",
      batchStealth: "Javaのみ (Stealth)",
      batchDefault: "既定に戻す",
      confirmBatchRisk: (total, mode, detCnt, scopeCnt, protCnt) =>
        `${total} 件のアプリに「${mode}」を一括適用しますか？\n\n検出アプリ ${detCnt} 件・Keystore スコープ対象 ${scopeCnt} 件・GMS/Pixel 保護対象 ${protCnt} 件が含まれています。これらを上書きすると構成証明の不整合を招く恐れがあります。続行しますか？`,
      confirmBatchPlain: (total, mode, sysCnt) =>
        sysCnt > 0
          ? `システムアプリ ${sysCnt} 件を含む ${total} 件に「${mode}」を適用しますか？`
          : `選択中の ${total} 件に「${mode}」を適用しますか？`,
      toastBatchSaved: (total, mode) => `${total} 件を ${mode} に更新しました。対象アプリを再起動すると反映されます。`,
      rootBannerTitle: "Root 管理アプリの表示名が変化していますか？",
      rootBannerDesc: (pkgs) => `純正表示へ戻す候補: ${pkgs}`,
      rootBannerBtn: "Google に戻す",
      badgeCustomFull: "カスタム: 完全復元 (Google)",
      badgeCustomStealth: "カスタム: Java のみ復元",
      badgeGms: "自動: GMS Phenotype",
      badgePixelSys: "自動: Pixel (System KeyMint)",
      badgePixelRkp: "自動: Pixel (RKP 証明)",
      badgeUnscopedAuto: "同期: スコープ外 (Google)",
      badgeUnscopedWarn: "スコープ外検出アプリ！(注意)",
      badgeInScope: "Keystore スコープ対象",
      badgeDetector: "検出アプリ (RKP 維持)",
      badgeLocked: "保護対象プロセス",
      badgeGlobal: (mfr) => `既定 (${mfr || "RKP"})`,
      modeDefaultTitle: "既定ポリシーに従う",
      modeDefaultDesc: "個別リストから削除し、Pixel/GMS ルールおよび Keystore 同期設定に従います。",
      modeDefaultDescUnscoped: (inScope) => inScope
        ? "OMK/TS 対象リスト内のため、フックなしで RKP メーカー値を維持します。"
        : "一括復元が有効で OMK/TS 対象外のため、自動的に純正メーカーへ復元されます。",
      modeFullTitle: "純正メーカーを完全復元 (Native + Java)",
      modeFullDesc: "user_full.list に追加し、システムプロパティと android.os.Build の両方を純正メーカーへ戻します。",
      modeStealthTitle: "Java Build のみ復元 (ステルス)",
      modeStealthDesc: "user_stealth.list に追加し、PLT フックを残さず Build フィールドのみ書き換えて即座にアンロードします。",
      warnDetector: "警告: 検出アプリまたは Keystore スコープ内のアプリです。純正へ戻すと RKP 証明書との不整合を招く恐れがあります。",
      confirmDetector: "検出系または Keystore スコープ対象アプリです。純正メーカーに戻すと検証で不整合になる可能性があります。続行しますか？",
      lockedNote: "Play Integrity / DroidGuard ワーカーは安全のため変更不可に固定されています。",
      inScopeNote: (prov) => `${prov || "Keystore"} の対象リストに含まれています（RKP keybox 側で処理）。`,
      outScopeNote: "Keystore 対象外です（実機ハードウェアの System KeyMint にフォールバックします）。",
      toastSaved: "設定を保存しました。アプリを再起動すると反映されます。",
      toastConfSaved: "設定を保存して適用しました。",
      toastHotApplied: "即時適用が完了しました。",
      toastScanned: "Pixel スコープを再スキャンしました。",
      toastRestarted: (pkg) => `${pkg} を強制停止しました。`,
      toastCleared: "companion.log を消去しました。",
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
        restore_unscoped: ["スコープ外アプリを自動復元 (OMK/TS 連動)", "OMK scoop / target.txt 未登録の一般アプリを自動で純正メーカーへ戻します（既定で有効・GMS・Pixel 境界・Play Integrity 保護は維持）。"],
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

  const state = {
    lang: navigator.language && navigator.language.toLowerCase().startsWith("ja") ? "ja" : "en",
    modDir: "/data/adb/modules/rkp_scope",
    tab: "apps",
    filter: "all",
    search: "",
    renderLimit: 80,
    multiSelect: false,
    batchBusy: false,
    selectedPkgs: new Set(),
    activePkg: null,
    snapshot: {
      modprop: {},
      runtime: {},
      conf: { sync_omk: "1", protect_gms: "1", protect_pixel: "1", spoof_vendor: "0", restore_unscoped: "1", debug: "0" },
      props: {},
      scopeMode: "none",
      omkMfr: "",
      scopeSet: new Set(),
      denySet: new Set(),
      gmsRules: new Set(),
      pixelRules: new Set(),
      fullSet: new Set(),
      stealthSet: new Set(),
      statusLog: "",
    },
    companionLog: null,
    packages: [],
    cbSeq: 0,
  };

  const t = () => STRINGS[state.lang] || STRINGS.en;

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

  function batchCtrlCmd(mode, pkgs) {
    const valid = [];
    for (const raw of pkgs) {
      const p = String(raw || "").trim();
      if (!p || p.length > 192 || p.includes("..") || p.startsWith(".") || p.endsWith(".") ||
          !p.includes(".") || !/^[A-Za-z0-9._-]+$/.test(p)) {
        throw new Error(`Invalid package name: ${p}`);
      }
      valid.push(p);
    }
    const script = `${state.modDir}/webui_ctrl.sh`;
    return `RKP_MODDIR=${shellQuote(state.modDir)} sh ${shellQuote(script)} set-apps ${shellQuote(mode)} <<'__RKP_BATCH__'\n${valid.join("\n")}\n__RKP_BATCH__`;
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
    const snap = {
      modprop: parseKvLines(sec.MODPROP),
      runtime: parseKvLines(sec.STATE),
      conf: Object.assign({ sync_omk: "1", protect_gms: "1", protect_pixel: "1", spoof_vendor: "0", restore_unscoped: "1", debug: "0" }, parseKvLines(sec.CONF)),
      props: parseKvLines(sec.PROPS),
      scopeMode: "none",
      omkMfr: "",
      scopeSet: new Set(),
      denySet: new Set(),
      gmsRules: new Set(),
      pixelRules: new Set(),
      fullSet: new Set((sec.FULL || []).map((s) => s.trim()).filter(Boolean)),
      stealthSet: new Set((sec.STEALTH || []).map((s) => s.trim()).filter(Boolean)),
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

  function loadPackagesFromBridge() {
    let names = null;
    const pm = window.ksu && typeof window.ksu.pm === "function" ? window.ksu.pm() : null;
    if (pm && typeof pm.listPackages === "function") {
      try {
        names = JSON.parse(pm.listPackages("all"));
        const infoMap = new Map();
        if (typeof pm.getPackagesInfo === "function") {
          for (let i = 0; i < names.length; i += 100) {
            const chunk = names.slice(i, i + 100);
            const arr = JSON.parse(pm.getPackagesInfo(JSON.stringify(chunk)));
            for (const item of arr) {
              if (item && item.packageName && !item.error) infoMap.set(item.packageName, item);
            }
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
        names = null;
      }
    }

    if (window.ksu && typeof window.ksu.listPackages === "function") {
      try {
        names = JSON.parse(window.ksu.listPackages("all"));
        const infoMap = new Map();
        if (typeof window.ksu.getPackagesInfo === "function") {
          for (let i = 0; i < names.length; i += 100) {
            const chunk = names.slice(i, i + 100);
            const arr = JSON.parse(window.ksu.getPackagesInfo(JSON.stringify(chunk)));
            for (const item of arr) {
              if (item && item.packageName && !item.error) infoMap.set(item.packageName, item);
            }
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
    return null;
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
    const customMode = s.fullSet.has(pkg) ? "full" : (s.stealthSet.has(pkg) ? "stealth" : "default");
    const inScope = isPkgInProviderScope(pkg);
    const isPixel = s.pixelRules.has(pkg);
    const isGms = s.gmsRules.has(pkg);
    const isDetector = DETECTOR_PACKAGES.has(pkg);
    const isLocked = LOCKED_PROCESSES.has(pkg);
    const isRootMgr = ROOT_MANAGERS.has(pkg);

    let priority = 3;
    if (customMode !== "default") priority = 0;
    else if (isRootMgr) priority = 1;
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

    document.getElementById("version-badge").textContent = s.modprop.version ? `v${s.modprop.version}` : "v1.2.0";
    document.getElementById("lang-btn").textContent = state.lang === "ja" ? "日本語" : "EN";
    document.getElementById("header-status-line").textContent = window.ksu
      ? `${s.runtime.provider || "auto"} · ${active ? strings.active : strings.inactive}`
      : strings.mockNotice;

    const pill = document.getElementById("hero-state-pill");
    pill.textContent = active ? strings.active : strings.inactive;
    pill.className = `pill ${active ? "pill-ok" : "pill-muted"}`;

    document.getElementById("hero-headline").textContent = active ? strings.heroHeadline(rkp, stock) : strings.heroInactive;
    document.getElementById("btn-hot-apply-top").textContent = strings.hotApply;

    const restoreUnscoped = s.conf.restore_unscoped === "1";
    const meta = document.getElementById("hero-meta");
    meta.textContent = "";
    const tags = [
      `OMK=${s.omkMfr || "-"}`,
      `GMS=${s.gmsRules.size}`,
      `Pixel=${s.pixelRules.size}`,
      `Unscoped=${restoreUnscoped ? (stock || "Stock") : (rkp || "RKP")}`,
      `Custom=${s.fullSet.size + s.stealthSet.size}`,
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
      .filter((pkg) => ROOT_MANAGERS.has(pkg) && !s.fullSet.has(pkg) && !s.stealthSet.has(pkg) && !isPkgInProviderScope(pkg));

    if (!restoreUnscoped && active && rkp && rkp !== stock && installedRootMgrs.length > 0) {
      banner.classList.remove("hidden");
      document.getElementById("root-banner-title").textContent = strings.rootBannerTitle;
      document.getElementById("root-banner-desc").textContent = strings.rootBannerDesc(installedRootMgrs.join(", "));
      document.getElementById("root-banner-action").textContent = strings.rootBannerBtn;
      banner.dataset.targets = JSON.stringify(installedRootMgrs);
    } else {
      banner.classList.add("hidden");
    }
  }

  function renderFilterChips() {
    const strings = t();
    const labels = {
      all: strings.filterAll,
      custom: `${strings.filterCustom} (${state.snapshot.fullSet.size + state.snapshot.stealthSet.size})`,
      user: strings.filterUser,
      pixel: strings.filterPixel,
      system: strings.filterSystem,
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
      if (state.filter === "custom" && info.customMode === "default") continue;
      if (state.filter === "user" && pkgObj.isSystem) continue;
      if (state.filter === "pixel" && !info.isPixel && !info.isGms) continue;
      if (state.filter === "system" && !pkgObj.isSystem) continue;
      if (!matchesSearchQuery(pkgObj, q)) continue;
      list.push({ pkgObj, info });
    }
    list.sort((a, b) => {
      if (a.info.priority !== b.info.priority) return a.info.priority - b.info.priority;
      return a.pkgObj.appLabel.localeCompare(b.pkgObj.appLabel);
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
    const defaultBtn = document.getElementById("btn-batch-default");
    fullBtn.textContent = strings.batchFull;
    stealthBtn.textContent = strings.batchStealth;
    defaultBtn.textContent = strings.batchDefault;

    const noneSelected = state.selectedPkgs.size === 0 || state.batchBusy;
    fullBtn.disabled = noneSelected;
    stealthBtn.disabled = noneSelected;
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
    const filtered = getFilteredPackages();
    const visible = filtered.slice(0, state.renderLimit);

    document.getElementById("apps-summary").textContent = state.multiSelect
      ? strings.appsCountBatch(visible.length, filtered.length)
      : strings.appsCount(visible.length, filtered.length);
    renderBatchControls(filtered);

    const container = document.getElementById("apps-list");
    container.textContent = "";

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

      const restoreUnscoped = state.snapshot.conf.restore_unscoped === "1";
      if (info.customMode === "full") addBadge(strings.badgeCustomFull, "pill-ok");
      else if (info.customMode === "stealth") addBadge(strings.badgeCustomStealth, "pill-tonal");
      else if (info.isLocked) addBadge(strings.badgeLocked, "pill-warn");
      else if (info.isGms) addBadge(strings.badgeGms, "pill-ok");
      else if (info.isPixel) {
        addBadge(info.inScope ? strings.badgePixelRkp : strings.badgePixelSys, "pill-ok");
      } else if (restoreUnscoped) {
        if (!info.inScope) {
          addBadge(info.isDetector ? strings.badgeUnscopedWarn : strings.badgeUnscopedAuto, info.isDetector ? "pill-warn" : "pill-ok");
        } else {
          addBadge(strings.badgeGlobal(rkp), "pill-muted");
        }
      } else if (info.isDetector) addBadge(strings.badgeDetector, "pill-warn");
      else addBadge(strings.badgeGlobal(rkp), "pill-muted");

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

    const moreBtn = document.getElementById("load-more-btn");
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
      [strings.kvLabels.custom_count, `${s.fullSet.size} full / ${s.stealthSet.size} stealth`],
    ]);
  }

  function renderSettingsAndLogs(companionText) {
    const strings = t();
    const s = state.snapshot;

    document.getElementById("cfg-title").textContent = strings.cfgTitle;
    document.getElementById("cfg-desc").textContent = strings.cfgDesc;
    document.getElementById("btn-save-conf").textContent = strings.saveConf;
    document.getElementById("log-title").textContent = strings.logTitle;
    document.getElementById("btn-refresh-log").textContent = strings.refreshLog;
    document.getElementById("btn-clear-log").textContent = strings.clearLog;

    const list = document.getElementById("cfg-list");
    list.textContent = "";
    const keys = ["sync_omk", "protect_gms", "protect_pixel", "restore_unscoped", "spoof_vendor", "debug"];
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
      input.checked = s.conf[key] === "1";

      row.append(textWrap, input);
      list.appendChild(row);
    }

    document.getElementById("log-status-hint").textContent = s.conf.debug === "1" ? strings.logHintOn : strings.logHintOff;
    document.getElementById("status-log-box").textContent = s.statusLog || strings.noStatusLog;
    if (typeof companionText === "string") {
      state.companionLog = companionText;
    }
    const logVal = typeof state.companionLog === "string" ? state.companionLog.trim() : "";
    document.getElementById("companion-log-box").textContent = logVal || strings.noCompanionLog;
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
    const risky = info.isDetector || info.inScope || info.isGms;
    warnEl.textContent = strings.warnDetector;
    warnEl.classList.toggle("hidden", !risky || info.isLocked);

    const opts = document.getElementById("sheet-options");
    opts.textContent = "";

    const defaultDesc = (state.snapshot.conf.restore_unscoped === "1" && !info.isGms && !info.isPixel && !info.isLocked)
      ? strings.modeDefaultDescUnscoped(info.inScope)
      : strings.modeDefaultDesc;

    const choices = [
      ["default", strings.modeDefaultTitle, defaultDesc],
      ["full", strings.modeFullTitle, strings.modeFullDesc],
      ["stealth", strings.modeStealthTitle, strings.modeStealthDesc],
    ];

    for (const [mode, title, desc] of choices) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `mode-opt${info.customMode === mode ? " selected" : ""}`;
      if (info.isLocked && mode !== "default") btn.disabled = true;

      const strong = document.createElement("strong");
      strong.textContent = title;
      const span = document.createElement("span");
      span.textContent = desc;
      btn.append(strong, span);

      btn.onclick = () => selectPackageMode(pkgObj.packageName, mode, risky && mode !== "default" && info.customMode !== mode);
      opts.appendChild(btn);
    }

    const restartBtn = document.getElementById("sheet-restart-btn");
    restartBtn.textContent = strings.restartApp;
    restartBtn.classList.toggle("hidden", CRITICAL_SYSTEM.has(pkgObj.packageName) || pkgObj.packageName.startsWith("com.google.android.gms."));

    document.getElementById("sheet-close-btn").textContent = strings.close;
    document.getElementById("sheet-backdrop").classList.remove("hidden");
  }

  function closeSheet() {
    state.activePkg = null;
    document.getElementById("sheet-backdrop").classList.add("hidden");
  }

  async function selectPackageMode(pkg, mode, needsConfirm) {
    const strings = t();
    if (needsConfirm && !window.confirm(strings.confirmDetector)) return;
    try {
      if (window.ksu) {
        await execRoot(ctrlCmd(["set-app", pkg, mode]));
      }
      state.snapshot.fullSet.delete(pkg);
      state.snapshot.stealthSet.delete(pkg);
      if (mode === "full") state.snapshot.fullSet.add(pkg);
      else if (mode === "stealth") state.snapshot.stealthSet.add(pkg);

      renderAll();
      if (state.activePkg && state.activePkg.packageName === pkg) openSheet(state.activePkg);
      showToast(strings.toastSaved);
    } catch (err) {
      showToast(strings.toastError(err.message));
    }
  }

  async function applyBatchMode(mode) {
    if (state.batchBusy) return;
    const strings = t();
    const targets = Array.from(state.selectedPkgs).filter((pkg) => !LOCKED_PROCESSES.has(pkg));
    if (targets.length === 0) return;

    if (mode === "full" || mode === "stealth") {
      const pkgMap = new Map(state.packages.map((p) => [p.packageName, p]));
      let detectorCount = 0;
      let inScopeCount = 0;
      let protectedRuleCount = 0;
      let systemCount = 0;

      for (const pkg of targets) {
        const obj = pkgMap.get(pkg);
        if (obj && obj.isSystem) systemCount++;
        if (DETECTOR_PACKAGES.has(pkg)) detectorCount++;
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
        if (mode === "full") state.snapshot.fullSet.add(pkg);
        else if (mode === "stealth") state.snapshot.stealthSet.add(pkg);
      }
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

  async function refreshAll(withLogs) {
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
      if (state.packages.length === 0) {
        state.packages = await loadPackages();
      }
      if (state.selectedPkgs.size > 0) {
        const available = new Set(state.packages.map((p) => p.packageName));
        for (const pkg of Array.from(state.selectedPkgs)) {
          if (!available.has(pkg) || LOCKED_PROCESSES.has(pkg)) state.selectedPkgs.delete(pkg);
        }
      }
      let compLog = "";
      if (withLogs && window.ksu) {
        compLog = await execRoot(ctrlCmd(["read-log"])).catch(() => "");
      }
      renderAll(compLog);
    } catch (err) {
      showToast(t().toastError(err.message));
    }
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

    document.getElementById("refresh-btn").onclick = () => refreshAll(true);

    const searchInput = document.getElementById("app-search");
    const clearBtn = document.getElementById("clear-search");
    searchInput.oninput = () => {
      state.search = searchInput.value;
      state.renderLimit = 80;
      clearBtn.classList.toggle("hidden", !state.search);
      renderAppsList();
    };
    clearBtn.onclick = () => {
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
    document.getElementById("btn-batch-default").onclick = () => applyBatchMode("default");

    document.getElementById("root-banner-action").onclick = async () => {
      try {
        const targets = JSON.parse(document.getElementById("root-mgr-banner").dataset.targets || "[]");
        for (const pkg of targets) {
          if (window.ksu) await execRoot(ctrlCmd(["set-app", pkg, "full"]));
          state.snapshot.fullSet.add(pkg);
        }
        renderAll();
        showToast(t().toastSaved);
      } catch (err) {
        showToast(t().toastError(err.message));
      }
    };

    const runHotApply = async () => {
      try {
        if (window.ksu) await execRoot(ctrlCmd(["hot-apply"]));
        await refreshAll(true);
        showToast(t().toastHotApplied);
      } catch (err) {
        showToast(t().toastError(err.message));
      }
    };
    document.getElementById("btn-hot-apply-top").onclick = runHotApply;
    document.getElementById("btn-hot-apply").onclick = runHotApply;

    document.getElementById("btn-scan-apps").onclick = async () => {
      try {
        if (window.ksu) await execRoot(ctrlCmd(["scan-apps"]));
        await refreshAll(false);
        showToast(t().toastScanned);
      } catch (err) {
        showToast(t().toastError(err.message));
      }
    };

    document.getElementById("btn-save-conf").onclick = async () => {
      try {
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
            vals.restore_unscoped || "1",
          ]));
          await refreshAll(true);
        } else {
          Object.assign(state.snapshot.conf, vals);
          renderAll();
        }
        showToast(t().toastConfSaved);
      } catch (err) {
        showToast(t().toastError(err.message));
      }
    };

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

    document.getElementById("sheet-restart-btn").onclick = async () => {
      if (!state.activePkg) return;
      const pkg = state.activePkg.packageName;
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
