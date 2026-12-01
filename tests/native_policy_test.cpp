#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "policy_engine.hpp"
#include "prop_overlay.hpp"

using rkp_scope::InterceptMode;
using rkp_scope::PolicyDecision;
using rkp_scope::PropertyOverlay;
using rkp_scope::RuntimeSnapshot;
using rkp_scope::StatePaths;

static void write_fixture(const char *path, const char *body) {
    FILE *fp = fopen(path, "wb");
    assert(fp != nullptr);
    size_t n = strlen(body);
    assert(fwrite(body, 1, n, fp) == n);
    fclose(fp);
}

int main() {
    const char *tmpdir_env = getenv("TMPDIR");
    const char *tmp_base = (tmpdir_env && tmpdir_env[0] != '\0') ? tmpdir_env : "/tmp";
    char dir_tmpl[256];
    snprintf(dir_tmpl, sizeof(dir_tmpl), "%s/rkpscope_unit_XXXXXX", tmp_base);
    char *dir = mkdtemp(dir_tmpl);
    assert(dir != nullptr);

    char p_state[256], p_state_default[256], p_rules[256], p_full[256], p_stealth[256];
    char p_keep[256], p_detectors[256], p_log[256];
    char p_omk_cfg[256], p_omk_cfg_rep[256], p_omk_inj[256], p_omk_inj_off[256];
    char p_omk_inj_nofilt[256], p_omk_inj_long[256], p_ts[256], p_tee[256], p_missing[256];

    snprintf(p_state, sizeof(p_state), "%s/runtime.state", dir);
    snprintf(p_state_default, sizeof(p_state_default), "%s/runtime_default.state", dir);
    snprintf(p_rules, sizeof(p_rules), "%s/scope.rules", dir);
    snprintf(p_full, sizeof(p_full), "%s/user_full.list", dir);
    snprintf(p_stealth, sizeof(p_stealth), "%s/user_stealth.list", dir);
    snprintf(p_keep, sizeof(p_keep), "%s/user_keep.list", dir);
    snprintf(p_detectors, sizeof(p_detectors), "%s/detectors.list", dir);
    snprintf(p_log, sizeof(p_log), "%s/companion.log", dir);
    snprintf(p_omk_cfg, sizeof(p_omk_cfg), "%s/omk_config.toml", dir);
    snprintf(p_omk_cfg_rep, sizeof(p_omk_cfg_rep), "%s/omk_config_replace.toml", dir);
    snprintf(p_omk_inj, sizeof(p_omk_inj), "%s/omk_injector.toml", dir);
    snprintf(p_omk_inj_off, sizeof(p_omk_inj_off), "%s/omk_injector_off.toml", dir);
    snprintf(p_omk_inj_nofilt, sizeof(p_omk_inj_nofilt), "%s/omk_injector_nofilt.toml", dir);
    snprintf(p_omk_inj_long, sizeof(p_omk_inj_long), "%s/omk_injector_long.toml", dir);
    snprintf(p_ts, sizeof(p_ts), "%s/ts_target.txt", dir);
    snprintf(p_tee, sizeof(p_tee), "%s/tee_target.txt", dir);
    snprintf(p_missing, sizeof(p_missing), "%s/missing.toml", dir);

    write_fixture(p_state,
        "version=1\n"
        "active=1\n"
        "provider=omk\n"
        "rkp_mfr=Xiaomi\n"
        "stock_mfr=Google\n"
        "stock_attest_mfr=Google\n"
        "spoof_vendor=0\n"
        "restore_unscoped=0\n"
        "restore_all_apps=0\n"
        "debug=1\n");

    write_fixture(p_rules,
        "# Auto rules\n"
        "exact|gms|com.google.android.gms\n"
        "exact|gms|com.google.android.gms:persistent\n"
        "pkg|pixel|com.google.android.GoogleCamera\n"
        "pkg|pixel|com.google.android.apps.privacy.wildlife\n"
        "pkg|pixel|com.google.android.apps.stargate\n"
        "pkg|pixel|com.google.android.as.oss\n"
        "pkg|pixel|com.google.android.apps.pixel.subzero\n"
        "pkg|pixel|com.google.android.apps.pixel.aurelius\n");

    write_fixture(p_full,
        "com.example.fullonly\n"
        "com.example.forceddet\n");
    write_fixture(p_stealth, "com.example.stealthonly\n");
    write_fixture(p_keep, "com.example.keeprkp\n");
    write_fixture(p_detectors,
        "# Preset detectors\n"
        "com.eltavine.duckdetector\n"
        "com.chunqiunativecheck\n"
        "com.example.forceddet\n");

    write_fixture(p_omk_cfg,
        "version = 3\r\n"
        "[main]\r\n"
        "backend = \"injector\" # scoped\r\n");

    write_fixture(p_omk_cfg_rep,
        "[main]\n"
        "backend = 'replace'\n");

    write_fixture(p_omk_inj,
        "\xEF\xBB\xBF"
        "# comment referencing \"com.google.android.apps.privacy.wildlife\"\r\n"
        "version = 1\r\n"
        "scoop = [\r\n"
        "  \"com.google.android.gms\",\r\n"
        "  \"com.android.vending\",\r\n"
        "  'com.google.android.apps.pixel.subzero', # inline\r\n"
        "  \"com.google.android.apps.pixel.aurelius\",\r\n"
        "  \"com.example.inscopeuser\",\r\n"
        "  # \"com.google.android.apps.privacy.wildlife\",\r\n"
        "]\r\n"
        "[main]\r\n"
        "enabled = true\r\n"
        "[filter]\r\n"
        "enabled = true\r\n"
        "deny_packages = [\"com.google.android.apps.pixel.aurelius\"]\r\n");

    write_fixture(p_omk_inj_off,
        "scoop = [\"com.google.android.apps.pixel.subzero\"]\n"
        "[main]\n"
        "enabled = false\n"
        "[filter]\n"
        "enabled = true\n");

    write_fixture(p_omk_inj_nofilt,
        "scoop = []\n"
        "[main]\n"
        "enabled = true\n"
        "[filter]\n"
        "enabled = false\n"
        "deny_packages = [\"com.google.android.apps.privacy.wildlife\"]\n");

    {
        FILE *fp = fopen(p_omk_inj_long, "wb");
        assert(fp != nullptr);
        fputs("scoop = [", fp);
        for (int i = 0; i < 65; i++) {
            fprintf(fp, "\"com.example.padding.pkg%02d\", ", i);
        }
        fputs("\"com.google.android.apps.pixel.subzero\"]\n[main]\nenabled = true\n[filter]\nenabled = true\n", fp);
        fclose(fp);
    }

    write_fixture(p_ts,
        "# TrickyStore targets\n"
        "[extra.xml]\n"
        "  com.google.android.gms!\n"
        "com.google.android.apps.pixel.subzero?\n");
    write_fixture(p_tee, "com.google.android.apps.pixel.subzero\n");

    StatePaths paths{
        p_state, p_rules, p_full, p_stealth, p_keep, p_detectors, p_log,
        p_omk_cfg, p_omk_inj, p_ts, p_tee,
    };

    RuntimeSnapshot snap{};
    assert(rkp_scope::load_runtime_snapshot(p_state, &snap));
    assert(snap.active);
    assert(strcmp(snap.provider, "omk") == 0);
    assert(strcmp(snap.rkp_mfr, "Xiaomi") == 0);
    assert(strcmp(snap.stock_mfr, "Google") == 0);
    assert(strcmp(snap.stock_attest_mfr, "Google") == 0);
    assert(!snap.spoof_vendor);
    assert(!snap.restore_unscoped);
    assert(!snap.restore_all_apps);
    assert(snap.debug);

    // v1.3.0 defaults: restore_unscoped=false, restore_all_apps=true
    write_fixture(p_state_default,
        "version=1\n"
        "active=1\n"
        "provider=omk\n"
        "rkp_mfr=Xiaomi\n"
        "stock_mfr=Google\n");
    RuntimeSnapshot default_snap{};
    assert(rkp_scope::load_runtime_snapshot(p_state_default, &default_snap));
    assert(!default_snap.restore_unscoped);
    assert(default_snap.restore_all_apps);

    // 1. Detectors and Play Integrity workers pass through untouched
    PolicyDecision d_duck = rkp_scope::evaluate_process("com.eltavine.duckdetector", paths, snap);
    assert(d_duck.mode == static_cast<uint8_t>(InterceptMode::Unchanged));

    PolicyDecision d_unstable = rkp_scope::evaluate_process("com.google.android.gms.unstable", paths, snap);
    assert(d_unstable.mode == static_cast<uint8_t>(InterceptMode::Unchanged));

    PolicyDecision d_snet = rkp_scope::evaluate_process("com.google.android.gms:snet", paths, snap);
    assert(d_snet.mode == static_cast<uint8_t>(InterceptMode::Unchanged));

    // 2. GMS main & persistent restore Build/ro.product.manufacturer only (keep manufacturer_for_attestation=RKP)
    PolicyDecision d_gms = rkp_scope::evaluate_process("com.google.android.gms", paths, snap);
    assert(d_gms.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
    assert(strcmp(d_gms.prop_mfr, "Google") == 0);
    assert(d_gms.attest_mfr[0] == '\0');

    PolicyDecision d_gms_p = rkp_scope::evaluate_process("com.google.android.gms:persistent", paths, snap);
    assert(d_gms_p.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
    assert(strcmp(d_gms_p.prop_mfr, "Google") == 0);
    assert(d_gms_p.attest_mfr[0] == '\0');

    // 3. Out-of-scope Pixel apps (wildlife, as.oss, stargate, GoogleCamera) hit real System KeyMint -> restore BOTH
    const char *const out_of_scope_pixel_procs[] = {
        "com.google.android.apps.privacy.wildlife",
        "com.google.android.apps.privacy.wildlife:service",
        "com.google.android.as.oss",
        "com.google.android.apps.stargate",
        "com.google.android.GoogleCamera",
    };
    for (const char *proc : out_of_scope_pixel_procs) {
        PolicyDecision d = rkp_scope::evaluate_process(proc, paths, snap);
        assert(d.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
        assert(strcmp(d.prop_mfr, "Google") == 0);
        assert(strcmp(d.attest_mfr, "Google") == 0);
    }

    // 4. In-scope Pixel apps (subzero in OMK scoop) keep RKP attestation manufacturer while restoring display mfr
    PolicyDecision d_subzero = rkp_scope::evaluate_process("com.google.android.apps.pixel.subzero", paths, snap);
    assert(d_subzero.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
    assert(strcmp(d_subzero.prop_mfr, "Google") == 0);
    assert(d_subzero.attest_mfr[0] == '\0');

    // 5. Explicitly denied in [filter].deny_packages (aurelius) -> treated as out-of-scope (System KeyMint)
    PolicyDecision d_aurelius = rkp_scope::evaluate_process("com.google.android.apps.pixel.aurelius", paths, snap);
    assert(d_aurelius.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
    assert(strcmp(d_aurelius.prop_mfr, "Google") == 0);
    assert(strcmp(d_aurelius.attest_mfr, "Google") == 0);

    // 6. User explicit full / stealth lists (including overriding a preset detector)
    PolicyDecision d_full = rkp_scope::evaluate_process("com.example.fullonly", paths, snap);
    assert(d_full.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
    assert(strcmp(d_full.prop_mfr, "Google") == 0);
    assert(strcmp(d_full.attest_mfr, "Google") == 0);

    PolicyDecision d_forced = rkp_scope::evaluate_process("com.example.forceddet", paths, snap);
    assert(d_forced.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));

    PolicyDecision d_stealth = rkp_scope::evaluate_process("com.example.stealthonly:bg", paths, snap);
    assert(d_stealth.mode == static_cast<uint8_t>(InterceptMode::BuildFieldsOnly));
    assert(strcmp(d_stealth.prop_mfr, "Google") == 0);
    assert(strcmp(d_stealth.attest_mfr, "Google") == 0);

    // 7. TOML edge cases: disabled main, disabled filter, replace mode, long array, missing file
    assert(!rkp_scope::omk_routes_process(p_omk_cfg, p_omk_inj_off, "com.google.android.apps.pixel.subzero"));
    assert(rkp_scope::omk_routes_process(p_omk_cfg, p_omk_inj_nofilt, "com.google.android.as.oss"));
    assert(!rkp_scope::omk_routes_process(p_omk_cfg, p_omk_inj_nofilt, "com.google.android.apps.privacy.wildlife"));
    assert(rkp_scope::omk_routes_process(p_omk_cfg_rep, p_omk_inj, "com.google.android.apps.privacy.wildlife"));
    assert(rkp_scope::omk_routes_process(p_omk_cfg, p_omk_inj_long, "com.google.android.apps.pixel.subzero"));
    assert(!rkp_scope::omk_routes_process(p_omk_cfg, p_missing, "com.google.android.apps.pixel.subzero"));

    // 8. TrickyStore / TEESimulator provider switching
    RuntimeSnapshot ts_snap = snap;
    rkp_scope::copy_str(ts_snap.provider, sizeof(ts_snap.provider), "tricky_store");
    PolicyDecision d_ts_sub = rkp_scope::evaluate_process("com.google.android.apps.pixel.subzero", paths, ts_snap);
    assert(d_ts_sub.attest_mfr[0] == '\0');
    PolicyDecision d_ts_vpn = rkp_scope::evaluate_process("com.google.android.apps.privacy.wildlife", paths, ts_snap);
    assert(strcmp(d_ts_vpn.attest_mfr, "Google") == 0);

    // 9. Inactive snapshot restores nothing
    RuntimeSnapshot inactive_snap = snap;
    inactive_snap.active = false;
    assert(rkp_scope::evaluate_process("com.google.android.apps.privacy.wildlife", paths, inactive_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));

    // 10. Default v1.3.0 policy: restore_all_apps=1, restore_unscoped=0
    RuntimeSnapshot all_snap = snap;
    all_snap.restore_unscoped = false;
    all_snap.restore_all_apps = true;

    // Regular user apps AND non-protected system apps restore stock Google
    const char *const auto_restored_procs[] = {
        "com.midori.supermanager",
        "com.example.userapp:bg",
        "com.example.inscopeuser",
        "com.android.settings",
        "com.google.android.apps.photos",
        "com.google.android.dialer",
    };
    for (const char *proc : auto_restored_procs) {
        PolicyDecision d = rkp_scope::evaluate_process(proc, paths, all_snap);
        assert(d.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
        assert(strcmp(d.prop_mfr, "Google") == 0);
        assert(strcmp(d.attest_mfr, "Google") == 0);
    }

    // Preset detectors stay untouched on RKP
    assert(rkp_scope::evaluate_process("com.eltavine.duckdetector", paths, all_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));
    assert(rkp_scope::evaluate_process("com.chunqiunativecheck:service", paths, all_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));

    // user_keep.list exempts any app back to zero-hook RKP
    assert(rkp_scope::evaluate_process("com.example.keeprkp", paths, all_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));
    assert(rkp_scope::evaluate_process("com.example.keeprkp:worker", paths, all_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));

    // Unnamed GMS internal sub-processes stay untouched on RKP, while GMS main/:persistent keep display-only restore
    assert(rkp_scope::evaluate_process("com.google.android.gms:chimera", paths, all_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));
    assert(rkp_scope::evaluate_process("com.google.android.gms:ui", paths, all_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));
    assert(rkp_scope::evaluate_process("com.google.android.gms", paths, all_snap).attest_mfr[0] == '\0');
    assert(rkp_scope::evaluate_process("com.google.android.gms:persistent", paths, all_snap).attest_mfr[0] == '\0');

    // Play Store (com.android.vending) stays untouched when inside OMK scoop, restores when outside scope
    assert(rkp_scope::evaluate_process("com.android.vending", paths, all_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));
    RuntimeSnapshot ts_all_snap = ts_snap;
    ts_all_snap.restore_all_apps = true;
    PolicyDecision d_vending_out = rkp_scope::evaluate_process("com.android.vending", paths, ts_all_snap);
    assert(d_vending_out.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
    assert(strcmp(d_vending_out.attest_mfr, "Google") == 0);

    // Pixel app in scope.rules keeps its fine-grained Keystore scope split
    PolicyDecision d_a_sub = rkp_scope::evaluate_process("com.google.android.apps.pixel.subzero", paths, all_snap);
    assert(d_a_sub.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
    assert(strcmp(d_a_sub.prop_mfr, "Google") == 0);
    assert(d_a_sub.attest_mfr[0] == '\0');

    // Chrome sandboxed renderer stays untouched
    assert(rkp_scope::evaluate_process("com.android.chrome:sandboxed_process0:org.chromium.content.app.SandboxedProcessService0", paths, all_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));

    // 11. Opt-in Keystore-synced inverse restore (restore_unscoped = 1)
    RuntimeSnapshot synced_snap = snap;
    synced_snap.restore_unscoped = true;
    synced_snap.restore_all_apps = true;

    // App outside OMK scoop restores both prop and attest to stock Google
    PolicyDecision d_mgr = rkp_scope::evaluate_process("com.midori.supermanager", paths, synced_snap);
    assert(d_mgr.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
    assert(strcmp(d_mgr.prop_mfr, "Google") == 0);
    assert(strcmp(d_mgr.attest_mfr, "Google") == 0);

    // App INSIDE OMK scoop stays on RKP even when restore_all_apps is also 1
    assert(rkp_scope::evaluate_process("com.example.inscopeuser", paths, synced_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));

    // Preset detector stays on RKP even when outside OMK scoop
    assert(rkp_scope::evaluate_process("com.eltavine.duckdetector", paths, synced_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));

    // GMS Phenotype STILL keeps RKP attestation manufacturer while restoring display mfr
    PolicyDecision d_sync_gms = rkp_scope::evaluate_process("com.google.android.gms", paths, synced_snap);
    assert(d_sync_gms.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
    assert(strcmp(d_sync_gms.prop_mfr, "Google") == 0);
    assert(d_sync_gms.attest_mfr[0] == '\0');

    // In-scope Pixel app STILL keeps RKP attestation manufacturer
    PolicyDecision d_sync_sub = rkp_scope::evaluate_process("com.google.android.apps.pixel.subzero", paths, synced_snap);
    assert(d_sync_sub.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
    assert(strcmp(d_sync_sub.prop_mfr, "Google") == 0);
    assert(d_sync_sub.attest_mfr[0] == '\0');

    // Out-of-scope Pixel app restores both
    PolicyDecision d_sync_vpn = rkp_scope::evaluate_process("com.google.android.apps.privacy.wildlife", paths, synced_snap);
    assert(d_sync_vpn.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
    assert(strcmp(d_sync_vpn.prop_mfr, "Google") == 0);
    assert(strcmp(d_sync_vpn.attest_mfr, "Google") == 0);

    // Play Integrity / DroidGuard workers remain strictly untouched
    assert(rkp_scope::evaluate_process("com.google.android.gms.unstable", paths, synced_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));
    assert(rkp_scope::evaluate_process("com.google.android.gms:snet", paths, synced_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));

    // WebView / Chrome isolated sandboxed renderers stay untouched
    assert(rkp_scope::evaluate_process("com.android.chrome:sandboxed_process0:org.chromium.content.app.SandboxedProcessService0", paths, synced_snap).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));

    // TrickyStore in-scope vs out-of-scope with restore_unscoped = 1
    RuntimeSnapshot synced_ts = ts_snap;
    synced_ts.restore_unscoped = true;
    assert(rkp_scope::evaluate_process("com.midori.supermanager", paths, synced_ts).mode ==
           static_cast<uint8_t>(InterceptMode::RuntimeAndBuild));
    assert(rkp_scope::evaluate_process("com.google.android.gms", paths, synced_ts).attest_mfr[0] == '\0');

    // Missing injector/target fails closed when restore_all_apps = 0
    RuntimeSnapshot synced_only = synced_snap;
    synced_only.restore_all_apps = false;
    StatePaths missing_paths = paths;
    missing_paths.omk_injector = p_missing;
    assert(rkp_scope::evaluate_process("com.midori.supermanager", missing_paths, synced_only).mode ==
           static_cast<uint8_t>(InterceptMode::Unchanged));

    // 12. PropertyOverlay table resolution
    PropertyOverlay overlay;
    overlay.configure(d_gms.prop_mfr, d_gms.attest_mfr, (d_gms.flags & rkp_scope::kFlagOverrideVendor) != 0);
    assert(strcmp(overlay.resolve("ro.product.manufacturer"), "Google") == 0);
    assert(overlay.resolve("ro.product.manufacturer_for_attestation") == nullptr);
    assert(overlay.resolve("ro.product.vendor.manufacturer") == nullptr);

    d_full.flags |= rkp_scope::kFlagOverrideVendor;
    overlay.configure(d_full.prop_mfr, d_full.attest_mfr, (d_full.flags & rkp_scope::kFlagOverrideVendor) != 0);
    assert(strcmp(overlay.resolve("ro.product.manufacturer"), "Google") == 0);
    assert(strcmp(overlay.resolve("ro.product.manufacturer_for_attestation"), "Google") == 0);
    assert(strcmp(overlay.resolve("ro.product.vendor.manufacturer"), "Google") == 0);
    assert(overlay.resolve("ro.product.model") == nullptr);

    unlink(p_state);
    unlink(p_state_default);
    unlink(p_rules);
    unlink(p_full);
    unlink(p_stealth);
    unlink(p_keep);
    unlink(p_detectors);
    unlink(p_omk_cfg);
    unlink(p_omk_cfg_rep);
    unlink(p_omk_inj);
    unlink(p_omk_inj_off);
    unlink(p_omk_inj_nofilt);
    unlink(p_omk_inj_long);
    unlink(p_ts);
    unlink(p_tee);
    rmdir(dir);

    printf("PASS: native_policy_test\n");
    return 0;
}
