#pragma once

#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "ipc_protocol.hpp"

namespace rkp_scope {

struct StatePaths {
    const char *runtime_state;
    const char *scope_rules;
    const char *user_full;
    const char *user_stealth;
    const char *user_keep;
    const char *detectors;
    const char *debug_log;
    const char *omk_config;
    const char *omk_injector;
    const char *ts_target;
    const char *tee_target;

    static StatePaths defaults() {
        return StatePaths{
            "/data/adb/rkp_scope/runtime.state",
            "/data/adb/rkp_scope/scope.rules",
            "/data/adb/rkp_scope/user_full.list",
            "/data/adb/rkp_scope/user_stealth.list",
            "/data/adb/rkp_scope/user_keep.list",
            "/data/adb/rkp_scope/detectors.list",
            "/data/adb/rkp_scope/companion.log",
            "/data/misc/keystore/omk/config.toml",
            "/data/misc/keystore/omk/injector.toml",
            "/data/adb/tricky_store/target.txt",
            "/data/adb/teesim/target.txt",
        };
    }
};

struct RuntimeSnapshot {
    bool active = false;
    char provider[32] = {0};
    char rkp_mfr[PROP_VALUE_MAX] = {0};
    char stock_mfr[PROP_VALUE_MAX] = {0};
    char stock_attest_mfr[PROP_VALUE_MAX] = {0};
    bool spoof_vendor = false;
    bool restore_unscoped = false;
    bool restore_all_apps = true;
    bool debug = false;
};

enum class RuleTargetGroup : uint8_t {
    None = 0,
    GmsPhenotype = 1,
    PixelApp = 2,
};

inline void strip_right_ws(char *s) {
    if (!s) return;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
                       s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
}

inline const char *skip_left_ws(const char *s) {
    if (!s) return "";
    while (*s == ' ' || *s == '\t') s++;
    return s;
}

inline void copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= cap) len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

inline bool match_pkg_or_subproc(const char *proc_name, const char *pkg_pattern) {
    if (!proc_name || !pkg_pattern || pkg_pattern[0] == '\0') return false;
    size_t plen = strlen(pkg_pattern);
    if (strncmp(proc_name, pkg_pattern, plen) != 0) return false;
    char ch = proc_name[plen];
    return ch == '\0' || ch == ':';
}

inline bool match_exact_proc(const char *proc_name, const char *exact_name) {
    if (!proc_name || !exact_name || exact_name[0] == '\0') return false;
    return strcmp(proc_name, exact_name) == 0;
}

namespace toml {

inline void skip_utf8_bom(FILE *fp) {
    int c1 = fgetc(fp);
    if (c1 == 0xEF) {
        int c2 = fgetc(fp);
        int c3 = fgetc(fp);
        if (c2 == 0xBB && c3 == 0xBF) return;
        rewind(fp);
        return;
    }
    if (c1 != EOF) ungetc(c1, fp);
}

inline void discard_line(FILE *fp) {
    int c;
    while ((c = fgetc(fp)) != EOF && c != '\n') {}
}

inline void read_quoted(FILE *fp, int quote, char *dst, size_t cap, bool *truncated) {
    size_t len = 0;
    if (truncated) *truncated = false;
    int c;
    while ((c = fgetc(fp)) != EOF) {
        if (c == '\n' || c == '\r') {
            ungetc(c, fp);
            break;
        }
        if (quote == '"' && c == '\\') {
            int esc = fgetc(fp);
            if (esc == EOF) break;
            char ch = static_cast<char>(esc);
            if (esc == 'n') ch = '\n';
            else if (esc == 'r') ch = '\r';
            else if (esc == 't') ch = '\t';
            if (len + 1 < cap) dst[len++] = ch;
            else if (truncated) *truncated = true;
            continue;
        }
        if (c == quote) break;
        if (len + 1 < cap) dst[len++] = static_cast<char>(c);
        else if (truncated) *truncated = true;
    }
    if (cap > 0) dst[len] = '\0';
}

inline void scan_string_array(FILE *fp, const char *proc_name, bool *matched) {
    int depth = 1;
    while (depth > 0) {
        int c = fgetc(fp);
        if (c == EOF) break;
        if (c == '#') {
            discard_line(fp);
            continue;
        }
        if (c == '"' || c == '\'') {
            char item[256];
            bool trunc = false;
            read_quoted(fp, c, item, sizeof(item), &trunc);
            if (depth == 1 && !trunc && proc_name && matched &&
                match_pkg_or_subproc(proc_name, item)) {
                *matched = true;
            }
            continue;
        }
        if (c == '[') depth++;
        else if (c == ']') depth--;
    }
}

inline void skip_inline_table(FILE *fp) {
    int depth = 1;
    while (depth > 0) {
        int c = fgetc(fp);
        if (c == EOF) break;
        if (c == '#') {
            discard_line(fp);
            continue;
        }
        if (c == '"' || c == '\'') {
            char scratch[4];
            read_quoted(fp, c, scratch, sizeof(scratch), nullptr);
            continue;
        }
        if (c == '{') depth++;
        else if (c == '}') depth--;
    }
}

inline void read_scalar(FILE *fp, int first, char *dst, size_t cap, bool *truncated) {
    if (first == '"' || first == '\'') {
        read_quoted(fp, first, dst, cap, truncated);
        return;
    }
    size_t len = 0;
    if (truncated) *truncated = false;
    int c = first;
    while (c != EOF && c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '#' && c != ',') {
        if (len + 1 < cap) dst[len++] = static_cast<char>(c);
        else if (truncated) *truncated = true;
        c = fgetc(fp);
    }
    if (c == '#') discard_line(fp);
    if (cap > 0) dst[len] = '\0';
}

inline void read_section_name(FILE *fp, char *dst, size_t cap) {
    size_t len = 0;
    int c = fgetc(fp);
    if (c == '[') c = fgetc(fp);
    while (c == ' ' || c == '\t') c = fgetc(fp);
    while (c != EOF && c != ']' && c != '\n' && c != '\r') {
        if (c != '"' && c != '\'') {
            if (len + 1 < cap) dst[len++] = static_cast<char>(c);
        }
        c = fgetc(fp);
    }
    while (len > 0 && (dst[len - 1] == ' ' || dst[len - 1] == '\t')) len--;
    if (cap > 0) dst[len] = '\0';
    if (c != '\n' && c != EOF) discard_line(fp);
}

inline bool read_key_name(FILE *fp, int first, char *dst, size_t cap, bool *truncated) {
    if (first == '"' || first == '\'') {
        read_quoted(fp, first, dst, cap, truncated);
        return dst[0] != '\0';
    }
    size_t len = 0;
    if (truncated) *truncated = false;
    int c = first;
    while (c != EOF && c != ' ' && c != '\t' && c != '=' && c != '#' && c != '\r' && c != '\n') {
        if (len + 1 < cap) dst[len++] = static_cast<char>(c);
        else if (truncated) *truncated = true;
        c = fgetc(fp);
    }
    if (c != EOF) ungetc(c, fp);
    if (cap > 0) dst[len] = '\0';
    return len > 0;
}

} // namespace toml

inline bool omk_is_replace_mode(const char *config_toml_path) {
    if (!config_toml_path || config_toml_path[0] == '\0') return false;
    FILE *fp = fopen(config_toml_path, "r");
    if (!fp) return false;

    toml::skip_utf8_bom(fp);
    char section[64] = {0};
    bool replace = false;

    int c;
    while ((c = fgetc(fp)) != EOF) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '#') {
            toml::discard_line(fp);
            continue;
        }
        if (c == '[') {
            toml::read_section_name(fp, section, sizeof(section));
            continue;
        }
        char key[64] = {0};
        bool key_trunc = false;
        if (!toml::read_key_name(fp, c, key, sizeof(key), &key_trunc)) {
            toml::discard_line(fp);
            continue;
        }
        int eq;
        while ((eq = fgetc(fp)) == ' ' || eq == '\t') {}
        if (eq != '=') {
            if (eq != '\n' && eq != EOF) toml::discard_line(fp);
            continue;
        }
        int vc;
        while ((vc = fgetc(fp)) == ' ' || vc == '\t' || vc == '\r') {}
        if (vc == EOF) break;
        if (vc == '\n') continue;

        if (vc == '[') {
            toml::scan_string_array(fp, nullptr, nullptr);
        } else if (vc == '{') {
            toml::skip_inline_table(fp);
        } else {
            char val[128] = {0};
            bool val_trunc = false;
            toml::read_scalar(fp, vc, val, sizeof(val), &val_trunc);
            if (!key_trunc && !val_trunc &&
                ((strcmp(section, "main") == 0 && strcmp(key, "backend") == 0) ||
                 (section[0] == '\0' && strcmp(key, "main.backend") == 0))) {
                replace = (strcmp(val, "replace") == 0);
            }
        }
    }

    fclose(fp);
    return replace;
}

inline bool omk_routes_process(const char *config_toml_path,
                               const char *injector_toml_path,
                               const char *proc_name) {
    if (!proc_name || proc_name[0] == '\0') return false;
    if (config_toml_path && omk_is_replace_mode(config_toml_path)) {
        return true;
    }
    if (!injector_toml_path || injector_toml_path[0] == '\0') return false;
    FILE *fp = fopen(injector_toml_path, "r");
    if (!fp) return false;

    toml::skip_utf8_bom(fp);
    char section[64] = {0};
    bool main_enabled = true;
    bool filter_enabled = true;
    bool in_scoop = false;
    bool in_deny = false;

    int c;
    while ((c = fgetc(fp)) != EOF) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '#') {
            toml::discard_line(fp);
            continue;
        }
        if (c == '[') {
            toml::read_section_name(fp, section, sizeof(section));
            continue;
        }
        char key[64] = {0};
        bool key_trunc = false;
        if (!toml::read_key_name(fp, c, key, sizeof(key), &key_trunc)) {
            toml::discard_line(fp);
            continue;
        }
        int eq;
        while ((eq = fgetc(fp)) == ' ' || eq == '\t') {}
        if (eq != '=') {
            if (eq != '\n' && eq != EOF) toml::discard_line(fp);
            continue;
        }
        int vc;
        while ((vc = fgetc(fp)) == ' ' || vc == '\t' || vc == '\r') {}
        if (vc == EOF) break;
        if (vc == '\n') continue;

        bool is_scoop = (!key_trunc && section[0] == '\0' && strcmp(key, "scoop") == 0);
        bool is_deny = (!key_trunc &&
                        ((strcmp(section, "filter") == 0 && strcmp(key, "deny_packages") == 0) ||
                         (section[0] == '\0' && strcmp(key, "filter.deny_packages") == 0)));
        bool is_main_en = (!key_trunc &&
                           ((strcmp(section, "main") == 0 && strcmp(key, "enabled") == 0) ||
                            (section[0] == '\0' && strcmp(key, "main.enabled") == 0)));
        bool is_filt_en = (!key_trunc &&
                           ((strcmp(section, "filter") == 0 && strcmp(key, "enabled") == 0) ||
                            (section[0] == '\0' && strcmp(key, "filter.enabled") == 0)));

        if (vc == '[') {
            toml::scan_string_array(
                fp,
                (is_scoop || is_deny) ? proc_name : nullptr,
                is_scoop ? &in_scoop : (is_deny ? &in_deny : nullptr));
        } else if (vc == '{') {
            toml::skip_inline_table(fp);
        } else {
            char val[128] = {0};
            bool val_trunc = false;
            toml::read_scalar(fp, vc, val, sizeof(val), &val_trunc);
            if (!val_trunc) {
                if (is_main_en) {
                    if (strcmp(val, "false") == 0) main_enabled = false;
                    else if (strcmp(val, "true") == 0) main_enabled = true;
                } else if (is_filt_en) {
                    if (strcmp(val, "false") == 0) filter_enabled = false;
                    else if (strcmp(val, "true") == 0) filter_enabled = true;
                }
            }
        }
    }

    fclose(fp);
    if (!main_enabled) return false;
    if (in_deny) return false;
    if (!filter_enabled) return true;
    return in_scoop;
}

inline bool target_list_contains(const char *target_path, const char *proc_name) {
    if (!target_path || !proc_name || proc_name[0] == '\0') return false;
    FILE *fp = fopen(target_path, "r");
    if (!fp) return false;

    char line[256];
    bool hit = false;
    while (fgets(line, sizeof(line), fp)) {
        bool has_nl = (strchr(line, '\n') != nullptr);
        char *comment = strchr(line, '#');
        if (comment) *comment = '\0';
        const char *p = skip_left_ws(line);
        char buf[256];
        copy_str(buf, sizeof(buf), p);
        strip_right_ws(buf);

        if (buf[0] != '\0' && buf[0] != '[') {
            size_t len = strlen(buf);
            while (len > 0 && (buf[len - 1] == '!' || buf[len - 1] == '?')) {
                buf[--len] = '\0';
            }
            strip_right_ws(buf);
            if (buf[0] != '\0' && match_pkg_or_subproc(proc_name, buf)) {
                hit = true;
                break;
            }
        }
        if (!has_nl) toml::discard_line(fp);
    }

    fclose(fp);
    return hit;
}

inline bool load_runtime_snapshot(const char *path, RuntimeSnapshot *out) {
    if (!path || !out) return false;
    *out = RuntimeSnapshot{};

    FILE *fp = fopen(path, "r");
    if (!fp) return false;

    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        bool has_nl = (strchr(line, '\n') != nullptr);
        strip_right_ws(line);
        const char *trimmed = skip_left_ws(line);
        if (trimmed[0] == '\0' || trimmed[0] == '#') {
            if (!has_nl) toml::discard_line(fp);
            continue;
        }
        const char *eq = strchr(trimmed, '=');
        if (!eq) {
            if (!has_nl) toml::discard_line(fp);
            continue;
        }
        size_t klen = static_cast<size_t>(eq - trimmed);
        char key[64];
        if (klen >= sizeof(key)) klen = sizeof(key) - 1;
        memcpy(key, trimmed, klen);
        key[klen] = '\0';
        strip_right_ws(key);

        const char *val = skip_left_ws(eq + 1);
        if (strcmp(key, "active") == 0) out->active = (strcmp(val, "1") == 0);
        else if (strcmp(key, "provider") == 0) copy_str(out->provider, sizeof(out->provider), val);
        else if (strcmp(key, "rkp_mfr") == 0) copy_str(out->rkp_mfr, sizeof(out->rkp_mfr), val);
        else if (strcmp(key, "stock_mfr") == 0) copy_str(out->stock_mfr, sizeof(out->stock_mfr), val);
        else if (strcmp(key, "stock_attest_mfr") == 0) copy_str(out->stock_attest_mfr, sizeof(out->stock_attest_mfr), val);
        else if (strcmp(key, "spoof_vendor") == 0) out->spoof_vendor = (strcmp(val, "1") == 0);
        else if (strcmp(key, "restore_unscoped") == 0) out->restore_unscoped = (strcmp(val, "1") == 0);
        else if (strcmp(key, "restore_all_apps") == 0) out->restore_all_apps = (strcmp(val, "1") == 0);
        else if (strcmp(key, "debug") == 0) out->debug = (strcmp(val, "1") == 0);

        if (!has_nl) toml::discard_line(fp);
    }

    fclose(fp);
    return true;
}

inline bool list_file_matches(const char *path, const char *proc_name) {
    if (!path || !proc_name || proc_name[0] == '\0') return false;
    FILE *fp = fopen(path, "r");
    if (!fp) return false;

    char line[256];
    bool matched = false;
    while (fgets(line, sizeof(line), fp)) {
        bool has_nl = (strchr(line, '\n') != nullptr);
        strip_right_ws(line);
        const char *p = skip_left_ws(line);
        if (p[0] != '\0' && p[0] != '#' && match_pkg_or_subproc(proc_name, p)) {
            matched = true;
            break;
        }
        if (!has_nl) toml::discard_line(fp);
    }
    fclose(fp);
    return matched;
}

inline RuleTargetGroup match_scope_rules(const char *rules_path, const char *proc_name) {
    if (!rules_path || !proc_name || proc_name[0] == '\0') return RuleTargetGroup::None;
    FILE *fp = fopen(rules_path, "r");
    if (!fp) return RuleTargetGroup::None;

    char line[320];
    RuleTargetGroup result = RuleTargetGroup::None;
    while (fgets(line, sizeof(line), fp)) {
        bool has_nl = (strchr(line, '\n') != nullptr);
        strip_right_ws(line);
        const char *p = skip_left_ws(line);
        if (p[0] == '\0' || p[0] == '#') {
            if (!has_nl) toml::discard_line(fp);
            continue;
        }

        // Format: <exact|pkg>|<gms|pixel>|<pattern>
        const char *sep1 = strchr(p, '|');
        const char *sep2 = sep1 ? strchr(sep1 + 1, '|') : nullptr;
        if (!sep1 || !sep2) {
            if (!has_nl) toml::discard_line(fp);
            continue;
        }

        size_t mlen = static_cast<size_t>(sep1 - p);
        size_t glen = static_cast<size_t>(sep2 - (sep1 + 1));
        const char *pattern = sep2 + 1;

        bool hit = false;
        if (mlen == 5 && memcmp(p, "exact", 5) == 0) {
            hit = match_exact_proc(proc_name, pattern);
        } else if (mlen == 3 && memcmp(p, "pkg", 3) == 0) {
            hit = match_pkg_or_subproc(proc_name, pattern);
        }

        if (hit) {
            if (glen == 3 && memcmp(sep1 + 1, "gms", 3) == 0) {
                result = RuleTargetGroup::GmsPhenotype;
                break;
            }
            if (glen == 5 && memcmp(sep1 + 1, "pixel", 5) == 0) {
                result = RuleTargetGroup::PixelApp;
                break;
            }
        }
        if (!has_nl) toml::discard_line(fp);
    }

    fclose(fp);
    return result;
}

inline bool provider_intercepts_process(const StatePaths &paths,
                                        const RuntimeSnapshot &snap,
                                        const char *proc_name) {
    if (strcmp(snap.provider, "omk") == 0) {
        return omk_routes_process(paths.omk_config, paths.omk_injector, proc_name);
    }
    if (strcmp(snap.provider, "tricky_store") == 0) {
        return target_list_contains(paths.ts_target, proc_name);
    }
    if (strcmp(snap.provider, "teesim") == 0) {
        return target_list_contains(paths.tee_target, proc_name);
    }
    struct stat st{};
    if (paths.omk_injector && stat(paths.omk_injector, &st) == 0) {
        return omk_routes_process(paths.omk_config, paths.omk_injector, proc_name);
    }
    if (paths.ts_target && stat(paths.ts_target, &st) == 0) {
        return target_list_contains(paths.ts_target, proc_name);
    }
    if (paths.tee_target && stat(paths.tee_target, &st) == 0) {
        return target_list_contains(paths.tee_target, proc_name);
    }
    return false;
}

inline bool provider_has_authoritative_scope(const StatePaths &paths,
                                             const RuntimeSnapshot &snap) {
    struct stat st{};
    if (strcmp(snap.provider, "omk") == 0) {
        return (paths.omk_config && omk_is_replace_mode(paths.omk_config)) ||
               (paths.omk_injector && stat(paths.omk_injector, &st) == 0);
    }
    if (strcmp(snap.provider, "tricky_store") == 0) {
        return paths.ts_target && stat(paths.ts_target, &st) == 0;
    }
    if (strcmp(snap.provider, "teesim") == 0) {
        return paths.tee_target && stat(paths.tee_target, &st) == 0;
    }
    return (paths.omk_injector && stat(paths.omk_injector, &st) == 0) ||
           (paths.ts_target && stat(paths.ts_target, &st) == 0) ||
           (paths.tee_target && stat(paths.tee_target, &st) == 0);
}

inline PolicyDecision evaluate_process(const char *proc_name,
                                       const StatePaths &paths,
                                       const RuntimeSnapshot &snap) {
    PolicyDecision out{};
    out.magic = kIpcMagic;
    out.mode = static_cast<uint8_t>(InterceptMode::Unchanged);

    if (!proc_name || proc_name[0] == '\0') return out;
    if (!snap.active || snap.rkp_mfr[0] == '\0' || snap.stock_mfr[0] == '\0') return out;
    if (strcmp(snap.stock_mfr, snap.rkp_mfr) == 0) return out;

    // Never touch DroidGuard / Play Integrity attestation worker processes.
    if (match_exact_proc(proc_name, "com.google.android.gms.unstable") ||
        match_exact_proc(proc_name, "com.google.android.gms:snet") ||
        match_exact_proc(proc_name, "com.google.android.gms:droidguard")) {
        return out;
    }

    const char *stock_attest = (snap.stock_attest_mfr[0] != '\0')
                                   ? snap.stock_attest_mfr
                                   : snap.stock_mfr;

    auto set_restore = [&](InterceptMode mode, bool restore_attest) {
        out.mode = static_cast<uint8_t>(mode);
        out.flags = snap.spoof_vendor ? kFlagOverrideVendor : 0;
        copy_str(out.prop_mfr, sizeof(out.prop_mfr), snap.stock_mfr);
        if (restore_attest && strcmp(stock_attest, snap.rkp_mfr) != 0) {
            copy_str(out.attest_mfr, sizeof(out.attest_mfr), stock_attest);
        } else {
            out.attest_mfr[0] = '\0';
        }
    };

    if (list_file_matches(paths.user_full, proc_name)) {
        set_restore(InterceptMode::RuntimeAndBuild, true);
        return out;
    }
    if (list_file_matches(paths.user_stealth, proc_name)) {
        set_restore(InterceptMode::BuildFieldsOnly, true);
        return out;
    }
    if (list_file_matches(paths.user_keep, proc_name)) {
        return out;
    }

    RuleTargetGroup grp = match_scope_rules(paths.scope_rules, proc_name);
    if (grp == RuleTargetGroup::GmsPhenotype) {
        // Restore device manufacturer for GMS Phenotype / Magic Cue while keeping
        // ro.product.manufacturer_for_attestation aligned with the active RKP keybox.
        set_restore(InterceptMode::RuntimeAndBuild, false);
        return out;
    }
    if (grp == RuleTargetGroup::PixelApp) {
        // Align manufacturer_for_attestation with whichever KeyMint backend actually serves
        // this UID: scooped apps hit the RKP provider; out-of-scope apps hit System KeyMint.
        bool handled_by_provider = provider_intercepts_process(paths, snap, proc_name);
        set_restore(InterceptMode::RuntimeAndBuild, !handled_by_provider);
        return out;
    }

    if (list_file_matches(paths.detectors, proc_name)) {
        return out;
    }

    const bool is_sandboxed = (strstr(proc_name, ":sandboxed_process") != nullptr);

    // Optional Keystore-synced inverse restore: when enabled with an authoritative
    // provider scope, in-scope processes keep RKP while unscoped ones restore stock OEM.
    if (snap.restore_unscoped &&
        !is_sandboxed &&
        provider_has_authoritative_scope(paths, snap)) {
        if (!provider_intercepts_process(paths, snap, proc_name)) {
            set_restore(InterceptMode::RuntimeAndBuild, true);
        }
        return out;
    }

    // Default restoration: restore stock OEM for all remaining non-protected processes
    // (user apps and system apps alike), while protecting detectors, Pixel/GMS rules,
    // GMS internal sub-processes, and in-scope Play Store (com.android.vending).
    if (snap.restore_all_apps && !is_sandboxed) {
        if (strncmp(proc_name, "com.google.android.gms:", 23) == 0) {
            return out;
        }
        if (match_pkg_or_subproc(proc_name, "com.android.vending") &&
            provider_intercepts_process(paths, snap, proc_name)) {
            return out;
        }
        set_restore(InterceptMode::RuntimeAndBuild, true);
        return out;
    }

    return out;
}

inline void log_decision(const char *log_path, const char *proc_name, const PolicyDecision &dec) {
    if (!log_path || log_path[0] == '\0') return;
    static pthread_mutex_t log_mutex = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&log_mutex);

    struct stat st{};
    const char *mode = "a";
    if (stat(log_path, &st) == 0 && st.st_size > 256 * 1024) {
        mode = "w";
    }
    FILE *fp = fopen(log_path, mode);
    if (fp) {
        time_t now = time(nullptr);
        struct tm tm_now{};
        localtime_r(&now, &tm_now);
        char ts[32] = {0};
        strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);

        const char *tag = "PASS_THROUGH";
        if (dec.mode == static_cast<uint8_t>(InterceptMode::BuildFieldsOnly)) tag = "BUILD_ONLY";
        else if (dec.mode == static_cast<uint8_t>(InterceptMode::RuntimeAndBuild)) tag = "RUNTIME+BUILD";

        fprintf(fp, "[%s] %s -> %s prop=%s attest=%s\n",
                ts,
                proc_name ? proc_name : "?",
                tag,
                dec.prop_mfr[0] ? dec.prop_mfr : "(keep)",
                dec.attest_mfr[0] ? dec.attest_mfr : "(keep)");
        fclose(fp);
        chmod(log_path, 0644);
    }

    pthread_mutex_unlock(&log_mutex);
}

} // namespace rkp_scope
