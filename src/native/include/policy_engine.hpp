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
    bool debug = false;
};

// Implemented in rust/companion.
extern "C" {
bool rkp_load_snapshot(const char *path, RuntimeSnapshot *out);
void rkp_evaluate(const char *process, const StatePaths *paths, const RuntimeSnapshot *snap,
                  PolicyDecision *out);
bool rkp_omk_routes(const char *config, const char *injector, const char *process);
bool rkp_target_list_contains(const char *path, const char *process);
}

static_assert(PROP_VALUE_MAX == 92 && sizeof(RuntimeSnapshot) == 311 &&
              sizeof(PolicyDecision) == 192 && sizeof(StatePaths) == 11 * sizeof(void *),
              "layout must match rust/companion/src/lib.rs");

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

inline bool load_runtime_snapshot(const char *path, RuntimeSnapshot *out) {
    return path && out && rkp_load_snapshot(path, out);
}

inline bool omk_routes_process(const char *config_toml_path,
                               const char *injector_toml_path,
                               const char *proc_name) {
    return rkp_omk_routes(config_toml_path, injector_toml_path, proc_name);
}

inline bool target_list_contains(const char *target_path, const char *proc_name) {
    return rkp_target_list_contains(target_path, proc_name);
}

inline PolicyDecision evaluate_process(const char *proc_name,
                                       const StatePaths &paths,
                                       const RuntimeSnapshot &snap) {
    PolicyDecision out{};
    out.magic = kIpcMagic;
    rkp_evaluate(proc_name, &paths, &snap, &out);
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
