#pragma once

#include <dlfcn.h>
#include <jni.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/system_properties.h>
#include <sys/types.h>

#include "ipc_protocol.hpp"
#include "prop_overlay.hpp"
#include "zygisk.hpp"

namespace rkp_scope {

inline void configure_overlay(PropertyOverlay *overlay, const PolicyDecision &dec) {
    if (!overlay) return;
    overlay->configure(dec.prop_mfr, dec.attest_mfr, (dec.flags & kFlagOverrideVendor) != 0);
}

namespace detail {

using PropCallbackFn = void (*)(void *, const char *, const char *, uint32_t);
using PropReadCbFn = void (*)(const prop_info *, PropCallbackFn, void *);
using PropGetFn = int (*)(const char *, char *);

inline PropertyOverlay g_overlay;
inline PropReadCbFn g_orig_read_cb = nullptr;
inline PropGetFn g_orig_prop_get = nullptr;

struct ReadCallbackClosure {
    PropCallbackFn upstream_cb;
    void *upstream_ctx;
};

inline void prop_read_trampoline(void *ctx, const char *name, const char *value, uint32_t serial) {
    auto *closure = static_cast<ReadCallbackClosure *>(ctx);
    const char *override_val = g_overlay.resolve(name);
    closure->upstream_cb(closure->upstream_ctx, name, override_val ? override_val : value, serial);
}

inline void hooked_read_callback(const prop_info *pi, PropCallbackFn cb, void *ctx) {
    if (!g_orig_read_cb) return;
    if (cb && g_overlay.prop_mfr[0] != '\0') {
        ReadCallbackClosure closure{cb, ctx};
        g_orig_read_cb(pi, prop_read_trampoline, &closure);
        return;
    }
    g_orig_read_cb(pi, cb, ctx);
}

inline int hooked_prop_get(const char *name, char *value) {
    const char *override_val = g_overlay.resolve(name);
    if (override_val && value) {
        size_t len = strlen(override_val);
        if (len >= PROP_VALUE_MAX) len = PROP_VALUE_MAX - 1;
        memcpy(value, override_val, len);
        value[len] = '\0';
        return static_cast<int>(len);
    }
    return g_orig_prop_get ? g_orig_prop_get(name, value) : 0;
}

struct PhdrSearchState {
    const char *suffix;
    uintptr_t probe_addr;
    dev_t dev;
    ino_t ino;
    bool has_probe;
    bool has_stat;
};

inline bool path_ends_with(const char *path, const char *suffix) {
    if (!path || !suffix) return false;
    size_t plen = strlen(path);
    size_t slen = strlen(suffix);
    return plen >= slen && strcmp(path + plen - slen, suffix) == 0;
}

inline int phdr_visitor(struct dl_phdr_info *info, size_t, void *data) {
    auto *state = static_cast<PhdrSearchState *>(data);
    if (!info || !info->dlpi_name || !path_ends_with(info->dlpi_name, state->suffix)) {
        return 0;
    }
    if (info->dlpi_addr != 0) {
        uintptr_t vaddr = (info->dlpi_phnum > 0 && info->dlpi_phdr)
                              ? info->dlpi_phdr[0].p_vaddr
                              : 0;
        state->probe_addr = static_cast<uintptr_t>(info->dlpi_addr + vaddr);
        state->has_probe = true;
    }
    struct stat st{};
    if (stat(info->dlpi_name, &st) == 0) {
        state->dev = st.st_dev;
        state->ino = st.st_ino;
        state->has_stat = true;
    }
    return 1;
}

inline bool resolve_vma_identity(uintptr_t probe_addr, const char *suffix,
                                 dev_t *out_dev, ino_t *out_ino) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return false;
    char line[512];
    bool ok = false;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long lo = 0, hi = 0;
        unsigned int maj = 0, min = 0;
        unsigned long long ino = 0;
        char path[256] = {0};
        int n = sscanf(line, "%llx-%llx %*4s %*x %x:%x %llu %255s",
                       &lo, &hi, &maj, &min, &ino, path);
        if (n >= 5) {
            bool addr_hit = (probe_addr != 0 &&
                             probe_addr >= static_cast<uintptr_t>(lo) &&
                             probe_addr < static_cast<uintptr_t>(hi));
            bool suffix_hit = (n == 6 && path_ends_with(path, suffix));
            if (addr_hit || (probe_addr == 0 && suffix_hit)) {
                *out_dev = makedev(maj, min);
                *out_ino = static_cast<ino_t>(ino);
                ok = true;
                break;
            }
        }
    }
    fclose(fp);
    return ok;
}

inline void write_java_static_string(JNIEnv *env, jclass cls, const char *field_name, const char *val) {
    if (!val || val[0] == '\0') return;
    jfieldID fid = env->GetStaticFieldID(cls, field_name, "Ljava/lang/String;");
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return;
    }
    if (!fid) return;
    jstring jval = env->NewStringUTF(val);
    if (!jval) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return;
    }
    env->SetStaticObjectField(cls, fid, jval);
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->DeleteLocalRef(jval);
}

// Early Android 14 leaves MANUFACTURER_FOR_ATTESTATION as "unknown" and ID attestation
// falls back to MANUFACTURER; keep the pre-restore value so the attested ID stays unchanged.
inline void pin_attestation_manufacturer(JNIEnv *env, jclass cls) {
    jfieldID attest_fid = env->GetStaticFieldID(cls, "MANUFACTURER_FOR_ATTESTATION", "Ljava/lang/String;");
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return;
    }
    jfieldID mfr_fid = env->GetStaticFieldID(cls, "MANUFACTURER", "Ljava/lang/String;");
    if (env->ExceptionCheck() || !attest_fid || !mfr_fid) {
        env->ExceptionClear();
        return;
    }
    auto *attest = static_cast<jstring>(env->GetStaticObjectField(cls, attest_fid));
    bool missing = (attest == nullptr);
    if (!missing) {
        const char *val = env->GetStringUTFChars(attest, nullptr);
        missing = !val || val[0] == '\0' || strcmp(val, "unknown") == 0;
        if (val) env->ReleaseStringUTFChars(attest, val);
        env->DeleteLocalRef(attest);
    }
    if (!missing) return;
    jobject mfr = env->GetStaticObjectField(cls, mfr_fid);
    if (mfr) {
        env->SetStaticObjectField(cls, attest_fid, mfr);
        env->DeleteLocalRef(mfr);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
}

} // namespace detail

inline bool locate_loaded_library(const char *suffix, dev_t *out_dev, ino_t *out_ino) {
    if (!suffix || !out_dev || !out_ino) return false;
    detail::PhdrSearchState state{suffix, 0, 0, 0, false, false};
    dl_iterate_phdr(detail::phdr_visitor, &state);
    if (detail::resolve_vma_identity(state.has_probe ? state.probe_addr : 0,
                                     suffix, out_dev, out_ino)) {
        return true;
    }
    if (state.has_stat) {
        *out_dev = state.dev;
        *out_ino = state.ino;
        return true;
    }
    return false;
}

inline bool install_runtime_hooks(zygisk::Api *api) {
    if (!api) return false;
    dev_t dev = 0;
    ino_t ino = 0;
    if (!locate_loaded_library("/libandroid_runtime.so", &dev, &ino)) {
        return false;
    }
    api->pltHookRegister(
        dev, ino,
        "__system_property_read_callback",
        reinterpret_cast<void *>(detail::hooked_read_callback),
        reinterpret_cast<void **>(&detail::g_orig_read_cb));
    api->pltHookRegister(
        dev, ino,
        "__system_property_get",
        reinterpret_cast<void *>(detail::hooked_prop_get),
        reinterpret_cast<void **>(&detail::g_orig_prop_get));
    return api->pltHookCommit();
}

inline void patch_java_build_fields(JNIEnv *env, const PropertyOverlay &overlay) {
    if (!env || overlay.prop_mfr[0] == '\0') return;
    jclass build_cls = env->FindClass("android/os/Build");
    if (env->ExceptionCheck() || !build_cls) {
        env->ExceptionClear();
        return;
    }
    if (overlay.attest_mfr[0] != '\0') {
        detail::write_java_static_string(env, build_cls, "MANUFACTURER_FOR_ATTESTATION", overlay.attest_mfr);
    } else {
        detail::pin_attestation_manufacturer(env, build_cls);
    }
    detail::write_java_static_string(env, build_cls, "MANUFACTURER", overlay.prop_mfr);
    env->DeleteLocalRef(build_cls);
}

} // namespace rkp_scope
