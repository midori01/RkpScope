#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

typedef void *(*dlsym_fn)(void *, const char *);
typedef bool (*is_declared_fn)(const char *);

static dlsym_fn g_real_dlsym = NULL;
static is_declared_fn g_real_is_declared = NULL;

static dlsym_fn resolve_real_dlsym(void) {
    dlsym_fn fn = __atomic_load_n(&g_real_dlsym, __ATOMIC_ACQUIRE);
    if (fn) return fn;
    fn = (dlsym_fn)dlvsym(RTLD_NEXT, "dlsym", "LIBC");
    if (!fn) {
        void *h = dlopen("libdl.so", RTLD_LAZY | RTLD_NOLOAD);
        if (h) fn = (dlsym_fn)dlvsym(h, "dlsym", "LIBC");
    }
    if (fn) __atomic_store_n(&g_real_dlsym, fn, __ATOMIC_RELEASE);
    return fn;
}

static is_declared_fn resolve_real_is_declared(void) {
    is_declared_fn fn = __atomic_load_n(&g_real_is_declared, __ATOMIC_ACQUIRE);
    if (fn) return fn;
    dlsym_fn rd = resolve_real_dlsym();
    if (!rd) return NULL;
    fn = (is_declared_fn)rd(RTLD_NEXT, "AServiceManager_isDeclared");
    if (!fn) {
        void *h = dlopen("libbinder_ndk.so", RTLD_LAZY | RTLD_NOLOAD);
        if (h) fn = (is_declared_fn)rd(h, "AServiceManager_isDeclared");
    }
    if (fn) __atomic_store_n(&g_real_is_declared, fn, __ATOMIC_RELEASE);
    return fn;
}

__attribute__((constructor))
static void omk_nosb_init(void) {
    resolve_real_dlsym();
}

static bool is_strongbox_hal(const char *instance) {
    if (!instance) return false;
    return strcmp(instance, "android.hardware.security.keymint.IKeyMintDevice/strongbox") == 0 ||
           strcmp(instance, "android.hardware.security.sharedsecret.ISharedSecret/strongbox") == 0 ||
           strcmp(instance, "android.hardware.security.keymint.IRemotelyProvisionedComponent/strongbox") == 0;
}

static bool hooked_isDeclared(const char *instance) {
    if (is_strongbox_hal(instance)) {
        return false;
    }
    is_declared_fn orig = resolve_real_is_declared();
    return orig ? orig(instance) : false;
}

__attribute__((visibility("default")))
bool AServiceManager_isDeclared(const char *instance) {
    return hooked_isDeclared(instance);
}

__attribute__((visibility("default")))
void *dlsym(void *handle, const char *symbol) {
    if (symbol && strcmp(symbol, "AServiceManager_isDeclared") == 0) {
        return (void *)&hooked_isDeclared;
    }
    dlsym_fn rd = resolve_real_dlsym();
    return rd ? rd(handle, symbol) : NULL;
}
