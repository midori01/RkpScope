#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__ANDROID__) || defined(__BIONIC__)
#include <sys/system_properties.h>
#endif

#ifndef PROP_VALUE_MAX
#define PROP_VALUE_MAX 92
#endif

namespace rkp_scope {

enum PolicyFlags : uint8_t {
    kFlagOverrideVendor = 1u << 0,
};

struct PropertyOverlay {
    char prop_mfr[PROP_VALUE_MAX] = {0};
    char attest_mfr[PROP_VALUE_MAX] = {0};
    bool include_vendor = false;

    void configure(const char *main_mfr, const char *attest, bool override_vendor) {
        size_t mlen = main_mfr ? strnlen(main_mfr, PROP_VALUE_MAX - 1) : 0;
        if (mlen > 0) memcpy(prop_mfr, main_mfr, mlen);
        prop_mfr[mlen] = '\0';

        size_t alen = attest ? strnlen(attest, PROP_VALUE_MAX - 1) : 0;
        if (alen > 0) memcpy(attest_mfr, attest, alen);
        attest_mfr[alen] = '\0';

        include_vendor = override_vendor;
    }

    const char *resolve(const char *prop_name) const {
        if (!prop_name) return nullptr;

        struct Rule {
            const char *name;
            const char *value;
            bool enabled;
        };
        const Rule rules[] = {
            {"ro.product.manufacturer", prop_mfr, prop_mfr[0] != '\0'},
            {"ro.product.manufacturer_for_attestation", attest_mfr, attest_mfr[0] != '\0'},
            {"ro.product.vendor.manufacturer", prop_mfr, include_vendor && prop_mfr[0] != '\0'},
        };

        for (const auto &r : rules) {
            if (r.enabled && strcmp(prop_name, r.name) == 0) {
                return r.value;
            }
        }
        return nullptr;
    }
};

} // namespace rkp_scope
