#pragma once

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

#include "prop_overlay.hpp"

namespace rkp_scope {

constexpr uint32_t kIpcMagic = 0x524B5331u; // "RKS1"
constexpr size_t kMaxProcName = 256;

enum class InterceptMode : uint8_t {
    Unchanged = 0,
    BuildFieldsOnly = 1,
    RuntimeAndBuild = 2,
};

struct PolicyRequest {
    uint32_t magic;
    uint32_t proc_len;
};

struct PolicyDecision {
    uint32_t magic;
    uint8_t mode;
    uint8_t flags;
    char prop_mfr[PROP_VALUE_MAX];
    char attest_mfr[PROP_VALUE_MAX];
};

namespace io {

inline bool read_all(int fd, void *dst, size_t len) {
    auto *cursor = static_cast<uint8_t *>(dst);
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t got = read(fd, cursor, remaining);
        if (got < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (got == 0) return false;
        cursor += got;
        remaining -= static_cast<size_t>(got);
    }
    return true;
}

inline bool write_all(int fd, const void *src, size_t len) {
    const auto *cursor = static_cast<const uint8_t *>(src);
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t sent = write(fd, cursor, remaining);
        if (sent < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (sent == 0) return false;
        cursor += sent;
        remaining -= static_cast<size_t>(sent);
    }
    return true;
}

} // namespace io
} // namespace rkp_scope
