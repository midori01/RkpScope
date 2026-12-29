#!/usr/bin/env bash
# Portable build, test, and staging script for RKP Scope (arm64-v8a).
# Supports Android NDK cross-compilation (GitHub Actions / Linux / macOS)
# and native Termux bionic compilation on arm64 Android devices.
set -euo pipefail
cd "$(dirname "$0")"

VERSION="$(awk -F= '$1 == "version" { gsub(/\r/, "", $2); print $2; exit }' module.prop.in)"
[ -n "$VERSION" ] || { echo "ERROR: Missing version in module.prop.in" >&2; exit 1; }
OUT_NAME="RKP-Scope-${VERSION}.zip"
STAGE_DIR="build/stage"

rm -rf "$STAGE_DIR"
mkdir -p build dist "$STAGE_DIR/zygisk" "$STAGE_DIR/bin" "$STAGE_DIR/lib"

# 1. Host / device unit tests
HOST_CXX="${CXX:-$(command -v clang++ || command -v g++)}"
ROOT="$PWD"
. tests/rkpctl_env.sh
"$HOST_CXX" -std=c++17 -Wall -Wextra -Werror -O2 \
    -Isrc/native/include \
    tests/native_policy_test.cpp "$RKP_POLICY_LIB" -o build/native_policy_test
./build/native_policy_test
cargo test --quiet --locked --manifest-path rust/Cargo.toml --target-dir build/rust \
    -p rkp-core -p rkpctl
bash tests/boot_flow_test.sh
bash tests/webui_ctrl_test.sh

JAVAC_BIN="$(command -v javac || true)"
[ -n "$JAVAC_BIN" ] || { echo "ERROR: javac not found" >&2; exit 1; }
rm -rf build/kbtool-classes build/kbtool.jar
mkdir -p build/kbtool-classes
if ! LC_ALL=C "$JAVAC_BIN" --release 8 -d build/kbtool-classes src/kbtool/com/rkpscope/kbtool/*.java 2>build/javac.err; then
    if grep -qi 'release version 8 not supported' build/javac.err; then
        rm -f build/javac.err
        "$JAVAC_BIN" --release 11 -d build/kbtool-classes src/kbtool/com/rkpscope/kbtool/*.java
    else
        cat build/javac.err >&2
        rm -f build/javac.err
        exit 1
    fi
fi
rm -f build/javac.err
bash tests/kbtool_test.sh

find_d8() {
    local d8_bin cand
    d8_bin="$(command -v d8 || true)"
    if [ -n "$d8_bin" ] && [ -x "$d8_bin" ]; then
        printf '%s\n' "$d8_bin"
        return 0
    fi
    if [ -n "${ANDROID_HOME:-}" ] && [ -d "$ANDROID_HOME/build-tools" ]; then
        d8_bin=""
        while IFS= read -r cand; do
            if [ -f "$cand" ] && [ -x "$cand" ]; then
                d8_bin="$cand"
            fi
        done < <(ls -1d "$ANDROID_HOME/build-tools"/*/d8 2>/dev/null | sort -V || true)
        if [ -n "$d8_bin" ]; then
            printf '%s\n' "$d8_bin"
            return 0
        fi
    fi
    return 1
}
D8_BIN="$(find_d8 || true)"
[ -n "$D8_BIN" ] || { echo "ERROR: d8 not found on PATH or in ANDROID_HOME/build-tools" >&2; exit 1; }
"$D8_BIN" --min-api 26 --output build/kbtool.jar build/kbtool-classes/com/rkpscope/kbtool/*.class
if ! unzip -l build/kbtool.jar | awk '$NF == "classes.dex" && ($1 + 0) > 0 { ok = 1 } END { exit !ok }'; then
    echo "ERROR: build/kbtool.jar missing classes.dex" >&2
    exit 1
fi

# 2. Shell & WebUI syntax checks
for script in src/shell/asn1_rkp.sh src/shell/post-fs-data.sh src/shell/service.sh \
              src/shell/action.sh src/shell/customize.sh src/shell/uninstall.sh \
              src/shell/webui_ctrl.sh src/shell/strongbox_off.sh \
              src/shell/post-mount.sh src/shell/boot-completed.sh; do
    bash -n "$script"
done
if command -v node >/dev/null 2>&1; then
    node --check src/webroot/app.js
fi

# 3. Locate toolchain (Android NDK cross-toolchain vs on-device Termux bionic)
find_ndk_root() {
    for d in "${ANDROID_NDK_ROOT:-}" "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_LATEST_HOME:-}"; do
        if [ -n "$d" ] && [ -d "$d/toolchains/llvm/prebuilt" ]; then
            printf '%s\n' "$d"
            return 0
        fi
    done
    if [ -n "${ANDROID_HOME:-}" ] && [ -d "$ANDROID_HOME/ndk" ]; then
        local latest
        latest="$(ls -1d "$ANDROID_HOME/ndk"/*/toolchains/llvm/prebuilt 2>/dev/null | sort -V | tail -n 1 || true)"
        if [ -n "$latest" ]; then
            printf '%s\n' "${latest%/toolchains/llvm/prebuilt}"
            return 0
        fi
    fi
    return 1
}

NDK_ROOT="$(find_ndk_root || true)"
TERMUX_LIB="${PREFIX:-/data/data/com.termux/files/usr}/lib"
READELF_BIN="$(command -v llvm-readelf || true)"
NM_BIN="$(command -v llvm-nm || true)"

# 3a. Rust parsers: rkpctl for the shell scripts, a static library for Zygisk
RUST_TARGET=aarch64-linux-android
RUST_OUT="build/rust-android/$RUST_TARGET/release"
rust_flags="-Clink-arg=-Wl,-z,max-page-size=16384"
if [ -n "$NDK_ROOT" ]; then
    HOST_TAG="$(ls -1 "$NDK_ROOT/toolchains/llvm/prebuilt" | head -n 1)"
    rust_linker="$NDK_ROOT/toolchains/llvm/prebuilt/$HOST_TAG/bin/aarch64-linux-android24-clang"
else
    # Termux's clang adds a RUNPATH to its own prefix, which must not ship.
    # The linker runs it without termux-exec, so /usr/bin/env would not resolve.
    printf '#!%s\n' "$(command -v bash)" > build/ld-no-rpath
    cat >> build/ld-no-rpath <<'EOF'
args=()
for arg in "$@"; do
    case "$arg" in
        -rpath=*) ;;
        *) args+=("$arg") ;;
    esac
done
exec ld.lld "${args[@]}"
EOF
    chmod +x build/ld-no-rpath
    rust_linker=clang
    rust_flags="$rust_flags"$'\x1f'"-Clink-arg=--ld-path=$PWD/build/ld-no-rpath"
fi
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$rust_linker" \
CARGO_ENCODED_RUSTFLAGS="$rust_flags" \
    cargo build --release --locked --manifest-path rust/Cargo.toml \
    --target "$RUST_TARGET" --target-dir build/rust-android -p rkpctl -p rkp-companion
cp "$RUST_OUT/rkpctl" "$STAGE_DIR/bin/rkpctl"

if [ -n "$NDK_ROOT" ]; then
    HOST_TAG="$(ls -1 "$NDK_ROOT/toolchains/llvm/prebuilt" | head -n 1)"
    TC_BIN="$NDK_ROOT/toolchains/llvm/prebuilt/$HOST_TAG/bin"
    TARGET_CC="$TC_BIN/aarch64-linux-android24-clang"
    TARGET_CXX="$TC_BIN/aarch64-linux-android24-clang++"
    READELF_BIN="$TC_BIN/llvm-readelf"
    NM_BIN="$TC_BIN/llvm-nm"
    [ -x "$TARGET_CXX" ] || { echo "ERROR: Missing $TARGET_CXX in NDK $NDK_ROOT" >&2; exit 1; }

    "$TARGET_CXX" \
        -fPIC -O2 -Wall -Wextra -Werror \
        -std=c++17 -fno-exceptions -fno-rtti -fno-threadsafe-statics -nostdlib++ \
        -fvisibility=hidden -fvisibility-inlines-hidden \
        -ffunction-sections -fdata-sections \
        -Isrc/native/include \
        -shared \
        -Wl,--gc-sections -Wl,--no-undefined -Wl,-z,now -Wl,-z,relro -Wl,-z,max-page-size=16384 -s \
        src/native/zygisk_entry.cpp "$RUST_OUT/librkp_companion.a" \
        -Wl,--exclude-libs,ALL -ldl -lm -lc \
        -o "$STAGE_DIR/zygisk/arm64-v8a.so"
    "$TARGET_CC" -shared -fPIC -O2 -fvisibility=hidden -Wl,-soname,libomk_nosb.so \
        -Wl,-z,max-page-size=16384 -s src/native/strongbox/omk_nosb.c -ldl \
        -o "$STAGE_DIR/lib/libomk_nosb.so"
    "$TARGET_CC" -fPIE -pie -O2 -Wl,-z,max-page-size=16384 -s \
        src/native/strongbox/omk_db_clean.c -ldl -o "$STAGE_DIR/bin/omk_db_clean"
elif [ -f "$TERMUX_LIB/crtbegin_so.o" ] && [ -d /system/lib64 ]; then
    clang_rt="$(clang++ --print-libgcc-file-name)"
    clang++ \
        --target=aarch64-linux-android24 \
        -fPIC -O2 -Wall -Wextra -Werror \
        -std=c++17 -fno-exceptions -fno-rtti -fno-threadsafe-statics \
        -fvisibility=hidden -fvisibility-inlines-hidden \
        -ffunction-sections -fdata-sections \
        -Isrc/native/include \
        -c src/native/zygisk_entry.cpp -o build/zygisk_entry.o

    ld.lld \
        -shared --gc-sections -s --no-undefined \
        -z now -z relro -z max-page-size=16384 \
        "$TERMUX_LIB/crtbegin_so.o" \
        build/zygisk_entry.o "$RUST_OUT/librkp_companion.a" --exclude-libs ALL \
        "$clang_rt" \
        "$TERMUX_LIB/crtend_so.o" \
        -L/system/lib64 -ldl -lm -lc \
        -o "$STAGE_DIR/zygisk/arm64-v8a.so"
    rm -f build/zygisk_entry.o

    clang --target=aarch64-linux-android24 -fPIC -O2 -fvisibility=hidden \
        -c src/native/strongbox/omk_nosb.c -o build/omk_nosb.o
    ld.lld -shared -s --no-undefined -soname libomk_nosb.so -z max-page-size=16384 \
        "$TERMUX_LIB/crtbegin_so.o" build/omk_nosb.o "$clang_rt" "$TERMUX_LIB/crtend_so.o" \
        -L/system/lib64 -ldl -lc -o "$STAGE_DIR/lib/libomk_nosb.so"

    clang --target=aarch64-linux-android24 -fPIE -O2 \
        -c src/native/strongbox/omk_db_clean.c -o build/omk_db_clean.o
    ld.lld -pie -s --no-undefined --dynamic-linker /system/bin/linker64 -z max-page-size=16384 \
        "$TERMUX_LIB/crtbegin_dynamic.o" build/omk_db_clean.o "$clang_rt" "$TERMUX_LIB/crtend_android.o" \
        -L/system/lib64 -ldl -lc -o "$STAGE_DIR/bin/omk_db_clean"
    rm -f build/omk_nosb.o build/omk_db_clean.o
else
    echo "ERROR: Set ANDROID_NDK_ROOT / ANDROID_NDK_HOME or run inside Termux with Clang + ld.lld." >&2
    exit 1
fi

# 4. Binary ABI hygiene checks
[ -x "$READELF_BIN" ] || { echo "ERROR: llvm-readelf not found" >&2; exit 1; }
[ -x "$NM_BIN" ] || { echo "ERROR: llvm-nm not found" >&2; exit 1; }

dyn="$("$READELF_BIN" -d "$STAGE_DIR/zygisk/arm64-v8a.so")"
needed="$(printf '%s\n' "$dyn" | grep NEEDED || true)"
printf 'DT_NEEDED:\n%s\n' "$needed"
if printf '%s\n' "$needed" | grep -qE "libc\+\+|c\+\+_shared|libstdc"; then
    echo "ERROR: Forbidden C++ runtime dependency in Zygisk .so" >&2
    exit 1
fi
if printf '%s\n' "$dyn" | grep -qE "RUNPATH|RPATH"; then
    echo "ERROR: Unexpected RUNPATH/RPATH in Zygisk .so" >&2
    exit 1
fi
bad_und="$("$READELF_BIN" --dyn-syms "$STAGE_DIR/zygisk/arm64-v8a.so" | awk '$7 == "UND" && $8 != "" && $8 !~ /@LIBC/ { print $8 }')"
if [ -n "$bad_und" ]; then
    echo "ERROR: Unexpected non-LIBC undefined symbols:" >&2
    printf '%s\n' "$bad_und" >&2
    exit 1
fi
exports="$("$NM_BIN" -D --defined-only "$STAGE_DIR/zygisk/arm64-v8a.so")"
printf '%s\n' "$exports" | grep -q "zygisk_module_entry" || { echo "Missing zygisk_module_entry" >&2; exit 1; }
printf '%s\n' "$exports" | grep -q "zygisk_companion_entry" || { echo "Missing zygisk_companion_entry" >&2; exit 1; }

for helper in "$STAGE_DIR/lib/libomk_nosb.so" "$STAGE_DIR/bin/omk_db_clean" "$STAGE_DIR/bin/rkpctl"; do
    dyn="$("$READELF_BIN" -d "$helper")"
    needed="$(printf '%s\n' "$dyn" | grep NEEDED)"
    printf '%s DT_NEEDED:\n%s\n' "${helper##*/}" "$needed"
    if printf '%s\n' "$dyn" | grep -qE "RUNPATH|RPATH"; then
        echo "ERROR: Unexpected RUNPATH/RPATH in $helper" >&2
        exit 1
    fi
    if printf '%s\n' "$needed" | grep -qvE '\[(libdl|libc|libm)\.so\]$'; then
        echo "ERROR: Unexpected dependency in $helper" >&2
        exit 1
    fi
done
exports="$("$NM_BIN" -D --defined-only "$STAGE_DIR/lib/libomk_nosb.so")"
printf '%s\n' "$exports" | grep -q ' AServiceManager_isDeclared$' || { echo "Missing AServiceManager_isDeclared" >&2; exit 1; }
printf '%s\n' "$exports" | grep -q ' dlsym$' || { echo "Missing dlsym" >&2; exit 1; }

# 5. Bionic dlopen(RTLD_NOW) + dlsym smoke test when running natively on Android arm64
if [ "$(uname -m)" = "aarch64" ] && [ -d /system/lib64 ] && command -v clang >/dev/null 2>&1; then
    smoke_cc="${TARGET_CC:-clang}"
    cat > build/dlopen_smoke.c <<'EOF'
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 1;
    }
    if (!dlsym(handle, "zygisk_module_entry") || !dlsym(handle, "zygisk_companion_entry")) {
        fprintf(stderr, "dlsym failed: %s\n", dlerror());
        dlclose(handle);
        return 1;
    }
    dlclose(handle);
    puts("PASS: bionic dlopen(RTLD_NOW) + dlsym");
    return 0;
}
EOF
    "$smoke_cc" --target=aarch64-linux-android24 -O2 build/dlopen_smoke.c -ldl -o build/dlopen_smoke
    LD_LIBRARY_PATH="" ./build/dlopen_smoke "$(pwd)/$STAGE_DIR/zygisk/arm64-v8a.so"
    rm -f build/dlopen_smoke.c build/dlopen_smoke
fi

# 6. Assemble stage directory and package module archive
cp -R src/meta/META-INF "$STAGE_DIR/"
cp -R src/webroot "$STAGE_DIR/webroot"
cp module.prop.in "$STAGE_DIR/module.prop"
cp src/shell/asn1_rkp.sh "$STAGE_DIR/asn1_rkp.sh"
cp src/shell/post-fs-data.sh "$STAGE_DIR/post-fs-data.sh"
cp src/shell/{strongbox_off,post-mount,boot-completed}.sh "$STAGE_DIR/"
cp src/shell/service.sh "$STAGE_DIR/service.sh"
cp src/shell/action.sh "$STAGE_DIR/action.sh"
cp src/shell/customize.sh "$STAGE_DIR/customize.sh"
cp src/shell/uninstall.sh "$STAGE_DIR/uninstall.sh"
cp src/shell/webui_ctrl.sh "$STAGE_DIR/webui_ctrl.sh"
cp src/config/detectors.list "$STAGE_DIR/detectors.list"
cp src/config/user_green.list "$STAGE_DIR/user_green.list"
cp src/config/user_stealth.list "$STAGE_DIR/user_stealth.list"
cp build/kbtool.jar "$STAGE_DIR/kbtool.jar"
if [ -d build/lkm ]; then
    lkm_found=0
    for ko in build/lkm/rkpvb-*.ko; do
        [ -f "$ko" ] || continue
        if [ "$lkm_found" -eq 0 ]; then
            mkdir -p "$STAGE_DIR/lkm"
            lkm_found=1
        fi
        cp "$ko" "$STAGE_DIR/lkm/"
        chmod 0644 "$STAGE_DIR/lkm/$(basename "$ko")"
    done
fi

chmod 0755 \
    "$STAGE_DIR/webroot" \
    "$STAGE_DIR/post-fs-data.sh" \
    "$STAGE_DIR/strongbox_off.sh" \
    "$STAGE_DIR/post-mount.sh" \
    "$STAGE_DIR/boot-completed.sh" \
    "$STAGE_DIR/bin/omk_db_clean" \
    "$STAGE_DIR/bin/rkpctl" \
    "$STAGE_DIR/service.sh" \
    "$STAGE_DIR/action.sh" \
    "$STAGE_DIR/uninstall.sh" \
    "$STAGE_DIR/webui_ctrl.sh" \
    "$STAGE_DIR/META-INF/com/google/android/update-binary"
chmod 0644 \
    "$STAGE_DIR/module.prop" \
    "$STAGE_DIR/asn1_rkp.sh" \
    "$STAGE_DIR/customize.sh" \
    "$STAGE_DIR/detectors.list" \
    "$STAGE_DIR/user_green.list" \
    "$STAGE_DIR/user_stealth.list" \
    "$STAGE_DIR/kbtool.jar" \
    "$STAGE_DIR/webroot/index.html" \
    "$STAGE_DIR/webroot/styles.css" \
    "$STAGE_DIR/webroot/app.js" \
    "$STAGE_DIR/zygisk/arm64-v8a.so" \
    "$STAGE_DIR/lib/libomk_nosb.so" \
    "$STAGE_DIR/META-INF/com/google/android/updater-script"

find "$STAGE_DIR" -type d -exec chmod 0755 {} +
rm -f dist/RKP-Scope-*.zip dist/RKP-Scope-*.zip.sha256
(cd "$STAGE_DIR" && zip -r -q "../../dist/$OUT_NAME" .)
(cd dist && sha256sum "$OUT_NAME" > "${OUT_NAME}.sha256")
unzip -l "dist/$OUT_NAME"
cat "dist/${OUT_NAME}.sha256"
printf 'Built dist/%s\n' "$OUT_NAME"
