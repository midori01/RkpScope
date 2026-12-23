#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
. "$ROOT/tests/rkpctl_env.sh"
. "$ROOT/src/shell/asn1_rkp.sh"
BUSYBOX_BIN=""

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 1. Non-RKP keybox produces empty result
cat > "$TMP/non_rkp.xml" <<'EOF'
<AndroidAttestation><Keybox DeviceID="dev0"><Key algorithm="ecdsa"><CertificateChain><Certificate format="pem">
-----BEGIN CERTIFICATE-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1234
-----END CERTIFICATE-----
</Certificate></CertificateChain></Key></Keybox></AndroidAttestation>
EOF
out="$(extract_keybox_rkp_mfr "$TMP/non_rkp.xml")"
[ -z "$out" ] || { echo "FAIL: expected empty for non-RKP, got '$out'" >&2; exit 1; }

# 2. Full structural X.509 v3 Certificate DER with RKP extension in [3] Extensions
python3 - <<'PY' "$TMP/x509_xiaomi.xml"
import base64, sys
from pathlib import Path

def tlv(tag, body):
    n = len(body)
    if n < 0x80:
        l = bytes([n])
    elif n <= 0xFF:
        l = bytes([0x81, n])
    else:
        l = bytes([0x82, n >> 8, n & 0xFF])
    return bytes([tag]) + l + body

# Dummy non-RKP extension first (to test sibling extension traversal across recursive DER decoding)
ku_oid = bytes([0x06, 0x03, 0x55, 0x1d, 0x0f])
ku_ext = tlv(0x30, ku_oid + tlv(0x04, b"\x03\x02\x07\x80"))

# Second extension: RKP ProvisioningInfo 1.3.6.1.4.1.11129.2.1.30
rkp_oid = bytes([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x1e])
cbor = bytes([0xa2, 0x01, 0x18, 0x7b, 0x03, 0x66]) + b"Xiaomi"
rkp_ext = tlv(0x30, rkp_oid + bytes([0x01, 0x01, 0xff]) + tlv(0x04, tlv(0x04, cbor)))

exts = tlv(0xa3, tlv(0x30, ku_ext + rkp_ext))
tbs = tlv(0x30,
    tlv(0xa0, b"\x02\x01\x02") +
    tlv(0x02, b"\x01") +
    tlv(0x30, b"\x06\x01\x00") +
    tlv(0x30, b"") +
    tlv(0x30, b"") +
    tlv(0x30, b"") +
    tlv(0x30, b"\x00" * 32) +
    exts
)
cert = tlv(0x30, tbs + tlv(0x30, b"\x06\x01\x00") + tlv(0x03, b"\x00\x01"))
b64 = base64.b64encode(cert).decode()
Path(sys.argv[1]).write_text(
    f"<AndroidAttestation><Keybox><Key algorithm=\"ecdsa\"><CertificateChain>\n"
    f"<Certificate format=\"pem\">\n-----BEGIN CERTIFICATE-----\n{b64[:40]}\n{b64[40:]}\r\n-----END CERTIFICATE-----\n</Certificate>\n"
    f"</CertificateChain></Key></Keybox></AndroidAttestation>\n"
)
PY
out="$(extract_keybox_rkp_mfr "$TMP/x509_xiaomi.xml")"
[ "$out" = "RKP:Xiaomi" ] || { echo "FAIL: expected RKP:Xiaomi, got '$out'" >&2; exit 1; }

# 3. Structural check: RKP OID bytes outside [3] Extensions must be ignored
python3 - <<'PY' "$TMP/spurious_oid.xml"
import base64, sys
from pathlib import Path

def tlv(tag, body):
    return bytes([tag, len(body)]) + body

rkp_oid_raw = bytes([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x1e])
fake_cbor = bytes([0xa1, 0x03, 0x65]) + b"FakeX"
tbs = tlv(0x30,
    tlv(0xa0, b"\x02\x01\x02") +
    tlv(0x02, b"\x01") +
    tlv(0x30, b"") + tlv(0x30, b"") + tlv(0x30, b"") + tlv(0x30, b"") +
    tlv(0x04, rkp_oid_raw + tlv(0x04, fake_cbor))
)
cert = tlv(0x30, tbs + tlv(0x30, b"") + tlv(0x03, b"\x00"))
b64 = base64.b64encode(cert).decode()
Path(sys.argv[1]).write_text(f"-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
PY
out="$(extract_keybox_rkp_mfr "$TMP/spurious_oid.xml")"
[ -z "$out" ] || { echo "FAIL: spurious OID outside Extensions should return empty, got '$out'" >&2; exit 1; }

# 4. RKP Extension present WITHOUT map[3] returns "RKP:"
python3 - <<'PY' "$TMP/rkp_empty_mfr.xml"
import base64, sys
from pathlib import Path

rkp_oid = bytes([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x1e])
cbor = bytes([0xa1, 0x01, 0x18, 0x20])
ext = bytes([0x30, len(rkp_oid) + 2 + len(cbor)]) + rkp_oid + bytes([0x04, len(cbor)]) + cbor
b64 = base64.b64encode(ext).decode()
Path(sys.argv[1]).write_text(f"-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
PY
out="$(extract_keybox_rkp_mfr "$TMP/rkp_empty_mfr.xml")"
[ "$out" = "RKP:" ] || { echo "FAIL: expected RKP:, got '$out'" >&2; exit 1; }

# 5. OMK config.toml atomic read/update preserving other sections
cat > "$TMP/config.toml" <<'EOF'
version = 3

[other]
manufacturer = "KeepMe"

[device]
brand = "google"
manufacturer = "Google"
model = "Pixel 10 Pro Fold"
EOF

[ "$(omk_toml_get_mfr "$TMP/config.toml")" = "Google" ] || { echo "FAIL: get_mfr" >&2; exit 1; }
omk_toml_set_mfr "$TMP/config.toml" "Xiaomi" 0
[ "$(omk_toml_get_mfr "$TMP/config.toml")" = "Xiaomi" ] || { echo "FAIL: set_mfr" >&2; exit 1; }
grep -q 'manufacturer = "KeepMe"' "$TMP/config.toml" || { echo "FAIL: corrupted [other]" >&2; exit 1; }
set +e
omk_toml_set_mfr "$TMP/config.toml" "Xiaomi" 0
rc=$?
set -e
[ "$rc" -eq 2 ] || { echo "FAIL: expected rc=2 for no-op, got $rc" >&2; exit 1; }

# 5b. OMK config.toml quoted/literal keys, spacing around '=', and validation failure rollback
cat > "$TMP/config_quoted.toml" <<'EOF'
[other]
manufacturer = "KeepMe"

[device]
"manufacturer"="Google"
model = "Pixel 10"
EOF
[ "$(omk_toml_get_mfr "$TMP/config_quoted.toml")" = "Google" ] || { echo "FAIL: get quoted mfr" >&2; exit 1; }
omk_toml_set_mfr "$TMP/config_quoted.toml" "Xiaomi" 0
[ "$(omk_toml_get_mfr "$TMP/config_quoted.toml")" = "Xiaomi" ] || { echo "FAIL: set quoted mfr" >&2; exit 1; }
grep -qxF '"manufacturer"="Xiaomi"' "$TMP/config_quoted.toml" || { echo "FAIL: quoted key spelling/spacing changed" >&2; exit 1; }
[ "$(omk_toml_mfr_count "$TMP/config_quoted.toml")" -eq 1 ] || { echo "FAIL: expected 1 mfr key after quoted set" >&2; exit 1; }
grep -qxF 'manufacturer = "KeepMe"' "$TMP/config_quoted.toml" || { echo "FAIL: corrupted [other] on quoted set" >&2; exit 1; }

cat > "$TMP/config_literal.toml" <<'EOF'
[other]
manufacturer = "KeepMe"

[device]
  'manufacturer' = 'Google' # trailing comment
EOF
[ "$(omk_toml_get_mfr "$TMP/config_literal.toml")" = "Google" ] || { echo "FAIL: get literal mfr" >&2; exit 1; }
omk_toml_set_mfr "$TMP/config_literal.toml" "OPPO" 0
[ "$(omk_toml_get_mfr "$TMP/config_literal.toml")" = "OPPO" ] || { echo "FAIL: set literal mfr" >&2; exit 1; }
grep -qxF "  'manufacturer' = \"OPPO\" # trailing comment" "$TMP/config_literal.toml" || { echo "FAIL: literal key spelling changed" >&2; exit 1; }
[ "$(omk_toml_mfr_count "$TMP/config_literal.toml")" -eq 1 ] || { echo "FAIL: expected 1 mfr key after literal set" >&2; exit 1; }
grep -qxF 'manufacturer = "KeepMe"' "$TMP/config_literal.toml" || { echo "FAIL: corrupted [other] on literal set" >&2; exit 1; }

cat > "$TMP/config_dup.toml" <<'EOF'
[other]
manufacturer = "KeepMe"

[device]
manufacturer = "Google"
"manufacturer" = "Samsung"
EOF
cp "$TMP/config_dup.toml" "$TMP/config_dup.toml.orig"
set +e
omk_toml_set_mfr "$TMP/config_dup.toml" "Xiaomi" 0
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: expected rc=1 on duplicate mfr keys, got $rc" >&2; exit 1; }
cmp -s "$TMP/config_dup.toml" "$TMP/config_dup.toml.orig" || { echo "FAIL: duplicate key validation failure mutated original file" >&2; exit 1; }
set +e
omk_toml_set_mfr "$TMP/config_dup.toml" "Google" 0
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: expected rc=1 on duplicate mfr keys matching first value, got $rc" >&2; exit 1; }
cmp -s "$TMP/config_dup.toml" "$TMP/config_dup.toml.orig" || { echo "FAIL: duplicate key matching first value mutated original file" >&2; exit 1; }

# Fix 5 A-5: deletion removes duplicate keys from [device] only.
omk_toml_del_mfr "$TMP/config_dup.toml"
printf '[other]\nmanufacturer = "KeepMe"\n\n[device]\n' | cmp -s - "$TMP/config_dup.toml" || { echo "FAIL: Fix 5 A-5 duplicate key deletion" >&2; exit 1; }
rc=0
omk_toml_del_mfr "$TMP/config_dup.toml" || rc=$?
[ "$rc" -eq 2 ] || { echo "FAIL: Fix 5 A-5 deletion without key exit $rc" >&2; exit 1; }

# A-7: TOML multiline strings in [device] refuse edits and error in get/count
for ml_q in '"""' "'''"; do
  cat > "$TMP/config_ml.toml" <<EOF
[other]
note = $ml_q
ok
$ml_q

[device]
manufacturer = "Google"
note = $ml_q
multi
$ml_q
EOF
  cp "$TMP/config_ml.toml" "$TMP/config_ml.toml.orig"
  set +e
  omk_toml_set_mfr "$TMP/config_ml.toml" "Xiaomi" 0
  rc=$?
  set -e
  [ "$rc" -eq 1 ] || { echo "FAIL: A-7 expected rc=1 on multiline $ml_q in [device], got $rc" >&2; exit 1; }
  cmp -s "$TMP/config_ml.toml" "$TMP/config_ml.toml.orig" || { echo "FAIL: A-7 multiline $ml_q mutated original file" >&2; exit 1; }
  if omk_toml_get_mfr "$TMP/config_ml.toml" >/dev/null 2>&1; then
    echo "FAIL: A-7 get_mfr should fail on multiline $ml_q in [device]" >&2
    exit 1
  fi
  if omk_toml_mfr_count "$TMP/config_ml.toml" >/dev/null 2>&1; then
    echo "FAIL: A-7 mfr_count should fail on multiline $ml_q in [device]" >&2
    exit 1
  fi
done

# R2 A-1: TOML multiline arrays in [device] refuse edits and error in get/count
cat > "$TMP/config_ml_arr.toml" <<'EOF'
[other]
arr = [
  [1, 2],
  "ok"
]

[device]
nested = [[1, 2],
  "more"
]
manufacturer = "Google"
EOF
cp "$TMP/config_ml_arr.toml" "$TMP/config_ml_arr.toml.orig"
set +e
omk_toml_set_mfr "$TMP/config_ml_arr.toml" "Xiaomi" 0
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: R2 A-1 expected rc=1 on nested multiline array, got $rc" >&2; exit 1; }
cmp -s "$TMP/config_ml_arr.toml" "$TMP/config_ml_arr.toml.orig" || { echo "FAIL: R2 A-1 nested multiline array mutated file" >&2; exit 1; }
rc=0
omk_toml_del_mfr "$TMP/config_ml_arr.toml" || rc=$?
[ "$rc" -eq 1 ] && cmp -s "$TMP/config_ml_arr.toml" "$TMP/config_ml_arr.toml.orig" || { echo "FAIL: Fix 5 A-5 delete accepted nested multiline array" >&2; exit 1; }
if omk_toml_get_mfr "$TMP/config_ml_arr.toml" >/dev/null 2>&1; then
  echo "FAIL: R2 A-1 get_mfr should fail on nested multiline array" >&2
  exit 1
fi
if omk_toml_mfr_count "$TMP/config_ml_arr.toml" >/dev/null 2>&1; then
  echo "FAIL: R2 A-1 mfr_count should fail on nested multiline array" >&2
  exit 1
fi

cat > "$TMP/config_ml_arr_q.toml" <<'EOF'
[device]
tags = ["a]b", 'c]d', # ]
  "e"
]
manufacturer = "Google"
EOF
cp "$TMP/config_ml_arr_q.toml" "$TMP/config_ml_arr_q.toml.orig"
set +e
omk_toml_set_mfr "$TMP/config_ml_arr_q.toml" "Xiaomi" 0
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: R2 A-1 expected rc=1 on quoted-] multiline array, got $rc" >&2; exit 1; }
cmp -s "$TMP/config_ml_arr_q.toml" "$TMP/config_ml_arr_q.toml.orig" || { echo "FAIL: R2 A-1 quoted-] multiline array mutated file" >&2; exit 1; }

cat > "$TMP/config_sl_arr.toml" <<'EOF'
[other]
arr = [
  [1, 2],
  "ok"
]

[device]
tags = ["a[b", "c\"[d", 'e[f', [1, 2]] # [comment
manufacturer = "Google"
EOF
[ "$(omk_toml_get_mfr "$TMP/config_sl_arr.toml")" = "Google" ] || { echo "FAIL: R2 A-1 single-line array get_mfr" >&2; exit 1; }
[ "$(omk_toml_mfr_count "$TMP/config_sl_arr.toml")" -eq 1 ] || { echo "FAIL: R2 A-1 single-line array mfr_count" >&2; exit 1; }
omk_toml_set_mfr "$TMP/config_sl_arr.toml" "Xiaomi" 0
[ "$(omk_toml_get_mfr "$TMP/config_sl_arr.toml")" = "Xiaomi" ] || { echo "FAIL: R2 A-1 single-line array set_mfr" >&2; exit 1; }

# 5c. restore_omk_backup preserves real_omk_mfr on failure and removes it on 0/2/invalid
mkdir -p "$TMP/ro_omk" "$TMP/ro_state"
cat > "$TMP/ro_omk/config.toml" <<'EOF'
[device]
manufacturer = "Xiaomi"
EOF
printf 'Google\n' > "$TMP/ro_state/real_omk_mfr"
eval "$(awk '/^restore_omk_backup\(\)/{on=1} on{print} on && /^\}/{exit}' "$ROOT/src/shell/post-fs-data.sh")"
REAL_OMK_FILE="$TMP/ro_state/real_omk_mfr"
OMK_CFG="$TMP/ro_omk/config.toml"
chmod 0555 "$TMP/ro_omk"
if touch "$TMP/ro_omk/.write_probe" 2>/dev/null; then
  rm -f "$TMP/ro_omk/.write_probe"
  chmod 0755 "$TMP/ro_omk"
else
  restore_omk_backup
  chmod 0755 "$TMP/ro_omk"
  [ -f "$REAL_OMK_FILE" ] || { echo "FAIL: restore_omk_backup deleted backup on rc=1" >&2; exit 1; }
  [ "$OMK_RESTORE_FAILED" = "1" ] || { echo "FAIL: expected OMK_RESTORE_FAILED=1" >&2; exit 1; }
  [ "$OMK_RESTORED" = "0" ] || { echo "FAIL: expected OMK_RESTORED=0 on failure" >&2; exit 1; }
fi
restore_omk_backup
[ ! -f "$REAL_OMK_FILE" ] || { echo "FAIL: restore_omk_backup kept backup after rc=0" >&2; exit 1; }
[ "$OMK_RESTORED" = "1" ] || { echo "FAIL: expected OMK_RESTORED=1" >&2; exit 1; }
[ "$OMK_RESTORE_FAILED" = "0" ] || { echo "FAIL: expected OMK_RESTORE_FAILED=0" >&2; exit 1; }
[ "$(omk_toml_get_mfr "$OMK_CFG")" = "Google" ] || { echo "FAIL: restore_omk_backup did not restore Google" >&2; exit 1; }
printf 'Google\n' > "$REAL_OMK_FILE"
restore_omk_backup
[ ! -f "$REAL_OMK_FILE" ] || { echo "FAIL: restore_omk_backup kept backup after rc=2" >&2; exit 1; }
[ "$OMK_RESTORED" = "0" ] && [ "$OMK_RESTORE_FAILED" = "0" ] || { echo "FAIL: unexpected flags on rc=2" >&2; exit 1; }
printf 'bad;val\n' > "$REAL_OMK_FILE"
restore_omk_backup
[ ! -f "$REAL_OMK_FILE" ] || { echo "FAIL: restore_omk_backup kept invalid backup" >&2; exit 1; }
[ "$OMK_RESTORED" = "0" ] && [ "$OMK_RESTORE_FAILED" = "0" ] || { echo "FAIL: unexpected flags on invalid backup" >&2; exit 1; }

# 5d. Lock helper tests (skip if no flock tool on host)
if command -v flock >/dev/null 2>&1; then
  STATE_DIR="$TMP/lock_state"
  mkdir -p "$STATE_DIR"
  rkp_lock_acquire 1 || { echo "FAIL: rkp_lock_acquire should succeed when free" >&2; exit 1; }
  rkp_lock_release

  (exec 9>"$STATE_DIR/.align.lock"; flock -x 9; : > "$STATE_DIR/.locked"; sleep 3) &
  holder_pid=$!
  lk_spin=0
  while [ ! -f "$STATE_DIR/.locked" ] && [ "$lk_spin" -lt 20 ]; do
    sleep 0.1 2>/dev/null || sleep 1
    lk_spin=$((lk_spin + 1))
  done
  set +e
  rkp_lock_acquire 1
  rc=$?
  set -e
  [ "$rc" -eq 1 ] || { kill "$holder_pid" 2>/dev/null || true; wait "$holder_pid" 2>/dev/null || true; echo "FAIL: expected lock timeout rc=1, got $rc" >&2; exit 1; }
  wait "$holder_pid"
  rkp_lock_acquire 1 || { echo "FAIL: expected lock acquire after holder exit" >&2; exit 1; }
  rkp_lock_release

  # A-1: unwritable lock dir returns 0 without aborting, and stderr works after release
  mkdir -p "$TMP/ro_lock"
  chmod 0555 "$TMP/ro_lock"
  for lk_sh in bash sh /system/bin/sh busybox; do
    if [ "$lk_sh" = "/system/bin/sh" ]; then
      [ -x /system/bin/sh ] || continue
      lk_exec="/system/bin/sh"
      lk_args=""
    elif [ "$lk_sh" = "busybox" ]; then
      command -v busybox >/dev/null 2>&1 || continue
      lk_exec="busybox"
      lk_args="sh"
    else
      command -v "$lk_sh" >/dev/null 2>&1 || continue
      lk_exec="$lk_sh"
      lk_args=""
    fi
    mkdir -p "$TMP/sh_lock_${lk_sh##*/}"
    lk_err="$($lk_exec $lk_args -c '
      set -e
      ROOT="$1"
      STATE_DIR="$2"
      RO_DIR="$3"
      . "$ROOT/src/shell/asn1_rkp.sh"
      BUSYBOX_BIN=""
      STATE_DIR="$RO_DIR" rkp_lock_acquire 1
      rkp_lock_release
      STATE_DIR="$2"
      rkp_lock_acquire 1
      $4 -c "exec 9>\"$STATE_DIR/.align.lock\"; flock -n 9 9>&9 && exit 1 || exit 0"
      rkp_lock_release
      echo "stderr_alive" >&2
      $4 -c "exec 9>\"$STATE_DIR/.align.lock\"; flock -n 9 9>&9"
    ' _ "$ROOT" "$TMP/sh_lock_${lk_sh##*/}" "$TMP/ro_lock" "$lk_exec $lk_args" 2>&1)" || {
      chmod 0755 "$TMP/ro_lock"
      echo "FAIL: A-1 lock test failed under $lk_sh" >&2
      exit 1
    }
    [ "$lk_err" = "stderr_alive" ] || {
      chmod 0755 "$TMP/ro_lock"
      echo "FAIL: A-1 stderr lost after release under $lk_sh: '$lk_err'" >&2
      exit 1
    }
  done
  chmod 0755 "$TMP/ro_lock"
fi

# 5e. Sandboxed post-fs-data.sh & uninstall.sh flows (A1, A2, A5, A6, A7)
mkdir -p "$TMP/pfs/mod" "$TMP/pfs/state" "$TMP/pfs/omk" "$TMP/pfs/modules/oh_my_keymint" \
         "$TMP/pfs/modules/tricky_store" "$TMP/pfs/modules/teesim" "$TMP/pfs/ts" "$TMP/pfs/bin" \
         "$TMP/pfs/none" "$TMP/pfs/teesim" "$TMP/pfs/teesim_leg" "$TMP/pfs/omk_leg"
printf 'boot-uuid-1\n' > "$TMP/pfs/boot_id"
printf 'ro.product.vendor.manufacturer=Google\n' > "$TMP/pfs/vendor_build.prop"
cp "$ROOT/src/shell/asn1_rkp.sh" "$TMP/pfs/mod/"
cp "$ROOT/src/config/detectors.list" "$TMP/pfs/mod/"
cp "$ROOT/module.prop.in" "$TMP/pfs/mod/module.prop"
printf 'exit 0\n' > "$TMP/pfs/mod/strongbox_off.sh"
sed \
  -e "s|/data/adb/rkp_scope|$TMP/pfs/state|g" \
  -e "s|/data/misc/keystore/omk|$TMP/pfs/omk|g" \
  -e "s|/data/adb/modules|$TMP/pfs/modules|g" \
  -e "s|/data/adb/tricky_store|$TMP/pfs/ts|g" \
  -e "s|/data/adb/TEESimulator|$TMP/pfs/teesim_leg|g" \
  -e "s|/data/adb/teesim|$TMP/pfs/teesim|g" \
  -e "s|/data/adb/omk|$TMP/pfs/omk_leg|g" \
  -e "s|/data/adb/ksu/bin|$TMP/pfs/none|g" \
  -e "s|/data/adb/ap/bin|$TMP/pfs/none|g" \
  -e "s|/data/adb/magisk|$TMP/pfs/none|g" \
  -e "s|/proc/sys/kernel/random/boot_id|$TMP/pfs/boot_id|g" \
  -e "s|/vendor/build.prop|$TMP/pfs/vendor_build.prop|g" \
  "$ROOT/src/shell/post-fs-data.sh" > "$TMP/pfs/mod/post-fs-data.sh"
sed \
  -e "s|/data/adb/rkp_scope|$TMP/pfs/state|g" \
  -e "s|/data/misc/keystore/omk|$TMP/pfs/omk|g" \
  "$ROOT/src/shell/uninstall.sh" > "$TMP/pfs/mod/uninstall.sh"
chmod +x "$TMP/pfs/mod/post-fs-data.sh" "$TMP/pfs/mod/uninstall.sh"

SH_BIN="$(command -v sh)"
REAL_MV="$(command -v mv)"
REAL_CP="$(command -v cp)"
cat > "$TMP/pfs/bin/mv" <<EOF
#!$SH_BIN
if [ -f "$TMP/pfs/fail_mv_target" ]; then
  bad_tgt="\$(cat "$TMP/pfs/fail_mv_target")"
  for arg in "\$@"; do :; done
  [ "\$arg" = "\$bad_tgt" ] && exit 1
fi
if [ -f "$TMP/pfs/pause_mv_target" ]; then
  pause_tgt="\$(cat "$TMP/pfs/pause_mv_target")"
  for arg in "\$@"; do :; done
  if [ "\$arg" = "\$pause_tgt" ]; then
    rm -f "$TMP/pfs/pause_mv_target"
    : > "$TMP/pfs/mv_paused"
    p_i=0
    while [ ! -f "$TMP/pfs/release_mv" ] && [ "\$p_i" -lt 100 ]; do
      sleep 0.1 2>/dev/null || sleep 1
      p_i=\$((p_i + 1))
    done
  fi
fi
exec "$REAL_MV" "\$@"
EOF
cat > "$TMP/pfs/bin/cp" <<EOF
#!$SH_BIN
if [ -f "$TMP/pfs/fail_cp_pattern" ]; then
  bad_pat="\$(cat "$TMP/pfs/fail_cp_pattern")"
  for arg in "\$@"; do :; done
  case "\$arg" in
    *"\$bad_pat"*)
      printf 'partial\n' > "\$arg" 2>/dev/null || true
      exit 1
      ;;
  esac
fi
if [ -f "$TMP/pfs/pause_cp_pattern" ]; then
  pause_pat="\$(cat "$TMP/pfs/pause_cp_pattern")"
  for arg in "\$@"; do :; done
  case "\$arg" in
    *"\$pause_pat"*)
      rm -f "$TMP/pfs/pause_cp_pattern"
      printf 'partial\n' > "\$arg" 2>/dev/null || true
      : > "$TMP/pfs/cp_paused"
      p_i=0
      while [ ! -f "$TMP/pfs/release_cp" ] && [ "\$p_i" -lt 100 ]; do
        sleep 0.1 2>/dev/null || sleep 1
        p_i=\$((p_i + 1))
      done
      ;;
  esac
fi
exec "$REAL_CP" "\$@"
EOF
cat > "$TMP/pfs/bin/getprop" <<EOF
#!$SH_BIN
case "\$1" in
  ro.product.manufacturer) [ -f "$TMP/pfs/prop_mfr" ] && cat "$TMP/pfs/prop_mfr" || true ;;
  ro.product.manufacturer_for_attestation) [ -f "$TMP/pfs/prop_attest" ] && cat "$TMP/pfs/prop_attest" || true ;;
  ro.product.vendor.manufacturer) [ -f "$TMP/pfs/prop_vendor" ] && cat "$TMP/pfs/prop_vendor" || true ;;
  ro.product.system.manufacturer) printf 'Google\n' ;;
  *) printf '' ;;
esac
EOF
cat > "$TMP/pfs/bin/resetprop" <<EOF
#!$SH_BIN
if [ "\$1" = "--delete" ] || [ "\$1" = "-d" ]; then
  shift
  printf 'delete:%s\n' "\$1" >> "$TMP/pfs/resetprop_calls.log"
  case "\$1" in
    ro.product.manufacturer) rm -f "$TMP/pfs/prop_mfr" ;;
    ro.product.manufacturer_for_attestation) rm -f "$TMP/pfs/prop_attest" ;;
    ro.product.vendor.manufacturer) rm -f "$TMP/pfs/prop_vendor" ;;
  esac
  exit 0
fi
[ "\$1" = "-n" ] && shift
: >> "$TMP/pfs/resetprop_calls.log"
printf '%s=%s\n' "\$1" "\$2" >> "$TMP/pfs/resetprop_calls.log"
if [ -f "$TMP/pfs/pause_resetprop" ] && [ "\$1" = "ro.product.manufacturer_for_attestation" ]; then
  rm -f "$TMP/pfs/pause_resetprop"
  : > "$TMP/pfs/resetprop_paused"
  p_i=0
  while [ ! -f "$TMP/pfs/release_resetprop" ] && [ "\$p_i" -lt 100 ]; do
    sleep 0.1 2>/dev/null || sleep 1
    p_i=\$((p_i + 1))
  done
fi
[ -f "$TMP/pfs/fail_resetprop" ] && exit 1
[ -f "$TMP/pfs/fail_attest_resetprop" ] && [ "\$1" = "ro.product.manufacturer_for_attestation" ] && exit 1
[ -f "$TMP/pfs/fail_vendor_resetprop" ] && [ "\$1" = "ro.product.vendor.manufacturer" ] && exit 1
case "\$1" in
  ro.product.manufacturer) printf '%s\n' "\$2" > "$TMP/pfs/prop_mfr" ;;
  ro.product.manufacturer_for_attestation) printf '%s\n' "\$2" > "$TMP/pfs/prop_attest" ;;
  ro.product.vendor.manufacturer) printf '%s\n' "\$2" > "$TMP/pfs/prop_vendor" ;;
esac
EOF
chmod +x "$TMP/pfs/bin/mv" "$TMP/pfs/bin/cp" "$TMP/pfs/bin/getprop" "$TMP/pfs/bin/resetprop"

reset_pfs() {
  chmod -R u+rwX "$TMP/pfs/state" 2>/dev/null || true
  rm -rf "$TMP/pfs/state"/* "$TMP/pfs/state"/.align.lock "$TMP/pfs/fail_resetprop" \
         "$TMP/pfs/fail_attest_resetprop" "$TMP/pfs/fail_vendor_resetprop" "$TMP/pfs/fail_mv_target" \
         "$TMP/pfs/pause_mv_target" "$TMP/pfs/mv_paused" "$TMP/pfs/release_mv" \
         "$TMP/pfs/fail_cp_pattern" "$TMP/pfs/pause_cp_pattern" "$TMP/pfs/cp_paused" "$TMP/pfs/release_cp" \
         "$TMP/pfs/pause_resetprop" "$TMP/pfs/resetprop_paused" "$TMP/pfs/release_resetprop" \
         "$TMP/pfs/resetprop_calls.log"
  printf 'Google\n' > "$TMP/pfs/prop_mfr"
  printf 'Google\n' > "$TMP/pfs/prop_attest"
  printf 'Google\n' > "$TMP/pfs/prop_vendor"
  cp "$ROOT/module.prop.in" "$TMP/pfs/mod/module.prop"
  rm -f "$TMP/pfs/mod/status.log"
  cat > "$TMP/pfs/omk/config.toml" <<'EOF'
[device]
manufacturer = "Google"
EOF
  chmod 0644 "$TMP/pfs/omk/config.toml"
  cp "$TMP/x509_xiaomi.xml" "$TMP/pfs/omk/keybox.xml"
  rm -f "$TMP/pfs/modules/oh_my_keymint/disable" "$TMP/pfs/modules/oh_my_keymint/remove" \
        "$TMP/pfs/modules/tricky_store/disable" "$TMP/pfs/modules/tricky_store/remove" \
        "$TMP/pfs/ts/keybox.xml"
}

# A6: disabled OMK module skips legacy /data/misc/keystore/omk/keybox.xml fallback
reset_pfs
touch "$TMP/pfs/modules/oh_my_keymint/disable"
dry_out="$(PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --dry-run)"
printf '%s\n' "$dry_out" | grep -q "Keystore provider : none" || { echo "FAIL: A6 disabled OMK leaked into legacy probe" >&2; exit 1; }
rm -f "$TMP/pfs/modules/oh_my_keymint/disable"
cp "$TMP/x509_xiaomi.xml" "$TMP/pfs/ts/keybox.xml"
touch "$TMP/pfs/modules/tricky_store/remove"
rmdir "$TMP/pfs/modules/oh_my_keymint"
rm -f "$TMP/pfs/omk/keybox.xml"
dry_out="$(PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --dry-run)"
printf '%s\n' "$dry_out" | grep -q "Keystore provider : none" || { echo "FAIL: A6 removed TrickyStore leaked into legacy probe" >&2; exit 1; }
mkdir -p "$TMP/pfs/modules/oh_my_keymint"

# Without a working rkpctl nothing is touched: not the props, not OMK, not the saved state
# (none = missing, half = every command fails after a good check, omk = reading OMK fails)
for rk_kind in none half omk; do
  mkdir -p "$TMP/rk/$rk_kind"
done
printf '#!/bin/sh\n[ "$1" = check ]\n' > "$TMP/rk/half/rkpctl"
printf '#!/bin/sh\n[ "$1" != omk-mfr ] || exit 126\nexec "%s" "$@"\n' "$RKP_RKPCTL" > "$TMP/rk/omk/rkpctl"
chmod +x "$TMP/rk/half/rkpctl" "$TMP/rk/omk/rkpctl"
for rk_case in "none" "none --hot-apply" "half" "half --hot-apply" "omk --hot-apply"; do
  rk_kind="${rk_case%% *}"
  rk_arg="${rk_case#"$rk_kind"}"
  rk_arg="${rk_arg# }"
  reset_pfs
  printf 'active=1\nrkp_mfr=Xiaomi\nstock_mfr=Google\n' > "$TMP/pfs/state/runtime.state"
  cp "$TMP/pfs/state/runtime.state" "$TMP/pfs/runtime.orig"
  cp "$TMP/pfs/omk/config.toml" "$TMP/pfs/config.orig"
  rc=0
  RKP_RKPCTL="$TMP/rk/$rk_kind/rkpctl" PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" $rk_arg >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq "$([ -z "$rk_arg" ]; echo $?)" ] || { echo "FAIL: broken rkpctl ($rk_case) exit $rc" >&2; exit 1; }
  [ ! -f "$TMP/pfs/resetprop_calls.log" ] || { echo "FAIL: broken rkpctl ($rk_case) ran resetprop" >&2; exit 1; }
  cmp -s "$TMP/pfs/state/runtime.state" "$TMP/pfs/runtime.orig" || { echo "FAIL: broken rkpctl ($rk_case) changed runtime.state" >&2; exit 1; }
  cmp -s "$TMP/pfs/omk/config.toml" "$TMP/pfs/config.orig" || { echo "FAIL: broken rkpctl ($rk_case) changed config.toml" >&2; exit 1; }
  [ ! -f "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: broken rkpctl ($rk_case) left a backup" >&2; exit 1; }
  grep -q "^Failed:" "$TMP/pfs/mod/status.log" || { echo "FAIL: broken rkpctl ($rk_case) status.log" >&2; exit 1; }
done

# A1: --hot-apply + OMK_STATE=failed -> no resetprop, no state writes, remove created real_omk_mfr, exit 1
reset_pfs
cat > "$TMP/pfs/omk/config.toml" <<'EOF'
[other]
manufacturer = "KeepMe"
EOF
set +e
err_out="$(PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply 2>&1)"
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: A1 hot-apply OMK failure should exit 1, got $rc" >&2; exit 1; }
[ ! -f "$TMP/pfs/resetprop_calls.log" ] || { echo "FAIL: A1 hot-apply OMK failure ran resetprop" >&2; exit 1; }
[ ! -f "$TMP/pfs/state/runtime.state" ] || { echo "FAIL: A1 hot-apply OMK failure wrote runtime.state" >&2; exit 1; }
[ ! -f "$TMP/pfs/state/boot.state" ] || { echo "FAIL: A1 hot-apply OMK failure wrote boot.state" >&2; exit 1; }
[ ! -f "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: A1 hot-apply OMK failure leaked new real_omk_mfr" >&2; exit 1; }
grep -q "^Failed: could not sync OMK config.toml to 'Xiaomi'" "$TMP/pfs/mod/status.log" || { echo "FAIL: A1 hot-apply OMK failure status.log" >&2; exit 1; }
printf '%s\n' "$err_out" | grep -q "^Failed: could not sync OMK config.toml to 'Xiaomi'" || { echo "FAIL: A1 hot-apply OMK failure stderr" >&2; exit 1; }

# A1: --hot-apply + prop_failed=1 rolls back OMK and deletes newly created real_omk_mfr
reset_pfs
: > "$TMP/pfs/fail_resetprop"
set +e
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: A1 hot-apply prop_failed should exit 1, got $rc" >&2; exit 1; }
[ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: A1 hot-apply prop_failed did not roll back OMK" >&2; exit 1; }
[ ! -f "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: A1 hot-apply prop_failed did not remove created real_omk_mfr" >&2; exit 1; }

# A1: cold boot + prop_failed=1 rolls back OMK, writes active=0 and live mfr in boot.state, exits 0
reset_pfs
: > "$TMP/pfs/fail_resetprop"
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" >/dev/null 2>&1
[ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: A1 cold boot prop_failed did not roll back OMK" >&2; exit 1; }
[ ! -f "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: A1 cold boot prop_failed left created real_omk_mfr" >&2; exit 1; }
grep -qxF "active=0" "$TMP/pfs/state/runtime.state" || { echo "FAIL: A1 cold boot prop_failed runtime.state active!=0" >&2; exit 1; }
grep -qxF "stock_mfr=Google" "$TMP/pfs/state/runtime.state" || { echo "FAIL: A1 cold boot prop_failed missing stock_mfr" >&2; exit 1; }
grep -qxF "keybox_path=$TMP/pfs/omk/keybox.xml" "$TMP/pfs/state/runtime.state" || { echo "FAIL: A8 cold boot prop_failed missing keybox_path" >&2; exit 1; }
[ "$(sed -n '2p' "$TMP/pfs/state/boot.state")" = "Google" ] || { echo "FAIL: A1 cold boot prop_failed wrote KEYBOX_MFR to boot.state" >&2; exit 1; }
grep -q "^Failed: could not apply manufacturer props" "$TMP/pfs/mod/status.log" || { echo "FAIL: A1 cold boot prop_failed status.log" >&2; exit 1; }

# A1: cold boot + OMK sync failure (props fine) applies props and exits 0
reset_pfs
cat > "$TMP/pfs/omk/config.toml" <<'EOF'
[other]
manufacturer = "KeepMe"
EOF
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" >/dev/null 2>&1
[ "$(cat "$TMP/pfs/prop_mfr")" = "Xiaomi" ] || { echo "FAIL: A1 cold boot OMK fail did not apply props" >&2; exit 1; }
grep -qxF "active=1" "$TMP/pfs/state/runtime.state" || { echo "FAIL: A1 cold boot OMK fail runtime.state active!=1" >&2; exit 1; }
grep -qxF "keybox_path=$TMP/pfs/omk/keybox.xml" "$TMP/pfs/state/runtime.state" || { echo "FAIL: A8 active runtime.state missing keybox_path" >&2; exit 1; }
[ "$(awk -F= '{printf "%s,", $1}' "$TMP/pfs/state/runtime.state")" = "version,active,provider,rkp_mfr,stock_mfr,stock_attest_mfr,spoof_vendor,debug,keybox_path," ] || { echo "FAIL: A8 runtime.state field order changed" >&2; exit 1; }
grep -q "^Failed: could not sync OMK config.toml to 'Xiaomi'" "$TMP/pfs/mod/status.log" || { echo "FAIL: A1 cold boot OMK fail status.log" >&2; exit 1; }

# A2: inactive path restores props before OMK and fails cleanly if OMK restore fails
reset_pfs
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" >/dev/null 2>&1
[ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Xiaomi" ] || { echo "FAIL: setup active OMK failed" >&2; exit 1; }
[ -f "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: setup active real_omk_mfr missing" >&2; exit 1; }
grep -qxF "keybox_path=$TMP/pfs/omk/keybox.xml" "$TMP/pfs/state/runtime.state" || { echo "FAIL: A8 active setup missing keybox_path" >&2; exit 1; }
cp "$TMP/non_rkp.xml" "$TMP/pfs/omk/keybox.xml"
chmod 0555 "$TMP/pfs/omk"
if touch "$TMP/pfs/omk/.write_probe" 2>/dev/null; then
  rm -f "$TMP/pfs/omk/.write_probe"
  chmod 0755 "$TMP/pfs/omk"
else
  set +e
  err_out="$(PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply 2>&1)"
  rc=$?
  set -e
  chmod 0755 "$TMP/pfs/omk"
  [ "$rc" -eq 1 ] || { echo "FAIL: A2 inactive OMK restore failure should exit 1, got $rc" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_mfr")" = "Google" ] || { echo "FAIL: A2 did not restore props first" >&2; exit 1; }
  [ -f "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: A2 deleted backup on OMK restore fail" >&2; exit 1; }
  grep -qxF "keybox_path=$TMP/pfs/omk/keybox.xml" "$TMP/pfs/state/runtime.state" || { echo "FAIL: A8 inactive non-RKP runtime.state missing keybox_path" >&2; exit 1; }
  grep -qxF "Failed: could not restore OMK config.toml manufacturer" "$TMP/pfs/mod/status.log" || { echo "FAIL: A2 status.log mismatch" >&2; exit 1; }
  printf '%s\n' "$err_out" | grep -qxF "Failed: could not restore OMK config.toml manufacturer" || { echo "FAIL: A2 stderr mismatch" >&2; exit 1; }
fi

# A8: inactive path with no keybox emits empty keybox_path=
rm -f "$TMP/pfs/omk/keybox.xml"
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1
grep -qxF "active=0" "$TMP/pfs/state/runtime.state" || { echo "FAIL: A8 no-keybox runtime.state active!=0" >&2; exit 1; }
grep -qxF "keybox_path=" "$TMP/pfs/state/runtime.state" || { echo "FAIL: A8 no-keybox runtime.state keybox_path not empty" >&2; exit 1; }

# A-2: partial prop failure (attestation fails while ro.product.manufacturer changed) rolls back props
reset_pfs
: > "$TMP/pfs/fail_attest_resetprop"
set +e
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: A-2 partial prop failure should exit 1, got $rc" >&2; exit 1; }
[ "$(cat "$TMP/pfs/prop_mfr")" = "Google" ] || { echo "FAIL: A-2 did not roll back ro.product.manufacturer" >&2; exit 1; }
[ "$(cat "$TMP/pfs/prop_attest")" = "Google" ] || { echo "FAIL: A-2 prop_attest mutated" >&2; exit 1; }
[ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: A-2 did not roll back OMK" >&2; exit 1; }

# A-2 inactive --hot-apply: restore_vendor_mfr failure rolls back changed mfr/attest props
reset_pfs
printf 'Xiaomi\n' > "$TMP/pfs/prop_mfr"
printf 'Xiaomi\n' > "$TMP/pfs/prop_attest"
printf 'Xiaomi\n' > "$TMP/pfs/prop_vendor"
cat > "$TMP/pfs/state/runtime.state" <<'EOF'
version=1
active=1
provider=omk
rkp_mfr=Xiaomi
stock_mfr=Google
stock_attest_mfr=Google
spoof_vendor=1
debug=0
EOF
cp "$TMP/non_rkp.xml" "$TMP/pfs/omk/keybox.xml"
: > "$TMP/pfs/fail_vendor_resetprop"
set +e
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: A-2 inactive vendor restore fail should exit 1, got $rc" >&2; exit 1; }
[ "$(cat "$TMP/pfs/prop_mfr")" = "Xiaomi" ] || { echo "FAIL: A-2 inactive did not roll back prop_mfr" >&2; exit 1; }
[ "$(cat "$TMP/pfs/prop_attest")" = "Xiaomi" ] || { echo "FAIL: A-2 inactive did not roll back prop_attest" >&2; exit 1; }

# A-3: OMK snapshot rollback restores file byte-for-byte when original [device] had no manufacturer key
reset_pfs
cat > "$TMP/pfs/omk/config.toml" <<'EOF'
[device]
brand = "google"
EOF
cp "$TMP/pfs/omk/config.toml" "$TMP/pfs/config_nokey.orig"
: > "$TMP/pfs/fail_attest_resetprop"
set +e
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: A-3 expected exit 1, got $rc" >&2; exit 1; }
cmp -s "$TMP/pfs/omk/config.toml" "$TMP/pfs/config_nokey.orig" || { echo "FAIL: A-3 config.toml without mfr key not byte-identical after rollback" >&2; exit 1; }
[ -z "$(find "$TMP/pfs/state" -maxdepth 1 -name 'config.toml.rollback.*')" ] || { echo "FAIL: A-3 leftover rollback snapshot" >&2; exit 1; }

# A-4: real_omk_mfr backup failure prevents editing config.toml (OMK_STATE=failed)
reset_pfs
printf '%s\n' "$TMP/pfs/state/real_omk_mfr" > "$TMP/pfs/fail_mv_target"
set +e
err_out="$(PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply 2>&1)"
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: A-4 expected exit 1, got $rc" >&2; exit 1; }
[ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: A-4 touched config.toml when backup failed" >&2; exit 1; }
[ "$(cat "$TMP/pfs/prop_mfr")" = "Google" ] || { echo "FAIL: A-4 ran resetprop on OMK backup failure" >&2; exit 1; }
[ -z "$(find "$TMP/pfs/state" -maxdepth 1 -name 'real_omk_mfr.tmp.*')" ] || { echo "FAIL: A-4 left real_omk_mfr.tmp file" >&2; exit 1; }
grep -q "^Failed: could not sync OMK config.toml to 'Xiaomi'" "$TMP/pfs/mod/status.log" || { echo "FAIL: A-4 status.log mismatch" >&2; exit 1; }

# A-5 / R2 A-2: unwritable runtime.state rolls back props and OMK on --hot-apply (keeping old runtime.state) and on boot (writing live boot.state, removing stale runtime.state, exiting 0)
reset_pfs
printf 'version=1\nactive=0\n' > "$TMP/pfs/state/runtime.state"
printf '%s\n' "$TMP/pfs/state/runtime.state" > "$TMP/pfs/fail_mv_target"
set +e
err_out="$(PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply 2>&1)"
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: A-5 hot-apply should exit 1, got $rc" >&2; exit 1; }
[ "$(cat "$TMP/pfs/prop_mfr")" = "Google" ] || { echo "FAIL: A-5 hot-apply did not roll back prop_mfr" >&2; exit 1; }
[ "$(cat "$TMP/pfs/prop_attest")" = "Google" ] || { echo "FAIL: A-5 hot-apply did not roll back prop_attest" >&2; exit 1; }
[ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: A-5 hot-apply did not roll back OMK" >&2; exit 1; }
[ ! -f "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: A-5 hot-apply left created real_omk_mfr" >&2; exit 1; }
grep -qxF "active=0" "$TMP/pfs/state/runtime.state" || { echo "FAIL: A-5 hot-apply should keep previous runtime.state" >&2; exit 1; }
[ -z "$(find "$TMP/pfs/state" -maxdepth 1 -name 'runtime.state.tmp.*' -o -name 'config.toml.rollback.*')" ] || { echo "FAIL: A-5 left tmp/rollback file" >&2; exit 1; }
grep -qxF "Failed: could not write runtime.state" "$TMP/pfs/mod/status.log" || { echo "FAIL: A-5 hot-apply status.log" >&2; exit 1; }
printf '%s\n' "$err_out" | grep -qxF "Failed: could not write runtime.state" || { echo "FAIL: A-5 hot-apply stderr" >&2; exit 1; }

reset_pfs
printf 'version=1\nactive=1\n' > "$TMP/pfs/state/runtime.state"
printf '%s\n' "$TMP/pfs/state/runtime.state" > "$TMP/pfs/fail_mv_target"
set +e
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { echo "FAIL: R2 A-2 boot runtime.state fail should exit 0, got $rc" >&2; exit 1; }
[ "$(cat "$TMP/pfs/prop_mfr")" = "Google" ] || { echo "FAIL: R2 A-2 boot did not roll back prop_mfr" >&2; exit 1; }
[ "$(cat "$TMP/pfs/prop_attest")" = "Google" ] || { echo "FAIL: R2 A-2 boot did not roll back prop_attest" >&2; exit 1; }
[ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: R2 A-2 boot did not roll back OMK" >&2; exit 1; }
[ ! -f "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: R2 A-2 boot left created real_omk_mfr" >&2; exit 1; }
[ "$(sed -n '2p' "$TMP/pfs/state/boot.state")" = "Google" ] || { echo "FAIL: R2 A-2 boot.state did not record live mfr" >&2; exit 1; }
[ ! -e "$TMP/pfs/state/runtime.state" ] || { echo "FAIL: R2 A-2 boot left stale runtime.state" >&2; exit 1; }
[ -z "$(find "$TMP/pfs/state" -maxdepth 1 -name 'runtime.state.tmp.*' -o -name 'config.toml.rollback.*')" ] || { echo "FAIL: R2 A-2 boot left tmp/rollback file" >&2; exit 1; }
grep -qxF "Failed: could not write runtime.state" "$TMP/pfs/mod/status.log" || { echo "FAIL: R2 A-2 boot status.log" >&2; exit 1; }

# R2 A-3: inactive path write_runtime_state failure removes stale file (continues Inactive) or fails if file persists
reset_pfs
cp "$TMP/non_rkp.xml" "$TMP/pfs/omk/keybox.xml"
printf 'version=1\nactive=1\n' > "$TMP/pfs/state/runtime.state"
printf '%s\n' "$TMP/pfs/state/runtime.state" > "$TMP/pfs/fail_mv_target"
set +e
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { echo "FAIL: R2 A-3 inactive rm-succeeded should exit 0, got $rc" >&2; exit 1; }
[ ! -e "$TMP/pfs/state/runtime.state" ] || { echo "FAIL: R2 A-3 inactive did not rm stale runtime.state" >&2; exit 1; }
grep -q "^Inactive: " "$TMP/pfs/mod/status.log" || { echo "FAIL: R2 A-3 inactive status.log expected Inactive" >&2; exit 1; }

reset_pfs
cp "$TMP/non_rkp.xml" "$TMP/pfs/omk/keybox.xml"
mkdir -p "$TMP/pfs/state/runtime.state"
set +e
err_out="$(PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply 2>&1)"
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: R2 A-3 inactive hot-apply persistent runtime.state should exit 1, got $rc" >&2; exit 1; }
grep -qxF "Failed: could not write runtime.state" "$TMP/pfs/mod/status.log" || { echo "FAIL: R2 A-3 hot-apply status.log" >&2; exit 1; }
printf '%s\n' "$err_out" | grep -qxF "Failed: could not write runtime.state" || { echo "FAIL: R2 A-3 hot-apply stderr" >&2; exit 1; }
set +e
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { echo "FAIL: R2 A-3 inactive boot persistent runtime.state should exit 0, got $rc" >&2; exit 1; }
grep -qxF "Failed: could not write runtime.state" "$TMP/pfs/mod/status.log" || { echo "FAIL: R2 A-3 boot status.log" >&2; exit 1; }
rmdir "$TMP/pfs/state/runtime.state"

# R2 A-4: snapshot cp failure refuses OMK edit with no leftover snapshot; rollback_omk preserves original mode 0600
reset_pfs
cp "$TMP/pfs/omk/config.toml" "$TMP/pfs/config_a4.orig"
printf 'config.toml.rollback.\n' > "$TMP/pfs/fail_cp_pattern"
set +e
err_out="$(PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply 2>&1)"
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: R2 A-4 cp failure should exit 1, got $rc" >&2; exit 1; }
cmp -s "$TMP/pfs/omk/config.toml" "$TMP/pfs/config_a4.orig" || { echo "FAIL: R2 A-4 edited config.toml when snapshot cp failed" >&2; exit 1; }
[ -z "$(find "$TMP/pfs/state" -maxdepth 1 -name 'config.toml.rollback.*')" ] || { echo "FAIL: R2 A-4 left partial rollback snapshot" >&2; exit 1; }
[ ! -f "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: R2 A-4 leaked real_omk_mfr on cp failure" >&2; exit 1; }
[ ! -f "$TMP/pfs/resetprop_calls.log" ] || { echo "FAIL: R2 A-4 ran resetprop on snapshot cp failure" >&2; exit 1; }

reset_pfs
chmod 0600 "$TMP/pfs/omk/config.toml"
: > "$TMP/pfs/fail_attest_resetprop"
set +e
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: R2 A-4 mode-0600 rollback should exit 1, got $rc" >&2; exit 1; }
[ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: R2 A-4 mode-0600 did not roll back OMK" >&2; exit 1; }
[ "$(stat -c %a "$TMP/pfs/omk/config.toml")" = "600" ] || { echo "FAIL: R2 A-4 rollback changed mode 0600 to $(stat -c %a "$TMP/pfs/omk/config.toml")" >&2; exit 1; }
[ -z "$(find "$TMP/pfs/state" -maxdepth 1 -name 'config.toml.rollback.*')" ] || { echo "FAIL: R2 A-4 mode-0600 left rollback snapshot" >&2; exit 1; }

# R2 A-5: rollback_props deletes a prop that was originally absent
reset_pfs
rm -f "$TMP/pfs/prop_attest"
printf '%s\n' "$TMP/pfs/state/runtime.state" > "$TMP/pfs/fail_mv_target"
set +e
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: R2 A-5 expected exit 1, got $rc" >&2; exit 1; }
[ "$(cat "$TMP/pfs/prop_mfr")" = "Google" ] || { echo "FAIL: R2 A-5 did not roll back prop_mfr" >&2; exit 1; }
[ ! -f "$TMP/pfs/prop_attest" ] || { echo "FAIL: R2 A-5 did not delete originally absent prop_attest" >&2; exit 1; }
grep -qxF "delete:ro.product.manufacturer_for_attestation" "$TMP/pfs/resetprop_calls.log" || { echo "FAIL: R2 A-5 resetprop --delete not invoked" >&2; exit 1; }

# R2 A-6: SIGTERM during paused fake resetprop rolls back props/OMK, removes snapshot, exits 143
for sig_sh in /system/bin/sh sh bash; do
  if [ "$sig_sh" = "/system/bin/sh" ]; then
    [ -x /system/bin/sh ] || continue
  else
    command -v "$sig_sh" >/dev/null 2>&1 || continue
  fi
  reset_pfs
  : > "$TMP/pfs/pause_resetprop"
  PATH="$TMP/pfs/bin:$PATH" "$sig_sh" "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1 &
  pfs_pid=$!
  sig_spin=0
  while [ ! -f "$TMP/pfs/resetprop_paused" ] && [ "$sig_spin" -lt 100 ]; do
    sleep 0.1 2>/dev/null || sleep 1
    sig_spin=$((sig_spin + 1))
  done
  [ -f "$TMP/pfs/resetprop_paused" ] || { kill -9 "$pfs_pid" 2>/dev/null || true; wait "$pfs_pid" 2>/dev/null || true; echo "FAIL: R2 A-6 ($sig_sh) fake resetprop did not pause" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_mfr")" = "Xiaomi" ] || { : > "$TMP/pfs/release_resetprop"; kill -9 "$pfs_pid" 2>/dev/null || true; wait "$pfs_pid" 2>/dev/null || true; echo "FAIL: R2 A-6 ($sig_sh) expected prop_mfr=Xiaomi before TERM" >&2; exit 1; }
  [ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Xiaomi" ] || { : > "$TMP/pfs/release_resetprop"; kill -9 "$pfs_pid" 2>/dev/null || true; wait "$pfs_pid" 2>/dev/null || true; echo "FAIL: R2 A-6 ($sig_sh) expected OMK=Xiaomi before TERM" >&2; exit 1; }
  kill -TERM "$pfs_pid"
  : > "$TMP/pfs/release_resetprop"
  set +e
  wait "$pfs_pid"
  rc=$?
  set -e
  [ "$rc" -eq 143 ] || { echo "FAIL: R2 A-6 ($sig_sh) expected exit 143 on TERM, got $rc" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_mfr")" = "Google" ] || { echo "FAIL: R2 A-6 ($sig_sh) did not roll back prop_mfr" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_attest")" = "Google" ] || { echo "FAIL: R2 A-6 ($sig_sh) did not roll back prop_attest" >&2; exit 1; }
  [ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: R2 A-6 ($sig_sh) did not roll back OMK" >&2; exit 1; }
  [ ! -f "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: R2 A-6 ($sig_sh) left created real_omk_mfr" >&2; exit 1; }
  [ -z "$(find "$TMP/pfs/state" -maxdepth 1 -name 'config.toml.rollback.*')" ] || { echo "FAIL: R2 A-6 ($sig_sh) left rollback snapshot" >&2; exit 1; }
  [ ! -f "$TMP/pfs/state/runtime.state" ] || { echo "FAIL: R2 A-6 ($sig_sh) published runtime.state after TERM" >&2; exit 1; }
done

# R2 A-7: write_file_atomic refuses directory destinations without creating tmp files
eval "$(awk '/^write_file_atomic\(\)/{on=1} on{print} on && /^\}/{exit}' "$ROOT/src/shell/post-fs-data.sh")"
mkdir -p "$TMP/wfa_dir"
if write_file_atomic "$TMP/wfa_dir" "payload" 0644; then
  echo "FAIL: R2 A-7 write_file_atomic accepted directory destination" >&2
  exit 1
fi
[ -z "$(ls -A "$TMP/wfa_dir")" ] || { echo "FAIL: R2 A-7 write_file_atomic wrote into directory" >&2; exit 1; }
[ -z "$(find "$TMP" -maxdepth 1 -name 'wfa_dir.tmp.*')" ] || { echo "FAIL: R2 A-7 write_file_atomic left tmp file" >&2; exit 1; }

# R3 A-1: SIGTERM during paused inactive-path resetprop rolls back props to pre-run values and exits 143
for sig_sh in /system/bin/sh sh bash; do
  if [ "$sig_sh" = "/system/bin/sh" ]; then
    [ -x /system/bin/sh ] || continue
  else
    command -v "$sig_sh" >/dev/null 2>&1 || continue
  fi
  reset_pfs
  printf 'Xiaomi\n' > "$TMP/pfs/prop_mfr"
  printf 'Xiaomi\n' > "$TMP/pfs/prop_attest"
  printf 'Xiaomi\n' > "$TMP/pfs/prop_vendor"
  cat > "$TMP/pfs/state/runtime.state" <<'EOF'
version=1
active=1
provider=omk
rkp_mfr=Xiaomi
stock_mfr=Google
stock_attest_mfr=Google
spoof_vendor=1
debug=0
EOF
  cp "$TMP/non_rkp.xml" "$TMP/pfs/omk/keybox.xml"
  : > "$TMP/pfs/pause_resetprop"
  PATH="$TMP/pfs/bin:$PATH" "$sig_sh" "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1 &
  pfs_pid=$!
  sig_spin=0
  while [ ! -f "$TMP/pfs/resetprop_paused" ] && [ "$sig_spin" -lt 100 ]; do
    sleep 0.1 2>/dev/null || sleep 1
    sig_spin=$((sig_spin + 1))
  done
  [ -f "$TMP/pfs/resetprop_paused" ] || { kill -9 "$pfs_pid" 2>/dev/null || true; wait "$pfs_pid" 2>/dev/null || true; echo "FAIL: R3 A-1 ($sig_sh) fake resetprop did not pause" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_mfr")" = "Google" ] || { : > "$TMP/pfs/release_resetprop"; kill -9 "$pfs_pid" 2>/dev/null || true; wait "$pfs_pid" 2>/dev/null || true; echo "FAIL: R3 A-1 ($sig_sh) expected prop_mfr=Google before TERM" >&2; exit 1; }
  kill -TERM "$pfs_pid"
  : > "$TMP/pfs/release_resetprop"
  set +e
  wait "$pfs_pid"
  rc=$?
  set -e
  [ "$rc" -eq 143 ] || { echo "FAIL: R3 A-1 ($sig_sh) expected exit 143 on TERM, got $rc" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_mfr")" = "Xiaomi" ] || { echo "FAIL: R3 A-1 ($sig_sh) did not roll back prop_mfr" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_attest")" = "Xiaomi" ] || { echo "FAIL: R3 A-1 ($sig_sh) did not roll back prop_attest" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_vendor")" = "Xiaomi" ] || { echo "FAIL: R3 A-1 ($sig_sh) did not preserve prop_vendor" >&2; exit 1; }
  grep -qxF "active=1" "$TMP/pfs/state/runtime.state" || { echo "FAIL: R3 A-1 ($sig_sh) mutated runtime.state after TERM" >&2; exit 1; }
done

# R3 A-2: boot prop_failed removes stale runtime.state on write_runtime_state failure
reset_pfs
printf 'version=1\nactive=1\n' > "$TMP/pfs/state/runtime.state"
: > "$TMP/pfs/fail_resetprop"
printf '%s\n' "$TMP/pfs/state/runtime.state" > "$TMP/pfs/fail_mv_target"
set +e
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { echo "FAIL: R3 A-2 boot prop_failed runtime.state fail should exit 0, got $rc" >&2; exit 1; }
[ "$(cat "$TMP/pfs/prop_mfr")" = "Google" ] || { echo "FAIL: R3 A-2 did not roll back prop_mfr" >&2; exit 1; }
[ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: R3 A-2 did not roll back OMK" >&2; exit 1; }
[ ! -f "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: R3 A-2 left created real_omk_mfr" >&2; exit 1; }
[ "$(sed -n '2p' "$TMP/pfs/state/boot.state")" = "Google" ] || { echo "FAIL: R3 A-2 boot.state did not record live mfr" >&2; exit 1; }
[ ! -e "$TMP/pfs/state/runtime.state" ] || { echo "FAIL: R3 A-2 left stale runtime.state" >&2; exit 1; }
[ -z "$(find "$TMP/pfs/state" -maxdepth 1 -name 'runtime.state.tmp.*')" ] || { echo "FAIL: R3 A-2 left runtime.state.tmp file" >&2; exit 1; }
grep -q "^Failed: could not apply manufacturer props" "$TMP/pfs/mod/status.log" || { echo "FAIL: R3 A-2 status.log mismatch" >&2; exit 1; }

# R3 A-3: SIGTERM during OMK snapshot cp cleans up config.toml.rollback.* and exits 143
for sig_sh in /system/bin/sh sh bash; do
  if [ "$sig_sh" = "/system/bin/sh" ]; then
    [ -x /system/bin/sh ] || continue
  else
    command -v "$sig_sh" >/dev/null 2>&1 || continue
  fi
  reset_pfs
  printf 'config.toml.rollback.\n' > "$TMP/pfs/pause_cp_pattern"
  PATH="$TMP/pfs/bin:$PATH" "$sig_sh" "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1 &
  pfs_pid=$!
  sig_spin=0
  while [ ! -f "$TMP/pfs/cp_paused" ] && [ "$sig_spin" -lt 100 ]; do
    sleep 0.1 2>/dev/null || sleep 1
    sig_spin=$((sig_spin + 1))
  done
  [ -f "$TMP/pfs/cp_paused" ] || { kill -9 "$pfs_pid" 2>/dev/null || true; wait "$pfs_pid" 2>/dev/null || true; echo "FAIL: R3 A-3 ($sig_sh) fake cp did not pause" >&2; exit 1; }
  [ -n "$(find "$TMP/pfs/state" -maxdepth 1 -name 'config.toml.rollback.*')" ] || { : > "$TMP/pfs/release_cp"; kill -9 "$pfs_pid" 2>/dev/null || true; wait "$pfs_pid" 2>/dev/null || true; echo "FAIL: R3 A-3 ($sig_sh) expected rollback snapshot during paused cp" >&2; exit 1; }
  kill -TERM "$pfs_pid"
  : > "$TMP/pfs/release_cp"
  set +e
  wait "$pfs_pid"
  rc=$?
  set -e
  [ "$rc" -eq 143 ] || { echo "FAIL: R3 A-3 ($sig_sh) expected exit 143 on TERM, got $rc" >&2; exit 1; }
  [ -z "$(find "$TMP/pfs/state" -maxdepth 1 -name 'config.toml.rollback.*')" ] || { echo "FAIL: R3 A-3 ($sig_sh) left rollback snapshot after TERM" >&2; exit 1; }
  [ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: R3 A-3 ($sig_sh) touched config.toml" >&2; exit 1; }
  [ ! -f "$TMP/pfs/resetprop_calls.log" ] || { echo "FAIL: R3 A-3 ($sig_sh) ran resetprop after TERM" >&2; exit 1; }
done

# R4 A-1: SIGTERM during paused restore_omk_backup on inactive Hot Apply keeps stock props, removes runtime.state, exits 143
for sig_sh in /system/bin/sh sh bash; do
  if [ "$sig_sh" = "/system/bin/sh" ]; then
    [ -x /system/bin/sh ] || continue
  else
    command -v "$sig_sh" >/dev/null 2>&1 || continue
  fi
  reset_pfs
  printf 'Xiaomi\n' > "$TMP/pfs/prop_mfr"
  printf 'Xiaomi\n' > "$TMP/pfs/prop_attest"
  printf 'Xiaomi\n' > "$TMP/pfs/prop_vendor"
  cat > "$TMP/pfs/omk/config.toml" <<'EOF'
[device]
manufacturer = "Xiaomi"
EOF
  printf 'Google\n' > "$TMP/pfs/state/real_omk_mfr"
  cat > "$TMP/pfs/state/runtime.state" <<'EOF'
version=1
active=1
provider=omk
rkp_mfr=Xiaomi
stock_mfr=Google
stock_attest_mfr=Google
spoof_vendor=1
debug=0
EOF
  cp "$TMP/non_rkp.xml" "$TMP/pfs/omk/keybox.xml"
  printf '%s\n' "$TMP/pfs/omk/config.toml" > "$TMP/pfs/pause_mv_target"
  PATH="$TMP/pfs/bin:$PATH" "$sig_sh" "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1 &
  pfs_pid=$!
  sig_spin=0
  while [ ! -f "$TMP/pfs/mv_paused" ] && [ "$sig_spin" -lt 100 ]; do
    sleep 0.1 2>/dev/null || sleep 1
    sig_spin=$((sig_spin + 1))
  done
  [ -f "$TMP/pfs/mv_paused" ] || { kill -9 "$pfs_pid" 2>/dev/null || true; wait "$pfs_pid" 2>/dev/null || true; echo "FAIL: R4 A-1 ($sig_sh) fake restore_omk_backup did not pause" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_mfr")" = "Google" ] || { : > "$TMP/pfs/release_mv"; kill -9 "$pfs_pid" 2>/dev/null || true; wait "$pfs_pid" 2>/dev/null || true; echo "FAIL: R4 A-1 ($sig_sh) expected prop_mfr=Google before TERM" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_attest")" = "Google" ] || { : > "$TMP/pfs/release_mv"; kill -9 "$pfs_pid" 2>/dev/null || true; wait "$pfs_pid" 2>/dev/null || true; echo "FAIL: R4 A-1 ($sig_sh) expected prop_attest=Google before TERM" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_vendor")" = "Google" ] || { : > "$TMP/pfs/release_mv"; kill -9 "$pfs_pid" 2>/dev/null || true; wait "$pfs_pid" 2>/dev/null || true; echo "FAIL: R4 A-1 ($sig_sh) expected prop_vendor=Google before TERM" >&2; exit 1; }
  grep -qxF "active=1" "$TMP/pfs/state/runtime.state" || { : > "$TMP/pfs/release_mv"; kill -9 "$pfs_pid" 2>/dev/null || true; wait "$pfs_pid" 2>/dev/null || true; echo "FAIL: R4 A-1 ($sig_sh) expected active=1 runtime.state before TERM" >&2; exit 1; }
  kill -TERM "$pfs_pid"
  : > "$TMP/pfs/release_mv"
  set +e
  wait "$pfs_pid"
  rc=$?
  set -e
  [ "$rc" -eq 143 ] || { echo "FAIL: R4 A-1 ($sig_sh) expected exit 143 on TERM, got $rc" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_mfr")" = "Google" ] || { echo "FAIL: R4 A-1 ($sig_sh) did not keep stock prop_mfr" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_attest")" = "Google" ] || { echo "FAIL: R4 A-1 ($sig_sh) did not keep stock prop_attest" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_vendor")" = "Google" ] || { echo "FAIL: R4 A-1 ($sig_sh) did not keep stock prop_vendor" >&2; exit 1; }
  [ ! -e "$TMP/pfs/state/runtime.state" ] || { echo "FAIL: R4 A-1 ($sig_sh) did not remove runtime.state on phase-2 TERM" >&2; exit 1; }
done

# A-6: restore failure in active path (sync_omk=0) reports restore message, not sync message
reset_pfs
omk_toml_set_mfr "$TMP/pfs/omk/config.toml" "Xiaomi" 0
printf 'sync_omk=0\nspoof_vendor=0\ndebug=0\n' > "$TMP/pfs/state/user.conf"
printf 'Google\n' > "$TMP/pfs/state/real_omk_mfr"
chmod 0555 "$TMP/pfs/omk"
if touch "$TMP/pfs/omk/.write_probe" 2>/dev/null; then
  rm -f "$TMP/pfs/omk/.write_probe"
  chmod 0755 "$TMP/pfs/omk"
else
  set +e
  err_out="$(PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply 2>&1)"
  rc=$?
  set -e
  [ "$rc" -eq 1 ] || { chmod 0755 "$TMP/pfs/omk"; echo "FAIL: A-6 hot-apply expected exit 1, got $rc" >&2; exit 1; }
  grep -q "^Failed: could not restore OMK config.toml manufacturer (" "$TMP/pfs/mod/status.log" || { chmod 0755 "$TMP/pfs/omk"; echo "FAIL: A-6 hot-apply status.log mismatch" >&2; exit 1; }
  printf '%s\n' "$err_out" | grep -q "^Failed: could not restore OMK config.toml manufacturer (" || { chmod 0755 "$TMP/pfs/omk"; echo "FAIL: A-6 hot-apply stderr mismatch" >&2; exit 1; }
  PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" >/dev/null 2>&1
  chmod 0755 "$TMP/pfs/omk"
  grep -q "^Failed: could not restore OMK config.toml manufacturer (" "$TMP/pfs/mod/status.log" || { echo "FAIL: A-6 boot status.log mismatch" >&2; exit 1; }
fi

setup_pfs_switch() {
  reset_pfs
  PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null
  cp "$TMP/x509_xiaomi.xml" "$TMP/pfs/ts/keybox.xml"
  printf 'spoof_vendor=1\n' > "$TMP/pfs/state/user.conf"
}

# Fix 5 A-1: failed OMK-to-TrickyStore switch restores the previous config and state.
for apply_failure in props runtime.state; do
  setup_pfs_switch
  cp "$TMP/pfs/omk/config.toml" "$TMP/pfs/switch-config.orig"
  cp "$TMP/pfs/state/runtime.state" "$TMP/pfs/switch-state.orig"
  if [ "$apply_failure" = "props" ]; then
    : > "$TMP/pfs/fail_vendor_resetprop"
    expected="Failed: could not apply manufacturer props"
  else
    printf '%s\n' "$TMP/pfs/state/runtime.state" > "$TMP/pfs/fail_mv_target"
    expected="Failed: could not write runtime.state"
  fi
  rc=0
  err_out="$(PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply 2>&1)" || rc=$?
  [ "$rc" -eq 1 ] && [[ "$err_out" == "$expected"* ]] || { echo "FAIL: Fix 5 A-1 $apply_failure exit $rc: $err_out" >&2; exit 1; }
  cmp -s "$TMP/pfs/omk/config.toml" "$TMP/pfs/switch-config.orig" || { echo "FAIL: Fix 5 A-1 $apply_failure changed config.toml" >&2; exit 1; }
  cmp -s "$TMP/pfs/state/runtime.state" "$TMP/pfs/switch-state.orig" || { echo "FAIL: Fix 5 A-1 $apply_failure changed runtime.state" >&2; exit 1; }
  grep -qxF Google "$TMP/pfs/state/real_omk_mfr" || { echo "FAIL: Fix 5 A-1 $apply_failure lost real_omk_mfr" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_vendor")" = "Google" ] || { echo "FAIL: Fix 5 A-1 $apply_failure changed vendor prop" >&2; exit 1; }
done

term_pfs_at_pause() {
  PATH="$TMP/pfs/bin:$PATH" "$1" "$TMP/pfs/mod/post-fs-data.sh" --hot-apply > "$TMP/pfs/signal.out" 2>&1 &
  pfs_pid=$!
  sig_spin=0
  while [ ! -f "$TMP/pfs/${2}_paused" ] && [ "$sig_spin" -lt 100 ]; do
    sleep 0.1
    sig_spin=$((sig_spin + 1))
  done
  if [ ! -f "$TMP/pfs/${2}_paused" ]; then
    : > "$TMP/pfs/release_$2"
    wait "$pfs_pid" || true
    echo "FAIL: $1 did not pause at $2" >&2
    exit 1
  fi
  kill -TERM "$pfs_pid"
  : > "$TMP/pfs/release_$2"
  rc=0
  wait "$pfs_pid" || rc=$?
}

# Fix 5 A-2: TERM during publication leaves the committed state and OMK restore intact.
for sig_sh in /system/bin/sh sh bash; do
  command -v "$sig_sh" >/dev/null 2>&1 || continue
  setup_pfs_switch
  printf '%s\n' "$TMP/pfs/state/runtime.state" > "$TMP/pfs/pause_mv_target"
  term_pfs_at_pause "$sig_sh" mv
  [ "$rc" -eq 0 ] || { echo "FAIL: Fix 5 A-2 ($sig_sh) exit $rc" >&2; exit 1; }
  grep -qxF 'provider=tricky_store' "$TMP/pfs/state/runtime.state" || { echo "FAIL: Fix 5 A-2 ($sig_sh) did not publish" >&2; exit 1; }
  [ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: Fix 5 A-2 ($sig_sh) rolled back OMK" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_vendor")" = "Xiaomi" ] || { echo "FAIL: Fix 5 A-2 ($sig_sh) rolled back vendor prop" >&2; exit 1; }
  [ ! -e "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: Fix 5 A-2 ($sig_sh) kept real_omk_mfr on success" >&2; exit 1; }
done

# R6 A-1: TERM after runtime.state commit is ignored on both active and inactive --hot-apply paths
for sig_sh in /system/bin/sh sh bash; do
  if [ "$sig_sh" = "/system/bin/sh" ]; then
    [ -x /system/bin/sh ] || continue
  else
    command -v "$sig_sh" >/dev/null 2>&1 || continue
  fi
  reset_pfs
  cat > "$TMP/pfs/state/runtime.state" <<'EOF'
version=1
active=1
provider=omk
rkp_mfr=Samsung
stock_mfr=Google
stock_attest_mfr=Google
spoof_vendor=0
debug=0
EOF
  printf '%s\n' "$TMP/pfs/mod/status.log" > "$TMP/pfs/pause_mv_target"
  term_pfs_at_pause "$sig_sh" mv
  [ "$rc" -eq 0 ] || { echo "FAIL: R6 A-1 active ($sig_sh) exit $rc" >&2; exit 1; }
  grep -qxF 'active=1' "$TMP/pfs/state/runtime.state" || { echo "FAIL: R6 A-1 active ($sig_sh) runtime.state active!=1" >&2; exit 1; }
  grep -qxF 'rkp_mfr=Xiaomi' "$TMP/pfs/state/runtime.state" || { echo "FAIL: R6 A-1 active ($sig_sh) runtime.state missing new mfr" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_mfr")" = "Xiaomi" ] || { echo "FAIL: R6 A-1 active ($sig_sh) prop_mfr!=Xiaomi" >&2; exit 1; }
  grep -q '^Active: mfr=Xiaomi ' "$TMP/pfs/mod/status.log" || { echo "FAIL: R6 A-1 active ($sig_sh) status.log mismatch" >&2; exit 1; }

  reset_pfs
  printf 'Xiaomi\n' > "$TMP/pfs/prop_mfr"
  printf 'Xiaomi\n' > "$TMP/pfs/prop_attest"
  cat > "$TMP/pfs/omk/config.toml" <<'EOF'
[device]
manufacturer = "Xiaomi"
EOF
  printf 'Google\n' > "$TMP/pfs/state/real_omk_mfr"
  cat > "$TMP/pfs/state/runtime.state" <<'EOF'
version=1
active=1
provider=omk
rkp_mfr=Xiaomi
stock_mfr=Google
stock_attest_mfr=Google
spoof_vendor=0
debug=0
EOF
  cp "$TMP/non_rkp.xml" "$TMP/pfs/omk/keybox.xml"
  printf '%s\n' "$TMP/pfs/mod/status.log" > "$TMP/pfs/pause_mv_target"
  term_pfs_at_pause "$sig_sh" mv
  [ "$rc" -eq 0 ] || { echo "FAIL: R6 A-1 inactive ($sig_sh) exit $rc" >&2; exit 1; }
  grep -qxF 'active=0' "$TMP/pfs/state/runtime.state" || { echo "FAIL: R6 A-1 inactive ($sig_sh) runtime.state active!=0" >&2; exit 1; }
  grep -qxF 'rkp_mfr=' "$TMP/pfs/state/runtime.state" || { echo "FAIL: R6 A-1 inactive ($sig_sh) runtime.state kept rkp_mfr" >&2; exit 1; }
  [ "$(cat "$TMP/pfs/prop_mfr")" = "Google" ] || { echo "FAIL: R6 A-1 inactive ($sig_sh) prop_mfr!=Google" >&2; exit 1; }
  [ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: R6 A-1 inactive ($sig_sh) config.toml!=Google" >&2; exit 1; }
  [ ! -e "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: R6 A-1 inactive ($sig_sh) kept real_omk_mfr" >&2; exit 1; }
  grep -q '^Inactive: ' "$TMP/pfs/mod/status.log" || { echo "FAIL: R6 A-1 inactive ($sig_sh) status.log mismatch" >&2; exit 1; }
done

# Fix 5 A-3: failed rollback preserves the snapshot and reports its path.
for rollback_trigger in runtime.state TERM; do
  reset_pfs
  cp "$TMP/pfs/omk/config.toml" "$TMP/pfs/rollback-config.orig"
  printf '.rkpscope.tmp.\n' > "$TMP/pfs/fail_cp_pattern"
  if [ "$rollback_trigger" = "TERM" ]; then
    : > "$TMP/pfs/pause_resetprop"
    term_pfs_at_pause sh resetprop
    expected_rc=143
  else
    printf '%s\n' "$TMP/pfs/state/runtime.state" > "$TMP/pfs/fail_mv_target"
    rc=0
    PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply > "$TMP/pfs/signal.out" 2>&1 || rc=$?
    expected_rc=1
  fi
  [ "$rc" -eq "$expected_rc" ] || { echo "FAIL: Fix 5 A-3 $rollback_trigger exit $rc" >&2; exit 1; }
  snapshot="$(find "$TMP/pfs/state" -maxdepth 1 -name 'config.toml.rollback.*')"
  cmp -s "$snapshot" "$TMP/pfs/rollback-config.orig" || { echo "FAIL: Fix 5 A-3 $rollback_trigger snapshot missing or changed" >&2; exit 1; }
  expected="Failed: OMK rollback failed; original saved at $snapshot"
  grep -qxF "$expected" "$TMP/pfs/mod/status.log" && grep -qxF "$expected" "$TMP/pfs/signal.out" || { echo "FAIL: Fix 5 A-3 $rollback_trigger missing rollback status" >&2; exit 1; }
  [ -z "$(find "$TMP/pfs/omk" -name 'config.toml.rkpscope.tmp.*')" ] || { echo "FAIL: Fix 5 A-3 $rollback_trigger left staged config" >&2; exit 1; }
done

# Fix 5 A-4: failed chown or chcon leaves mismatched metadata and prevents Hot Apply.
mkdir "$TMP/pfs/metadata-bin"
for cmd in chown chcon; do
  printf '#!%s\nexit 1\n' "$SH_BIN" > "$TMP/pfs/metadata-bin/$cmd"
done
REAL_STAT="$(command -v stat)"
cat > "$TMP/pfs/metadata-bin/stat" <<EOF
#!$SH_BIN
case "\$bad_metadata:\$2:\$3" in
  "owner:%u:%g %a:$TMP/pfs/omk/config.toml".rkpscope.tmp.*) printf '0:0 0\n' ;;
  "context:%C:$TMP/pfs/omk/config.toml") printf 'u:object_r:keystore_data_file:s0\n' ;;
  "context:%C:$TMP/pfs/omk/config.toml".rkpscope.tmp.*) printf 'u:object_r:app_data_file:s0\n' ;;
  *) exec "$REAL_STAT" "\$@" ;;
esac
EOF
chmod +x "$TMP/pfs/metadata-bin/"*
for bad_metadata in owner context; do
  reset_pfs
  cp "$TMP/pfs/omk/config.toml" "$TMP/pfs/metadata-config.orig"
  rc=0
  bad_metadata="$bad_metadata" PATH="$TMP/pfs/metadata-bin:$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq 1 ] || { echo "FAIL: Fix 5 A-4 $bad_metadata exit $rc" >&2; exit 1; }
  grep -q 'OMK=failed' "$TMP/pfs/mod/status.log" || { echo "FAIL: Fix 5 A-4 $bad_metadata missing status" >&2; exit 1; }
  [ ! -e "$TMP/pfs/resetprop_calls.log" ] || { echo "FAIL: Fix 5 A-4 $bad_metadata touched props" >&2; exit 1; }
  cmp -s "$TMP/pfs/omk/config.toml" "$TMP/pfs/metadata-config.orig" || { echo "FAIL: Fix 5 A-4 $bad_metadata changed config" >&2; exit 1; }
  [ -z "$(find "$TMP/pfs/omk" -name 'config.toml.rkpscope.tmp.*')" ] || { echo "FAIL: Fix 5 A-4 $bad_metadata left staged config" >&2; exit 1; }
done

# Fix 5 A-5: sync-off and uninstall undo insertion, preserving bytes and the missing-config backup.
for restore_via in sync-off uninstall; do
  reset_pfs
  printf '[other]\r\nmanufacturer = "KeepMe"\r\n[device]\r\nbrand = "google"' > "$TMP/pfs/omk/config.toml"
  cp "$TMP/pfs/omk/config.toml" "$TMP/pfs/no-manufacturer.orig"
  PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null
  [ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Xiaomi" ] || { echo "FAIL: Fix 5 A-5 did not insert manufacturer" >&2; exit 1; }
  printf '@absent\n' | cmp -s - "$TMP/pfs/state/real_omk_mfr" || { echo "FAIL: Fix 5 A-5 wrong real_omk_mfr" >&2; exit 1; }
  if [ "$restore_via" = "sync-off" ]; then
    printf 'sync_omk=0\n' > "$TMP/pfs/state/user.conf"
    PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null
  else
    mv "$TMP/pfs/omk/config.toml" "$TMP/pfs/no-manufacturer.pending"
    sh "$TMP/pfs/mod/uninstall.sh"
    printf '@absent\n' | cmp -s - "$TMP/pfs/state/real_omk_mfr" || { echo "FAIL: Fix 5 A-5 uninstall lost backup when config missing" >&2; exit 1; }
    mv "$TMP/pfs/no-manufacturer.pending" "$TMP/pfs/omk/config.toml"
    sh "$TMP/pfs/mod/uninstall.sh"
    mkdir "$TMP/pfs/state"
  fi
  cmp -s "$TMP/pfs/omk/config.toml" "$TMP/pfs/no-manufacturer.orig" || { echo "FAIL: Fix 5 A-5 $restore_via changed original bytes" >&2; exit 1; }
  [ ! -e "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: Fix 5 A-5 $restore_via kept backup after restore" >&2; exit 1; }
done

# R6 A-2: restore_omk_backup active no-op skips snapshot copy and deletes real_omk_mfr after commit
for noop_trigger in sync_off provider_ts; do
  for noop_kind in match absent; do
    reset_pfs
    if [ "$noop_kind" = "absent" ]; then
      printf '[other]\r\nmanufacturer = "KeepMe"\r\n[device]\r\nbrand = "google"' > "$TMP/pfs/omk/config.toml"
      printf '@absent\n' > "$TMP/pfs/state/real_omk_mfr"
    else
      printf '[other]\r\nmanufacturer = "KeepMe"\r\n[device]\r\nmanufacturer = "Google" # keep bytes\r\n' > "$TMP/pfs/omk/config.toml"
      printf 'Google\n' > "$TMP/pfs/state/real_omk_mfr"
    fi
    cp "$TMP/pfs/omk/config.toml" "$TMP/pfs/noop-config.orig"
    if [ "$noop_trigger" = "sync_off" ]; then
      printf 'sync_omk=0\n' > "$TMP/pfs/state/user.conf"
    else
      cp "$TMP/x509_xiaomi.xml" "$TMP/pfs/ts/keybox.xml"
    fi
    printf 'config.toml.rollback.\n' > "$TMP/pfs/fail_cp_pattern"
    rc=0
    PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" --hot-apply >/dev/null || rc=$?
    [ "$rc" -eq 0 ] || { echo "FAIL: R6 A-2 $noop_trigger $noop_kind exit $rc" >&2; exit 1; }
    cmp -s "$TMP/pfs/omk/config.toml" "$TMP/pfs/noop-config.orig" || { echo "FAIL: R6 A-2 $noop_trigger $noop_kind changed config.toml" >&2; exit 1; }
    [ ! -e "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: R6 A-2 $noop_trigger $noop_kind kept real_omk_mfr" >&2; exit 1; }
    [ -z "$(find "$TMP/pfs/state" -maxdepth 1 -name 'config.toml.rollback.*')" ] || { echo "FAIL: R6 A-2 $noop_trigger $noop_kind left rollback snapshot" >&2; exit 1; }
    grep -qxF 'active=1' "$TMP/pfs/state/runtime.state" || { echo "FAIL: R6 A-2 $noop_trigger $noop_kind runtime.state active!=1" >&2; exit 1; }
    grep -qxF 'rkp_mfr=Xiaomi' "$TMP/pfs/state/runtime.state" || { echo "FAIL: R6 A-2 $noop_trigger $noop_kind runtime.state rkp_mfr!=Xiaomi" >&2; exit 1; }
  done
done
rm -f "$TMP/pfs/noop-config.orig"

# Restore active state before A7/A-8 uninstall test
reset_pfs
PATH="$TMP/pfs/bin:$PATH" sh "$TMP/pfs/mod/post-fs-data.sh" >/dev/null 2>&1

# A7/A-8: uninstall.sh keeps real_omk_mfr (on failure) and keybox_strongbox.xml.bak, removes dir only when nothing kept
printf 'KeepSecret\n' > "$TMP/pfs/omk/keybox_strongbox.xml"
printf 'KeepBak\n' > "$TMP/pfs/omk/keybox_strongbox.xml.bak"
printf 'UserSbBak\n' > "$TMP/pfs/state/keybox_strongbox.xml.bak"
touch "$TMP/pfs/state/.align.lock" "$TMP/pfs/state/runtime.state"
mkdir -p "$TMP/pfs/state/sub"
touch "$TMP/pfs/state/sub/junk"
chmod 0555 "$TMP/pfs/omk"
if touch "$TMP/pfs/omk/.write_probe" 2>/dev/null; then
  rm -f "$TMP/pfs/omk/.write_probe"
  chmod 0755 "$TMP/pfs/omk"
else
  sh "$TMP/pfs/mod/uninstall.sh"
  chmod 0755 "$TMP/pfs/omk"
  [ -f "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: A7 uninstall deleted real_omk_mfr on failure" >&2; exit 1; }
  [ -f "$TMP/pfs/state/keybox_strongbox.xml.bak" ] || { echo "FAIL: A-8 uninstall deleted keybox_strongbox.xml.bak on failure" >&2; exit 1; }
  [ ! -e "$TMP/pfs/state/.align.lock" ] || { echo "FAIL: A7 uninstall left .align.lock" >&2; exit 1; }
  [ ! -e "$TMP/pfs/state/runtime.state" ] || { echo "FAIL: A7 uninstall left runtime.state" >&2; exit 1; }
  [ ! -e "$TMP/pfs/state/sub" ] || { echo "FAIL: A7 uninstall left subdir" >&2; exit 1; }
fi
sh "$TMP/pfs/mod/uninstall.sh"
[ -f "$TMP/pfs/state/keybox_strongbox.xml.bak" ] || { echo "FAIL: A-8 uninstall deleted keybox_strongbox.xml.bak on OMK success" >&2; exit 1; }
[ ! -e "$TMP/pfs/state/real_omk_mfr" ] || { echo "FAIL: A-8 uninstall left real_omk_mfr after OMK success" >&2; exit 1; }
rm -f "$TMP/pfs/state/keybox_strongbox.xml.bak"
sh "$TMP/pfs/mod/uninstall.sh"
[ ! -d "$TMP/pfs/state" ] || { echo "FAIL: A7 uninstall did not remove empty state dir on success" >&2; exit 1; }
[ "$(omk_toml_get_mfr "$TMP/pfs/omk/config.toml")" = "Google" ] || { echo "FAIL: A7 uninstall did not restore OMK" >&2; exit 1; }
[ -f "$TMP/pfs/omk/keybox_strongbox.xml" ] && [ -f "$TMP/pfs/omk/keybox_strongbox.xml.bak" ] || { echo "FAIL: A7 uninstall touched StrongBox files in OMK dir" >&2; exit 1; }

# 6. Verify Pixel allowlist includes VPN (wildlife), Satellite (stargate), PCS (as.oss), Subzero, Camera
PIXEL_ALLOWLIST="$(awk '/^PIXEL_ALLOWLIST="/{on=1;next} on && /^"/{on=0} on{print}' "$ROOT/src/shell/post-fs-data.sh")"
allow_flat="$(printf '%s\n' "$PIXEL_ALLOWLIST" | tr '\n' ' ')"
rules="$(printf '%s\n' \
  'package:com.google.android.GoogleCamera' \
  'package:com.google.android.apps.privacy.wildlife' \
  'package:com.google.android.apps.stargate' \
  'package:com.google.android.as.oss' \
  'package:com.google.android.apps.pixel.subzero' \
  'package:com.google.android.apps.pixel.nextgen' \
  'package:com.google.android.gms.unstable' \
  'package:com.eltavine.duckdetector' \
  | run_awk -v allow_str="$allow_flat" '
    BEGIN {
      cnt = split(allow_str, arr, /[ \t]+/)
      for (i = 1; i <= cnt; i++) if (arr[i] != "") allow[arr[i]] = 1
    }
    /^package:/ {
      pkg = substr($0, 9)
      sub(/\r$/, "", pkg)
      if (pkg ~ /^com\.google\.android\.apps\.pixel\./ || (pkg in allow)) {
        if (!seen[pkg]++) printf "pkg|pixel|%s\n", pkg
      }
    }
  ')"
for req in \
  "pkg|pixel|com.google.android.GoogleCamera" \
  "pkg|pixel|com.google.android.apps.privacy.wildlife" \
  "pkg|pixel|com.google.android.apps.stargate" \
  "pkg|pixel|com.google.android.as.oss" \
  "pkg|pixel|com.google.android.apps.pixel.subzero" \
  "pkg|pixel|com.google.android.apps.pixel.nextgen"; do
  printf '%s\n' "$rules" | grep -qxF "$req" || { echo "FAIL: missing $req" >&2; exit 1; }
done
if printf '%s\n' "$rules" | grep -qE 'gms\.unstable|duckdetector'; then
  echo "FAIL: unexpected detector/unstable rule emitted" >&2
  exit 1
fi

# 7. WebUI shell controller: set-app, validation, set-conf, and OMK scope snapshot
mkdir -p "$TMP/mod" "$TMP/state" "$TMP/omk"
cp "$ROOT/src/shell/asn1_rkp.sh" "$TMP/mod/"
cp "$ROOT/src/shell/webui_ctrl.sh" "$TMP/mod/"
cp "$ROOT/src/config/detectors.list" "$TMP/mod/"
cp "$ROOT/module.prop.in" "$TMP/mod/module.prop"
printf 'Active: mfr=Xiaomi\n' > "$TMP/mod/status.log"
cat > "$TMP/state/runtime.state" <<'EOF'
version=1
active=1
provider=omk
rkp_mfr=Xiaomi
stock_mfr=Google
stock_attest_mfr=Google
spoof_vendor=0
debug=0
EOF
cat > "$TMP/state/scope.rules" <<'EOF'
exact|gms|com.google.android.gms
pkg|pixel|com.google.android.apps.privacy.wildlife
pkg|pixel|com.google.android.apps.pixel.subzero
EOF
cat > "$TMP/omk/config.toml" <<'EOF'
[device]
manufacturer = "Xiaomi"
[main]
backend = "injector"
EOF
cat > "$TMP/omk/injector.toml" <<'EOF'
scoop = [
  "com.google.android.gms",
  "com.google.android.apps.pixel.subzero",
  "com.google.android.apps.pixel.aurelius",
]
[main]
enabled = true
[filter]
enabled = true
deny_packages = ["com.google.android.apps.pixel.aurelius"]
EOF

ctrl() {
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
    RKP_OMK_CFG="$TMP/omk/config.toml" RKP_OMK_INJ="$TMP/omk/injector.toml" \
    sh "$TMP/mod/webui_ctrl.sh" "$@"
}

ctrl set-app com.midori.supermanager full
grep -qxF "com.midori.supermanager" "$TMP/state/user_full.list" || { echo "FAIL: set-app full" >&2; exit 1; }

ctrl set-app com.midori.supermanager stealth
! grep -qxF "com.midori.supermanager" "$TMP/state/user_full.list" 2>/dev/null || { echo "FAIL: stale full entry" >&2; exit 1; }
grep -qxF "com.midori.supermanager" "$TMP/state/user_stealth.list" || { echo "FAIL: set-app stealth" >&2; exit 1; }

ctrl set-app com.midori.supermanager keep
! grep -qxF "com.midori.supermanager" "$TMP/state/user_stealth.list" 2>/dev/null || { echo "FAIL: stale stealth entry" >&2; exit 1; }
grep -qxF "com.midori.supermanager" "$TMP/state/user_keep.list" || { echo "FAIL: set-app keep" >&2; exit 1; }

ctrl set-app com.midori.supermanager default
[ ! -f "$TMP/state/user_keep.list" ] || ! grep -qxF "com.midori.supermanager" "$TMP/state/user_keep.list" || { echo "FAIL: remove keep" >&2; exit 1; }

ctrl set-app com.example.one full
ctrl set-app com.example.one full
[ "$(grep -cxF 'com.example.one' "$TMP/state/user_full.list")" -eq 1 ] || { echo "FAIL: duplicate set-app" >&2; exit 1; }
ctrl set-app com.example.keepme keep

if ctrl set-app "com.google.android.gms.unstable" keep 2>/dev/null; then
  echo "FAIL: locked worker accepted for keep" >&2
  exit 1
fi
if ctrl set-app "../bad/pkg" full 2>/dev/null; then
  echo "FAIL: invalid pkg accepted" >&2
  exit 1
fi
if ctrl set-app "pkg;id" full 2>/dev/null; then
  echo "FAIL: shell metachar accepted" >&2
  exit 1
fi

default_snap="$(ctrl snapshot)"
printf '%s\n' "$default_snap" | grep -qxF "sync_omk=1" || { echo "FAIL: default sync_omk should be 1" >&2; exit 1; }
printf '%s\n' "$default_snap" | grep -qxF "spoof_vendor=0" || { echo "FAIL: default spoof_vendor should be 0" >&2; exit 1; }
printf '%s\n' "$default_snap" | grep -qxF "debug=0" || { echo "FAIL: default debug should be 0" >&2; exit 1; }
printf '%s\n' "$default_snap" | grep -qxF "===KEEP===" || { echo "FAIL: snapshot missing KEEP section" >&2; exit 1; }
printf '%s\n' "$default_snap" | grep -qxF "com.example.keepme" || { echo "FAIL: snapshot missing user_keep" >&2; exit 1; }
printf '%s\n' "$default_snap" | grep -qxF "===DETECTORS===" || { echo "FAIL: snapshot missing DETECTORS section" >&2; exit 1; }
printf '%s\n' "$default_snap" | grep -qxF "com.eltavine.duckdetector" || { echo "FAIL: snapshot missing detector duck" >&2; exit 1; }
printf '%s\n' "$default_snap" | grep -qxF "com.zhenxi.hunter" || { echo "FAIL: snapshot missing detector hunter" >&2; exit 1; }

ctrl set-conf 0 1 1
grep -qxF "sync_omk=0" "$TMP/state/user.conf" || { echo "FAIL: set-conf sync_omk" >&2; exit 1; }
grep -qxF "spoof_vendor=1" "$TMP/state/user.conf" || { echo "FAIL: set-conf spoof_vendor" >&2; exit 1; }
grep -qxF "debug=1" "$TMP/state/user.conf" || { echo "FAIL: set-conf debug" >&2; exit 1; }
[ "$(grep -c '=' "$TMP/state/user.conf")" -eq 4 ] || { echo "FAIL: user.conf should have exactly 4 keys" >&2; exit 1; }
if ctrl set-conf 2 0 1 2>/dev/null; then
  echo "FAIL: invalid conf bool accepted" >&2
  exit 1
fi
if ctrl set-conf 1 0 9 2>/dev/null; then
  echo "FAIL: invalid debug bool accepted" >&2
  exit 1
fi
if ctrl set-conf 1 0 2>/dev/null || ctrl set-conf 1 0 1 0 2>/dev/null; then
  echo "FAIL: wrong set-conf arg count accepted" >&2
  exit 1
fi

ctrl reset-conf
[ ! -f "$TMP/state/user.conf" ] || { echo "FAIL: reset-conf should remove user.conf" >&2; exit 1; }
reset_snap="$(ctrl snapshot)"
printf '%s\n' "$reset_snap" | grep -qxF "sync_omk=1" || { echo "FAIL: reset-conf sync_omk" >&2; exit 1; }
printf '%s\n' "$reset_snap" | grep -qxF "spoof_vendor=0" || { echo "FAIL: reset-conf spoof_vendor" >&2; exit 1; }
printf '%s\n' "$reset_snap" | grep -qxF "debug=0" || { echo "FAIL: reset-conf debug" >&2; exit 1; }

ctrl set-app com.example.tmp1 full
ctrl set-app com.example.tmp2 stealth
ctrl set-app com.example.tmp3 keep
ctrl reset-lists
[ ! -f "$TMP/state/user_full.list" ] && [ ! -f "$TMP/state/user_stealth.list" ] && [ ! -f "$TMP/state/user_keep.list" ] || { echo "FAIL: reset-lists did not clear lists" >&2; exit 1; }
ctrl set-app com.example.one full

snap="$(ctrl snapshot)"
printf '%s\n' "$snap" | grep -qxF "scope=com.google.android.apps.pixel.subzero" || { echo "FAIL: snapshot missing scoop" >&2; exit 1; }
! printf '%s\n' "$snap" | grep -qxF "scope=com.google.android.apps.pixel.aurelius" || { echo "FAIL: snapshot failed deny exclusion" >&2; exit 1; }
printf '%s\n' "$snap" | grep -qxF "com.example.one" || { echo "FAIL: snapshot missing user_full" >&2; exit 1; }

# 8. WebUI list-pkgs UID parsing and non--U fallback
mkdir -p "$TMP/bin"
SH_BIN="$(command -v sh)"
{
  printf '#!%s\n' "$SH_BIN"
  cat <<'EOF'
if [ "$1" = "list" ] && [ "$2" = "packages" ]; then
  if [ "$3" = "-s" ] && [ "$4" = "-U" ]; then
    printf 'package:com.google.android.gms uid:10200\r\n'
  elif [ "$3" = "-3" ] && [ "$4" = "-U" ]; then
    printf 'package:com.eltavine.duckdetector uid:10439\r\n'
  elif [ "$3" = "-s" ]; then
    printf 'package:com.android.settings\r\n'
  elif [ "$3" = "-3" ]; then
    printf 'package:com.example.legacy\r\n'
  fi
fi
EOF
} > "$TMP/bin/pm"
chmod +x "$TMP/bin/pm"

pkgs_uid="$(PATH="$TMP/bin:$PATH" ctrl list-pkgs)"
printf '%s\n' "$pkgs_uid" | grep -qxF "$(printf 'com.google.android.gms\t1\t10200\t0')" || { echo "FAIL: list-pkgs system uid" >&2; exit 1; }
printf '%s\n' "$pkgs_uid" | grep -qxF "$(printf 'com.eltavine.duckdetector\t0\t10439\t0')" || { echo "FAIL: list-pkgs user uid" >&2; exit 1; }

{
  printf '#!%s\n' "$SH_BIN"
  cat <<'EOF'
if [ "$1" = "list" ] && [ "$2" = "packages" ]; then
  [ "$4" = "-U" ] && exit 1
  if [ "$3" = "-s" ]; then
    printf 'package:com.android.settings\r\n'
  elif [ "$3" = "-3" ]; then
    printf 'package:com.example.legacy\r\n'
  fi
fi
EOF
} > "$TMP/bin/pm"
chmod +x "$TMP/bin/pm"

pkgs_legacy="$(PATH="$TMP/bin:$PATH" ctrl list-pkgs)"
printf '%s\n' "$pkgs_legacy" | grep -qxF "$(printf 'com.example.legacy\t0\t\t0')" || { echo "FAIL: list-pkgs fallback" >&2; exit 1; }

# 9. WebUI batch set-apps (stdin batch, positional batch, locked worker guard, invalid rejection)
rm -f "$TMP/state/user_full.list" "$TMP/state/user_stealth.list" "$TMP/state/user_keep.list"
printf 'com.example.a\r\ncom.example.b\ncom.example.a\ncom.google.android.gms.unstable\n' | ctrl set-apps full
[ "$(wc -l < "$TMP/state/user_full.list")" -eq 2 ] || { echo "FAIL: set-apps full line count" >&2; exit 1; }
grep -qxF "com.example.a" "$TMP/state/user_full.list" || { echo "FAIL: set-apps full missing a" >&2; exit 1; }
grep -qxF "com.example.b" "$TMP/state/user_full.list" || { echo "FAIL: set-apps full missing b" >&2; exit 1; }
! grep -qxF "com.google.android.gms.unstable" "$TMP/state/user_full.list" || { echo "FAIL: set-apps added locked worker" >&2; exit 1; }

ctrl set-apps stealth com.example.b com.example.c
grep -qxF "com.example.a" "$TMP/state/user_full.list" || { echo "FAIL: set-apps stealth removed unrelated a" >&2; exit 1; }
! grep -qxF "com.example.b" "$TMP/state/user_full.list" || { echo "FAIL: set-apps stealth stale full entry" >&2; exit 1; }
grep -qxF "com.example.b" "$TMP/state/user_stealth.list" || { echo "FAIL: set-apps stealth missing b" >&2; exit 1; }
grep -qxF "com.example.c" "$TMP/state/user_stealth.list" || { echo "FAIL: set-apps stealth missing c" >&2; exit 1; }

ctrl set-apps keep com.example.a com.example.b com.example.d
! grep -qxF "com.example.a" "$TMP/state/user_full.list" 2>/dev/null || { echo "FAIL: set-apps keep stale full entry" >&2; exit 1; }
! grep -qxF "com.example.b" "$TMP/state/user_stealth.list" 2>/dev/null || { echo "FAIL: set-apps keep stale stealth entry" >&2; exit 1; }
grep -qxF "com.example.a" "$TMP/state/user_keep.list" || { echo "FAIL: set-apps keep missing a" >&2; exit 1; }
grep -qxF "com.example.b" "$TMP/state/user_keep.list" || { echo "FAIL: set-apps keep missing b" >&2; exit 1; }
grep -qxF "com.example.d" "$TMP/state/user_keep.list" || { echo "FAIL: set-apps keep missing d" >&2; exit 1; }

ctrl set-apps default com.example.a com.example.b com.example.c com.example.d
[ ! -f "$TMP/state/user_full.list" ] || { echo "FAIL: empty user_full.list should be removed" >&2; exit 1; }
[ ! -f "$TMP/state/user_stealth.list" ] || { echo "FAIL: empty user_stealth.list should be removed" >&2; exit 1; }
[ ! -f "$TMP/state/user_keep.list" ] || { echo "FAIL: empty user_keep.list should be removed" >&2; exit 1; }

if printf 'com.example.ok\n../bad/pkg\n' | ctrl set-apps full 2>/dev/null; then
  echo "FAIL: set-apps accepted invalid pkg" >&2
  exit 1
fi
! grep -qxF "com.example.ok" "$TMP/state/user_full.list" 2>/dev/null || { echo "FAIL: set-apps mutated list on validation error" >&2; exit 1; }

# 10. WebUI restart-apps skips protected system/root-manager/WebUI hosts
{
  printf '#!%s\n' "$SH_BIN"
  cat <<EOF
if [ "\$1" = "force-stop" ] && [ -n "\$2" ]; then
  printf '%s\n' "\$2" >> "$TMP/am_stopped.log"
fi
EOF
} > "$TMP/bin/am"
chmod +x "$TMP/bin/am"

restart_out="$(printf 'com.example.a\ncom.midori.supermanager\ncom.google.android.gms\ncom.dergoogler.mmrl\ncom.example.b\n' | PATH="$TMP/bin:$PATH" ctrl restart-apps)"
[ "$restart_out" = "stopped=2 skipped=3" ] || { echo "FAIL: unexpected restart-apps output '$restart_out'" >&2; exit 1; }
grep -qxF "com.example.a" "$TMP/am_stopped.log" || { echo "FAIL: restart-apps missed a" >&2; exit 1; }
grep -qxF "com.example.b" "$TMP/am_stopped.log" || { echo "FAIL: restart-apps missed b" >&2; exit 1; }
! grep -qE 'com\.midori\.supermanager|com\.google\.android\.gms|com\.dergoogler\.mmrl' "$TMP/am_stopped.log" || { echo "FAIL: restart-apps stopped protected pkg" >&2; exit 1; }

if [ -n "$(find "$TMP/state" -maxdepth 1 -name '.batch.tmp.*')" ]; then
  echo "FAIL: leftover .batch.tmp file" >&2
  exit 1
fi

echo "PASS: shell_parser_test"
