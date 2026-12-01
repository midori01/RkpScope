#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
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

ctrl set-app com.midori.supermanager default
[ ! -f "$TMP/state/user_stealth.list" ] || ! grep -qxF "com.midori.supermanager" "$TMP/state/user_stealth.list" || { echo "FAIL: remove stealth" >&2; exit 1; }

ctrl set-app com.example.one full
ctrl set-app com.example.one full
[ "$(grep -cxF 'com.example.one' "$TMP/state/user_full.list")" -eq 1 ] || { echo "FAIL: duplicate set-app" >&2; exit 1; }

if ctrl set-app "../bad/pkg" full 2>/dev/null; then
  echo "FAIL: invalid pkg accepted" >&2
  exit 1
fi
if ctrl set-app "pkg;id" full 2>/dev/null; then
  echo "FAIL: shell metachar accepted" >&2
  exit 1
fi

default_snap="$(ctrl snapshot)"
printf '%s\n' "$default_snap" | grep -qxF "restore_unscoped=1" || { echo "FAIL: default restore_unscoped should be 1" >&2; exit 1; }

ctrl set-conf 1 1 0 0 1 1
grep -qxF "protect_pixel=0" "$TMP/state/user.conf" || { echo "FAIL: set-conf protect_pixel" >&2; exit 1; }
grep -qxF "restore_unscoped=1" "$TMP/state/user.conf" || { echo "FAIL: set-conf restore_unscoped" >&2; exit 1; }
grep -qxF "debug=1" "$TMP/state/user.conf" || { echo "FAIL: set-conf debug" >&2; exit 1; }
if ctrl set-conf 1 2 0 0 1 0 2>/dev/null; then
  echo "FAIL: invalid conf bool accepted" >&2
  exit 1
fi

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
printf '%s\n' "$pkgs_uid" | grep -qxF "$(printf 'com.google.android.gms\t1\t10200')" || { echo "FAIL: list-pkgs system uid" >&2; exit 1; }
printf '%s\n' "$pkgs_uid" | grep -qxF "$(printf 'com.eltavine.duckdetector\t0\t10439')" || { echo "FAIL: list-pkgs user uid" >&2; exit 1; }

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
printf '%s\n' "$pkgs_legacy" | grep -qxF "$(printf 'com.example.legacy\t0\t')" || { echo "FAIL: list-pkgs fallback" >&2; exit 1; }

# 9. WebUI batch set-apps (stdin batch, positional batch, locked worker guard, invalid rejection)
rm -f "$TMP/state/user_full.list" "$TMP/state/user_stealth.list"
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

ctrl set-apps default com.example.b com.example.c
[ ! -f "$TMP/state/user_stealth.list" ] || { echo "FAIL: empty user_stealth.list should be removed" >&2; exit 1; }

if printf 'com.example.ok\n../bad/pkg\n' | ctrl set-apps full 2>/dev/null; then
  echo "FAIL: set-apps accepted invalid pkg" >&2
  exit 1
fi
! grep -qxF "com.example.ok" "$TMP/state/user_full.list" || { echo "FAIL: set-apps mutated list on validation error" >&2; exit 1; }

if [ -n "$(find "$TMP/state" -maxdepth 1 -name '.batch.tmp.*')" ]; then
  echo "FAIL: leftover .batch.tmp file" >&2
  exit 1
fi

echo "PASS: shell_parser_test"
