#!/usr/bin/env bash
# Shared samples for the OMK / TrickyStore scope, OMK manufacturer and RKP
# certificate parsers. Every scope sample also goes through the companion's
# policy engine, so the WebUI and the live policy cannot drift apart unnoticed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
FAILED=0

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  FAILED=1
}

. "$ROOT/tests/rkpctl_env.sh"
. "$ROOT/src/shell/asn1_rkp.sh"
BUSYBOX_BIN=""
eval "$(awk '/^emit_provider_scope\(\)/{on=1} on{print} on && /^\}/{exit}' "$ROOT/src/shell/webui_ctrl.sh")"
OMK_CFG="$TMP/config.toml"
OMK_INJ="$TMP/injector.toml"
TS_TARGET="$TMP/target.txt"
TEE_TARGET="$TMP/tee_target.txt"

cat > "$TMP/route.cpp" <<'EOF2'
#include <stdio.h>
#include "policy_engine.hpp"
int main(int argc, char **argv) {
    for (int i = 4; i < argc; i++) {
        bool hit = argv[1][0] == 'o' ? rkp_scope::omk_routes_process(argv[2], argv[3], argv[i])
                                     : rkp_scope::target_list_contains(argv[2], argv[i]);
        putchar(hit ? '1' : '0');
    }
    putchar('\n');
}
EOF2
"${CXX:-$(command -v clang++ || command -v g++)}" -std=c++17 -Wall -Wextra -Werror -O1 \
  -I"$ROOT/src/native/include" "$TMP/route.cpp" "$RKP_POLICY_LIB" -o "$TMP/route"

PROCS="com.a com.a:bg com.b com.c com.ab"

# Decide each sample process from the scope lines the WebUI receives.
webui_routes() {
  awk -v procs="$PROCS" '
    /^scope_mode=/ { mode = substr($0, 12) }
    /^scope=/ { scope[substr($0, 7)] = 1 }
    /^deny=/ { deny[substr($0, 6)] = 1 }
    END {
      n = split(procs, p, " ")
      for (i = 1; i <= n; i++) {
        pkg = p[i]
        sub(/:.*$/, "", pkg)
        if (mode == "all") r = 1
        else if (mode == "all_except_deny") r = !(pkg in deny)
        else r = (mode == "list" && (pkg in scope))
        printf "%d", r
      }
      print ""
    }
  '
}

# scope_case <name> <expected routes for $PROCS> <config.toml> <injector.toml>
scope_case() {
  printf "$3" > "$OMK_CFG"
  printf "$4" > "$OMK_INJ"
  got="$(emit_provider_scope omk | webui_routes)"
  live="$("$TMP/route" o "$OMK_CFG" "$OMK_INJ" $PROCS)"
  [ "$live" = "$2" ] || fail "scope '$1': companion routes $live, expected $2"
  want="${WEBUI_ROUTES:-$2}"
  [ "$got" = "$want" ] || fail "scope '$1': WebUI shows $got, expected $want"
}

# target_case <name> <expected routes> <target.txt>
target_case() {
  printf "$3" > "$TS_TARGET"
  cp "$TS_TARGET" "$TEE_TARGET"
  live="$("$TMP/route" t "$TS_TARGET" - $PROCS)"
  [ "$live" = "$2" ] || fail "target '$1': companion routes $live, expected $2"
  for prov in tricky_store teesim; do
    got="$(emit_provider_scope "$prov" | webui_routes)"
    [ "$got" = "$2" ] || fail "target '$1' ($prov): WebUI shows $got, expected $2"
  done
}

# 1. OMK routing
scope_case plain 11000 '[main]\nbackend = "injector"\n' 'scoop = ["com.a"]\n'
scope_case replace 11111 "[main]\nbackend = 'replace' # all\n" 'scoop = []\n'
scope_case replace_dotted 11111 'main.backend = "replace"\n' 'scoop = []\n'
scope_case replace_last_wins 11000 '[main]\nbackend = "replace"\nbackend = "injector"\n' 'scoop = ["com.a"]\n'
scope_case replace_other_section 11000 '[other]\nbackend = "replace"\n' 'scoop = ["com.a"]\n'
scope_case multiline 11110 '' 'scoop = [\n  "com.a", # old]\n  # "com.ab",\n  "com.b",\n  '"'com.c'"'\n]\n'
scope_case bom_crlf 11000 '\xEF\xBB\xBF[main]\r\nbackend = "x"\r\n' '\xEF\xBB\xBFscoop = [\r\n  "com.a",\r\n]\r\n'
scope_case disabled 00000 '' 'scoop = ["com.a"]\n[main]\nenabled = false # off\n'
scope_case disabled_dotted 00000 '' 'scoop = ["com.a"]\nmain.enabled = false\n'
scope_case deny 11000 '' 'scoop = ["com.a", "com.b"]\n[filter]\ndeny_packages = ["com.b"]\n'
scope_case filter_off 11011 '' 'scoop = []\n[filter]\nenabled = false\ndeny_packages = ["com.b"]\n'
scope_case scoop_in_section 00000 '' '[main]\nscoop = ["com.a"]\n'
scope_case empty 00000 '' ''
scope_case unterminated 11000 '' 'scoop = ["com.a"'
# The WebUI lists whole packages, so a denied subprocess is not visible there.
WEBUI_ROUTES=11000 scope_case deny_subprocess 10000 '' 'scoop = ["com.a"]\ndeny_packages = ["x"]\n[filter]\ndeny_packages = ["com.a:bg"]\n'
scope_case quoted_backend 11111 '[main]\n"backend" = "replace"\n' 'scoop = ["com.a"]\n'
scope_case quoted_scoop 11000 '' '"scoop" = ["com.a"]\n'
scope_case quoted_enabled 00000 '' "scoop = [\"com.a\"]\n[main]\n'enabled' = false\n"
scope_case quoted_section 00000 '' 'scoop = ["com.a"]\n["main"]\nenabled = false\n'

rm -f "$OMK_INJ"
printf '' > "$OMK_CFG"
[ "$(emit_provider_scope omk)" = "$(printf 'omk_mfr=\nscope_mode=none')" ] || fail "missing injector.toml"

# 2. TrickyStore / TEESimulator target lists
target_case plain 11000 'com.a\n'
target_case suffixes 11110 'com.a!\ncom.b?\n  com.c ! # note\n'
target_case sections 11000 '[keybox.xml]\ncom.a\n#com.b\n\n'
target_case crlf_no_newline 11110 'com.a\r\ncom.b\r\ncom.c'

# 3. OMK [device].manufacturer: get, count and byte-exact edits
# mfr_case <name> <get> <count> <input> <after set to OPPO> <after delete>; "-" = refused
mfr_case() {
  printf "$4" > "$TMP/in.toml"
  got="$(omk_toml_get_mfr "$TMP/in.toml")" || got="-"
  [ "$got" = "$2" ] || fail "mfr '$1': get '$got', expected '$2'"
  got="$(omk_toml_mfr_count "$TMP/in.toml")" || got="-"
  [ "$got" = "$3" ] || fail "mfr '$1': count '$got', expected '$3'"
  for op in set del; do
    cp "$TMP/in.toml" "$TMP/edit.toml"
    rc=0
    if [ "$op" = set ]; then
      want="$5"
      omk_toml_set_mfr "$TMP/edit.toml" OPPO 0 2>/dev/null || rc=$?
    else
      want="$6"
      omk_toml_del_mfr_nosel "$TMP/edit.toml" 2>/dev/null || rc=$?
    fi
    if [ "$want" = "-" ]; then
      [ "$rc" -eq 1 ] || fail "mfr '$1': $op rc=$rc, expected refusal"
      want="$4"
    elif [ "$rc" -eq 1 ]; then
      fail "mfr '$1': $op refused"
    fi
    printf "$want" | cmp -s - "$TMP/edit.toml" || fail "mfr '$1': $op wrote $(od -c "$TMP/edit.toml" | head -20)"
    [ -z "$(find "$TMP" -name '*.rkpscope.tmp.*')" ] || fail "mfr '$1': $op left a temporary file"
  done
}
omk_toml_del_mfr_nosel() { omk_toml_edit_mfr "$1" "" 0; }

mfr_case plain Google 1 '[device]\nmanufacturer = "Google"\n' '[device]\nmanufacturer = "OPPO"\n' '[device]\n'
mfr_case comment 'Goo#gle' 1 '[device]\n manufacturer="Goo#gle"  # c\n' '[device]\n manufacturer="OPPO"  # c\n' '[device]\n'
mfr_case bare Google 1 '[device]\nmanufacturer = Google # c\n' '[device]\nmanufacturer = "OPPO" # c\n' '[device]\n'
mfr_case no_final_newline Google 1 '[device]\nmanufacturer = "Google"' '[device]\nmanufacturer = "OPPO"' '[device]'
mfr_case crlf Google 1 '[device]\r\nmanufacturer = "Google"\r\nx = 1\r\n' '[device]\r\nmanufacturer = "OPPO"\r\nx = 1\r\n' '[device]\r\nx = 1\r\n'
mfr_case crlf_tail Google 1 '[device]\r\nmanufacturer = "Google"' '[device]\r\nmanufacturer = "OPPO"' '[device]'
mfr_case insert_end '' 0 '[device]\nx = 1' '[device]\nx = 1\nmanufacturer = "OPPO"' '[device]\nx = 1'
mfr_case insert_mid '' 0 '\xEF\xBB\xBF[ device ] # d\r\nx = 1\r\n[z]\r\n' '\xEF\xBB\xBF[ device ] # d\r\nx = 1\r\nmanufacturer = "OPPO"\r\n[z]\r\n' '\xEF\xBB\xBF[ device ] # d\r\nx = 1\r\n[z]\r\n'
mfr_case escaped 'a\\' 1 '[device]\nmanufacturer = "a\\\\"b" # c\n' '[device]\nmanufacturer = "OPPO" # c\n' '[device]\n'
mfr_case no_device '' 0 '[other]\nmanufacturer = "Google"\n' - '[other]\nmanufacturer = "Google"\n'
mfr_case duplicate Google 2 "[device]\nmanufacturer = 'Google'\n\"manufacturer\" = 1\n" - '[device]\n'
mfr_case multiline_array - - '[device]\na = [\n1]\nmanufacturer = "Google"\n' - -
mfr_case multiline_string - - "[device]\na = '''\n'''\nmanufacturer = \"Google\"\n" - -
mfr_case empty '' 0 '' - ''

# 4. RKP manufacturer from certificates
python3 - "$TMP" <<'PY'
import base64, sys
from pathlib import Path

out = Path(sys.argv[1])

def tlv(tag, body, wide=False):
    n = len(body)
    if wide:
        ln = bytes([0x84]) + n.to_bytes(4, "big")
    elif n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = bytes([0x81, n])
    else:
        ln = bytes([0x82]) + n.to_bytes(2, "big")
    return bytes([tag]) + ln + body

OID = tlv(0x06, bytes([0x2b, 6, 1, 4, 1, 0xd6, 0x79, 2, 1, 0x1e]))

def text(s):
    s = s.encode()
    return (bytes([0x60 + len(s)]) if len(s) < 24 else bytes([0x78, len(s)])) + s

def cert(ext_body, version=True, wide=False):
    tbs = (tlv(0xa0, b"\x02\x01\x02") if version else b"") + tlv(0x02, b"\x01") + tlv(0x30, b"") * 5
    if ext_body is not None:
        tbs += tlv(0xa3, tlv(0x30, tlv(0x30, tlv(0x06, b"\x55\x1d\x0f") + tlv(0x04, b"\x03\x02\x07\x80")) + tlv(0x30, ext_body, wide)))
    return tlv(0x30, tlv(0x30, tbs) + tlv(0x30, b"") + tlv(0x03, b"\x00"))

def pem(*ders):
    parts = []
    for d in ders:
        b = d if isinstance(d, str) else base64.b64encode(d).decode()
        parts.append("<Certificate>-----BEGIN CERTIFICATE-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + "\n-----END CERTIFICATE-----</Certificate>")
    return "\n".join(parts) + "\n"

X = b"\xa2\x01\x18\x7b\x03" + text("Xiaomi")
ext = lambda cbor: OID + tlv(0x04, cbor)
cases = {
    "single": ("RKP:Xiaomi", pem(cert(ext(X)))),
    "nested_octets": ("RKP:Xiaomi", pem(cert(OID + tlv(0x04, tlv(0x04, X))))),
    "critical_flag": ("RKP:Xiaomi", pem(cert(OID + tlv(0x01, b"\xff") + tlv(0x04, X)))),
    "no_version": ("RKP:Xiaomi", pem(cert(ext(X), version=False))),
    "wide_length": ("RKP:Xiaomi", pem(cert(ext(X), wide=True))),
    "second_cert": ("RKP:Xiaomi", pem(cert(None), cert(ext(b"\xa0")), cert(ext(X)))),
    "no_extensions": ("", pem(cert(None))),
    "no_key3": ("RKP:", pem(cert(ext(b"\xa1\x01\x18\x20")))),
    "key3_not_text": ("RKP:", pem(cert(ext(b"\xa1\x03\x01")))),
    "text_and_nested_keys": ("RKP:Xiaomi", pem(cert(ext(b"\xa3" + text("k") + b"\x82\x01\xa1\x02\xf5" + b"\x20\x42ab" + b"\x03" + text("Xiaomi"))))),
    "long_text": ("RKP:" + "M" * 40, pem(cert(ext(b"\xa1\x03" + text("M" * 40))))),
    "truncated_cbor": ("RKP:", pem(cert(ext(b"\xa1\x03\x66Xi")))),
    "truncated_der": ("", pem(cert(ext(X))[:60])),
    "garbage": ("", pem("@@@@")),
    "unterminated_pem": ("", pem(cert(ext(X))).split("-----END")[0]),
    "crlf": ("RKP:Xiaomi", pem(cert(ext(X))).replace("\n", "\r\n")),
    "empty_file": ("", ""),
}
for name, (want, body) in cases.items():
    (out / f"cert_{name}.xml").write_bytes(body.encode())
    (out / f"cert_{name}.want").write_text(want)
PY
for want in "$TMP"/cert_*.want; do
  xml="${want%.want}.xml"
  got="$(extract_keybox_rkp_mfr "$xml")" || true
  [ "$got" = "$(cat "$want")" ] || fail "cert '$(basename "$xml" .xml)': got '$got', expected '$(cat "$want")'"
done

# 5. Package lists through webui_ctrl.sh
mkdir -p "$TMP/mod" "$TMP/state"
cp "$ROOT/src/shell/webui_ctrl.sh" "$ROOT/src/shell/asn1_rkp.sh" "$TMP/mod/"

# list_case <name> <exit status> <full> <stealth> <keep> <green> <stdin> <command>...
# starts from full=a,b (with a note), stealth=d and green="g der",h
list_case() {
  printf 'com.a\n# note\ncom.b\n' > "$TMP/state/user_full.list"
  printf 'com.d' > "$TMP/state/user_stealth.list"
  rm -f "$TMP/state/user_keep.list"
  printf 'com.g der\ncom.h\n' > "$TMP/state/user_green.list"
  rc=0
  printf "$7" | RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" RKP_RKPVB_TARGETS="$TMP/none" \
    sh "$TMP/mod/webui_ctrl.sh" "${@:8}" >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq "$2" ] || fail "list '$1': exit $rc, expected $2"
  i=3
  for list in full stealth keep green; do
    got="$(cat "$TMP/state/user_$list.list" 2>/dev/null | tr '\n' '|')" || true
    [ "$got" = "${!i}" ] || fail "list '$1': $list is '$got', expected '${!i}'"
    i=$((i + 1))
  done
}
A='com.a|# note|com.b|'
G='com.g der|com.h|'
list_case set_default 0 'com.a|# note|' 'com.d|' '' "$G" '' set-app com.b default
list_case set_keep 0 'com.a|# note|' 'com.d|' 'com.b|' "$G" '' set-app com.b keep
list_case set_locked 3 "$A" 'com.d' '' "$G" '' set-app com.google.android.gms.unstable full
list_case set_bad_name 2 "$A" 'com.d' '' "$G" '' set-app 'com.a;x' full
list_case batch 0 '# note|' 'com.d|com.a|com.b|' '' "$G" 'com.a\r\n\ncom.b\ncom.a\n' set-apps stealth
list_case batch_locked 0 "$A" 'com.d' '' "$G" 'com.google.android.gms.unstable\n' set-apps full
list_case batch_bad_name 2 "$A" 'com.d' '' "$G" 'com.a\nbad pkg\n' set-apps full
list_case green_octet 0 "$A" 'com.d' '' 'com.h|com.g|' '' green-set com.g octet
list_case green_der 0 "$A" 'com.d' '' 'com.g der|com.h der|' '' green-set com.h der
list_case green_off 0 "$A" 'com.d' '' 'com.h|' '' green-set com.g 0

[ "$FAILED" -eq 0 ] || exit 1
echo "PASS: parser_cases_test"
