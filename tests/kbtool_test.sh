#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
. "$ROOT/tests/rkpctl_env.sh"

CLASSES_DIR="$ROOT/build/kbtool-classes"
SRC_DIR="$ROOT/src/kbtool/com/rkpscope/kbtool"
need_compile=0
for jf in "$SRC_DIR"/*.java; do
  cf="$CLASSES_DIR/com/rkpscope/kbtool/$(basename "$jf" .java).class"
  if [ ! -f "$cf" ] || [ "$jf" -nt "$cf" ]; then
    need_compile=1
    break
  fi
done

if [ "$need_compile" -eq 1 ]; then
  CLASSES_DIR="$TMP/classes"
  mkdir -p "$CLASSES_DIR"
  if ! LC_ALL=C javac --release 8 -d "$CLASSES_DIR" "$SRC_DIR"/*.java 2>"$TMP/javac.err"; then
    if grep -qi 'release version 8 not supported' "$TMP/javac.err"; then
      javac --release 11 -d "$CLASSES_DIR" "$SRC_DIR"/*.java
    else
      cat "$TMP/javac.err" >&2
      exit 1
    fi
  fi
fi

# Same routing as on the device, with a desktop JVM in place of app_process.
RKPCTL="$RKP_RKPCTL"
STATE_DIR="$TMP"
unset RKP_KBTOOL_CMD
eval "$(awk '/^run_kbtool\(\)|^check_revocation\(\)/{on=1} on{print} on && /^[})]$/{on=0}' "$ROOT/src/shell/webui_ctrl.sh")"
run_java_tool() {
  java -cp "$CLASSES_DIR" com.rkpscope.kbtool.Main "$@"
}

# 1. CLI usage and failure cleanup checks
rc=0
run_kbtool 2>/dev/null || rc=$?
[ "$rc" -eq 2 ] || { echo "FAIL: expected exit 2 for missing cmd, got $rc" >&2; exit 1; }

rc=0
run_kbtool gen-strongbox 2>/dev/null || rc=$?
[ "$rc" -eq 2 ] || { echo "FAIL: expected exit 2 for missing out path, got $rc" >&2; exit 1; }

rc=0
run_kbtool gen-strongbox "$TMP/missing_dir/out.xml" 2>/dev/null || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 for unwritable path, got $rc" >&2; exit 1; }
[ ! -e "$TMP/missing_dir/out.xml.part" ] || { echo "FAIL: partial file left after error" >&2; exit 1; }

# 2. gen-strongbox: generate two keyboxes to verify structure and randomness
stdout1="$(run_kbtool gen-strongbox "$TMP/keybox1.xml")"
[ -z "$stdout1" ] || { echo "FAIL: expected empty stdout, got '$stdout1'" >&2; exit 1; }
[ ! -e "$TMP/keybox1.xml.part" ] || { echo "FAIL: .part file left after success" >&2; exit 1; }
run_kbtool gen-strongbox "$TMP/keybox2.xml" >/dev/null

# 3. XML shape and PEM formatting checks
[ "$(head -n 1 "$TMP/keybox1.xml")" = '<?xml version="1.0"?>' ] || { echo "FAIL: missing xml header" >&2; exit 1; }
[ "$(grep -cF '<NumberOfKeyboxes>1</NumberOfKeyboxes>' "$TMP/keybox1.xml")" -eq 1 ] || { echo "FAIL: NumberOfKeyboxes count" >&2; exit 1; }
[ "$(grep -cF '<Keybox DeviceID="strongbox-local">' "$TMP/keybox1.xml")" -eq 1 ] || { echo "FAIL: DeviceID" >&2; exit 1; }
[ "$(grep -c '<Key algorithm=' "$TMP/keybox1.xml")" -eq 2 ] || { echo "FAIL: Key algorithm count" >&2; exit 1; }
grep -qF '    <Key algorithm="ecdsa">' "$TMP/keybox1.xml" || { echo "FAIL: missing ecdsa key" >&2; exit 1; }
grep -qF '    <Key algorithm="rsa">' "$TMP/keybox1.xml" || { echo "FAIL: missing rsa key" >&2; exit 1; }
[ "$(grep -cF '<NumberOfCertificates>3</NumberOfCertificates>' "$TMP/keybox1.xml")" -eq 2 ] || { echo "FAIL: NumberOfCertificates count" >&2; exit 1; }
[ "$(grep -c '^-----BEGIN CERTIFICATE-----$' "$TMP/keybox1.xml")" -eq 6 ] || { echo "FAIL: BEGIN CERTIFICATE count" >&2; exit 1; }
[ "$(grep -c '^-----BEGIN EC PRIVATE KEY-----$' "$TMP/keybox1.xml")" -eq 1 ] || { echo "FAIL: EC private key count" >&2; exit 1; }
[ "$(grep -c '^-----BEGIN RSA PRIVATE KEY-----$' "$TMP/keybox1.xml")" -eq 1 ] || { echo "FAIL: RSA private key count" >&2; exit 1; }

awk '
  /^-----BEGIN / { in_pem = 1; next }
  /^-----END / { in_pem = 0; next }
  in_pem {
    if (length($0) > 64 || $0 ~ /^[ \t]/ || $0 !~ /^[A-Za-z0-9+\/=]+$/) {
      printf "FAIL: bad PEM line: %s\n", $0 > "/dev/stderr"
      exit 1
    }
  }
' "$TMP/keybox1.xml"

extract_run() {
  local xml="$1"
  local dir="$2"
  mkdir -p "$dir"
  awk -v dir="$dir" '
    /<Key algorithm="ecdsa">/ { alg = "ec"; cidx = 0; next }
    /<Key algorithm="rsa">/ { alg = "rsa"; cidx = 0; next }
    /^-----BEGIN (EC|RSA) PRIVATE KEY-----$/ {
      out = dir "/" alg "_key.pem"
      print > out
      next
    }
    /^-----END (EC|RSA) PRIVATE KEY-----$/ {
      print > out
      close(out)
      out = ""
      next
    }
    /^-----BEGIN CERTIFICATE-----$/ {
      cidx++
      role = (cidx == 1 ? "leaf" : (cidx == 2 ? "sub" : "root"))
      out = dir "/" alg "_" role ".pem"
      print > out
      next
    }
    /^-----END CERTIFICATE-----$/ {
      print > out
      close(out)
      out = ""
      next
    }
    out != "" { print > out }
  ' "$xml"
}

extract_run "$TMP/keybox1.xml" "$TMP/run1"
extract_run "$TMP/keybox2.xml" "$TMP/run2"

for alg in ec rsa; do
  for f in "${alg}_key.pem" "${alg}_leaf.pem" "${alg}_sub.pem" "${alg}_root.pem"; do
    [ -s "$TMP/run1/$f" ] || { echo "FAIL: missing extracted $f" >&2; exit 1; }
  done
done

# 4. Verify certificate chains and private key consistency
for alg in ec rsa; do
  vout="$(openssl verify -CAfile "$TMP/run1/${alg}_root.pem" -untrusted "$TMP/run1/${alg}_sub.pem" "$TMP/run1/${alg}_leaf.pem")"
  printf '%s\n' "$vout" | grep -q ': OK$' || { echo "FAIL: openssl verify $alg: $vout" >&2; exit 1; }

  key_pub="$(openssl pkey -in "$TMP/run1/${alg}_key.pem" -pubout 2>/dev/null)"
  cert_pub="$(openssl x509 -in "$TMP/run1/${alg}_leaf.pem" -pubkey -noout)"
  [ "$key_pub" = "$cert_pub" ] || { echo "FAIL: $alg private key does not match leaf cert" >&2; exit 1; }
done

openssl ec -in "$TMP/run1/ec_key.pem" -check -noout >/dev/null 2>&1 || { echo "FAIL: openssl ec -check" >&2; exit 1; }
openssl rsa -in "$TMP/run1/rsa_key.pem" -check -noout >/dev/null 2>&1 || { echo "FAIL: openssl rsa -check" >&2; exit 1; }

# 5. Verify DNs, extensions, AKI/SKI chaining, and 3650-day validity
check_cert() {
  local pem="$1"
  local exp_subj="$2"
  local exp_iss="$3"
  local role="$4"

  local subj iss
  subj="$(openssl x509 -in "$pem" -noout -subject | sed 's/^subject= *//; s/ *= */=/g')"
  iss="$(openssl x509 -in "$pem" -noout -issuer | sed 's/^issuer= *//; s/ *= */=/g')"
  [ "$subj" = "$exp_subj" ] || { echo "FAIL: subject '$subj' != '$exp_subj'" >&2; exit 1; }
  [ "$iss" = "$exp_iss" ] || { echo "FAIL: issuer '$iss' != '$exp_iss'" >&2; exit 1; }

  local txt bc ku
  txt="$(openssl x509 -in "$pem" -noout -text)"
  bc="$(printf '%s\n' "$txt" | awk '/X509v3 Basic Constraints: critical/{getline; sub(/^[ \t]+/, ""); print; exit}')"
  ku="$(printf '%s\n' "$txt" | awk '/X509v3 Key Usage: critical/{getline; sub(/^[ \t]+/, ""); print; exit}')"

  case "$role" in
    root)
      [ "$bc" = "CA:TRUE" ] || { echo "FAIL: root BasicConstraints '$bc'" >&2; exit 1; }
      [ "$ku" = "Digital Signature, Certificate Sign, CRL Sign" ] || { echo "FAIL: root KeyUsage '$ku'" >&2; exit 1; }
      ;;
    sub)
      [ "$bc" = "CA:TRUE, pathlen:1" ] || { echo "FAIL: sub BasicConstraints '$bc'" >&2; exit 1; }
      [ "$ku" = "Digital Signature, Certificate Sign" ] || { echo "FAIL: sub KeyUsage '$ku'" >&2; exit 1; }
      ;;
    leaf)
      [ "$bc" = "CA:TRUE, pathlen:0" ] || { echo "FAIL: leaf BasicConstraints '$bc'" >&2; exit 1; }
      [ "$ku" = "Digital Signature, Certificate Sign" ] || { echo "FAIL: leaf KeyUsage '$ku'" >&2; exit 1; }
      ;;
  esac

  local dates diff
  dates="$(openssl x509 -in "$pem" -noout -startdate -enddate)"
  diff="$(printf '%s\n' "$dates" | awk '
    BEGIN {
      split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mnames, " ")
      for (i = 1; i <= 12; i++) mmap[mnames[i]] = i
    }
    function to_epoch(s,   a, mon, day, yr, era, yoe, doy, doe, days) {
      split(s, a, /[ :]+/)
      mon = mmap[a[1]]
      day = a[2] + 0
      yr = a[6] + 0
      if (mon <= 2) yr--
      era = int((yr >= 0 ? yr : yr - 399) / 400)
      yoe = yr - era * 400
      doy = int((153 * (mon + (mon > 2 ? -3 : 9)) + 2) / 5) + day - 1
      doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
      days = era * 146097 + doe - 719468
      return days * 86400 + (a[3] + 0) * 3600 + (a[4] + 0) * 60 + (a[5] + 0)
    }
    /^notBefore=/ { sub(/^notBefore=/, ""); nb = to_epoch($0) }
    /^notAfter=/  { sub(/^notAfter=/, "");  na = to_epoch($0) }
    END { print na - nb }
  ')"
  [ "$diff" -eq $((3650 * 86400)) ] || { echo "FAIL: validity span $diff != $((3650 * 86400))" >&2; exit 1; }
}

cert_ext_keyid() {
  local pem="$1"
  local kind="$2"
  openssl x509 -in "$pem" -noout -text | awk -v k="$kind" '
    $0 ~ ("X509v3 " k ":") { getline; sub(/^[ \t]+/, ""); sub(/^keyid:/, ""); print; exit }
  '
}

check_cert "$TMP/run1/ec_root.pem"  "O=StrongBox, CN=StrongBox Local Root CA"     "O=StrongBox, CN=StrongBox Local Root CA" root
check_cert "$TMP/run1/ec_sub.pem"   "O=StrongBox, CN=StrongBox Local Sub CA"      "O=StrongBox, CN=StrongBox Local Root CA" sub
check_cert "$TMP/run1/ec_leaf.pem"  "O=StrongBox, CN=StrongBox Attestation Key EC" "O=StrongBox, CN=StrongBox Local Sub CA"  leaf

check_cert "$TMP/run1/rsa_root.pem" "O=StrongBox, CN=StrongBox Local Root CA RSA"     "O=StrongBox, CN=StrongBox Local Root CA RSA" root
check_cert "$TMP/run1/rsa_sub.pem"  "O=StrongBox, CN=StrongBox Local Sub CA RSA"      "O=StrongBox, CN=StrongBox Local Root CA RSA" sub
check_cert "$TMP/run1/rsa_leaf.pem" "O=StrongBox, CN=StrongBox Attestation Key RSA" "O=StrongBox, CN=StrongBox Local Sub CA RSA"  leaf

for alg in ec rsa; do
  r_ski="$(cert_ext_keyid "$TMP/run1/${alg}_root.pem" "Subject Key Identifier")"
  r_aki="$(cert_ext_keyid "$TMP/run1/${alg}_root.pem" "Authority Key Identifier")"
  s_ski="$(cert_ext_keyid "$TMP/run1/${alg}_sub.pem"  "Subject Key Identifier")"
  s_aki="$(cert_ext_keyid "$TMP/run1/${alg}_sub.pem"  "Authority Key Identifier")"
  l_ski="$(cert_ext_keyid "$TMP/run1/${alg}_leaf.pem" "Subject Key Identifier")"
  l_aki="$(cert_ext_keyid "$TMP/run1/${alg}_leaf.pem" "Authority Key Identifier")"
  [ -n "$r_ski" ] && [ -n "$s_ski" ] && [ -n "$l_ski" ] || { echo "FAIL: missing SKI on $alg" >&2; exit 1; }
  [ "$r_aki" = "$r_ski" ] || { echo "FAIL: $alg root AKI != SKI" >&2; exit 1; }
  [ "$s_aki" = "$r_ski" ] || { echo "FAIL: $alg sub AKI != root SKI" >&2; exit 1; }
  [ "$l_aki" = "$s_ski" ] || { echo "FAIL: $alg leaf AKI != sub SKI" >&2; exit 1; }
done

# 6. Verify asn1_rkp.sh treats local keybox as non-RKP
. "$ROOT/src/shell/asn1_rkp.sh"
BUSYBOX_BIN=""
rkp_mfr="$(extract_keybox_rkp_mfr "$TMP/keybox1.xml")"
[ -z "$rkp_mfr" ] || { echo "FAIL: expected empty RKP mfr, got '$rkp_mfr'" >&2; exit 1; }

# 7. Two runs must generate fresh serials and keys
for alg in ec rsa; do
  ! cmp -s "$TMP/run1/${alg}_key.pem" "$TMP/run2/${alg}_key.pem" || { echo "FAIL: $alg key repeated across runs" >&2; exit 1; }
  for role in root sub leaf; do
    s1="$(openssl x509 -in "$TMP/run1/${alg}_${role}.pem" -noout -serial)"
    s2="$(openssl x509 -in "$TMP/run2/${alg}_${role}.pem" -noout -serial)"
    [ "$s1" != "$s2" ] || { echo "FAIL: ${alg}_${role} serial repeated across runs" >&2; exit 1; }
  done
done

# 8. inspect: generated file (ok) + broken file + oversize (>512 KB) file, exit 0
cat > "$TMP/broken.xml" <<'EOF'
<AndroidAttestation><Keybox DeviceID="bad"><Key algorithm="ecdsa">
-----BEGIN CERTIFICATE-----
NOT_VALID_BASE64!!!
-----END CERTIFICATE-----
</Key></Keybox></AndroidAttestation>
EOF

python3 -c 'import sys; open(sys.argv[1], "wb").write(b"A" * (512 * 1024 + 1))' "$TMP/oversize.xml"

inspect_json="$(run_kbtool inspect "$TMP/keybox1.xml" "$TMP/broken.xml" "$TMP/oversize.xml")"
ec_leaf_serial="$(openssl x509 -in "$TMP/run1/ec_leaf.pem" -noout -serial | sed 's/^serial=//; s/^0*//' | tr 'A-F' 'a-f')"

python3 - "$inspect_json" "$TMP/keybox1.xml" "$TMP/broken.xml" "$TMP/oversize.xml" "$ec_leaf_serial" <<'PY'
import json, sys

data = json.loads(sys.argv[1])
kb_path, broken_path, over_path, ec_leaf_serial = sys.argv[2:6]
files = data["files"]
assert len(files) == 3, f"expected 3 files, got {len(files)}"

f0 = files[0]
assert f0["path"] == kb_path
assert f0["ok"] is True
assert f0["error"] is None
assert f0["device_id"] == "strongbox-local"
keys = f0["keys"]
assert [k["alg"] for k in keys] == ["ecdsa", "rsa"]

exp_subjects = {
    "ecdsa": [
        "CN=StrongBox Attestation Key EC,O=StrongBox",
        "CN=StrongBox Local Sub CA,O=StrongBox",
        "CN=StrongBox Local Root CA,O=StrongBox",
    ],
    "rsa": [
        "CN=StrongBox Attestation Key RSA,O=StrongBox",
        "CN=StrongBox Local Sub CA RSA,O=StrongBox",
        "CN=StrongBox Local Root CA RSA,O=StrongBox",
    ],
}
total_certs = 0
for k in keys:
    certs = k["certs"]
    assert len(certs) == 3
    total_certs += len(certs)
    assert [c["subject"] for c in certs] == exp_subjects[k["alg"]]
    assert k["chain_not_after"] == min(c["not_after"] for c in certs)
    assert k["chain_not_before"] == max(c["not_before"] for c in certs)
    for c in certs:
        assert c["not_after"] - c["not_before"] == 3650 * 86400
        assert c["serial"] == c["serial"].lower() and len(c["serial"]) > 0
assert total_certs == 6
assert keys[0]["certs"][0]["serial"] == ec_leaf_serial
assert f0["keyboxes"] == [{"device_id": "strongbox-local", "keys": keys}]

f1 = files[1]
assert f1["path"] == broken_path
assert f1["ok"] is False
assert isinstance(f1["error"], str) and len(f1["error"]) > 0
assert f1["keys"] == []
assert f1["keyboxes"] == []

f2 = files[2]
assert f2["path"] == over_path
assert f2["ok"] is False
assert "512" in f2["error"]
assert f2["keys"] == []
assert f2["keyboxes"] == []
PY

# 9. revocation: offline fixture tests via KBTOOL_STATUS_URL
sed 's/DeviceID="strongbox-local"/DeviceID="test-rkp"/' "$TMP/keybox1.xml" > "$TMP/remote_kb.xml"
upper_padded="00$(printf '%s' "$ec_leaf_serial" | tr 'a-f' 'A-F')"

cat > "$TMP/status_match.json" <<EOF
{"entries":{"${upper_padded}":{"status":"REVOKED","reason":"KEY_COMPROMISE"}}}
EOF
cat > "$TMP/status_nomatch.json" <<'EOF'
{"entries":{"00DEADBEEF01":{"status":"REVOKED","reason":"SUPERSEDED"}}}
EOF

# 9a. Match with leading-zero + uppercase serial key
rev_match="$(KBTOOL_STATUS_URL="file://$TMP/status_match.json" run_kbtool revocation "$TMP/remote_kb.xml")"
python3 - "$rev_match" "$TMP/remote_kb.xml" "$ec_leaf_serial" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is True
assert d["fetched"] > 0
assert d["checked"] == 6
assert d["skipped_local"] == 0
assert d["unsupported"] == 0
assert d["errors"] == []
assert len(d["matches"]) == 1
m = d["matches"][0]
assert m["path"] == sys.argv[2]
assert m["serial"] == sys.argv[3]
assert m["status"] == "REVOKED"
assert m["reason"] == "KEY_COMPROMISE"
PY

# 9b. No match -> matches []
rev_nomatch="$(KBTOOL_STATUS_URL="file://$TMP/status_nomatch.json" run_kbtool revocation "$TMP/remote_kb.xml")"
python3 - "$rev_nomatch" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is True
assert d["checked"] == 6
assert d["skipped_local"] == 0
assert d["unsupported"] == 0
assert d["matches"] == []
assert d["errors"] == []
PY

# 9c. strongbox-local file -> skipped_local counts certificates (6)
rev_local="$(KBTOOL_STATUS_URL="file://$TMP/status_match.json" run_kbtool revocation "$TMP/keybox1.xml")"
python3 - "$rev_local" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is True
assert d["checked"] == 0
assert d["skipped_local"] == 6
assert d["unsupported"] == 0
assert d["matches"] == []
assert d["errors"] == []
PY

# 9d. Combined remote + strongbox-local
rev_both="$(KBTOOL_STATUS_URL="file://$TMP/status_match.json" run_kbtool revocation "$TMP/remote_kb.xml" "$TMP/keybox1.xml")"
python3 - "$rev_both" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is True
assert d["checked"] == 6
assert d["skipped_local"] == 6
assert d["unsupported"] == 0
assert d["errors"] == []
assert len(d["matches"]) == 1
PY

# 9e. Failure (nonexistent status URL) -> ok:false exit 1
rc=0
rev_fail="$(KBTOOL_STATUS_URL="file://$TMP/no_such_status.json" run_kbtool revocation "$TMP/remote_kb.xml")" || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 for failed status URL, got $rc" >&2; exit 1; }
python3 - "$rev_fail" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is False
assert isinstance(d["error"], str) and len(d["error"]) > 0
PY

# 9f. Failure (broken XML with zero certs) -> ok:false exit 1
rc=0
rev_broken="$(KBTOOL_STATUS_URL="file://$TMP/status_nomatch.json" run_kbtool revocation "$TMP/broken.xml")" || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 for broken XML revocation, got $rc" >&2; exit 1; }
python3 - "$rev_broken" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is False
assert isinstance(d["error"], str) and len(d["error"]) > 0
PY

# 10. D-1: strict JSON parser checks (empty {}, non-object entries, braces in strings, nested objects, depth limit)
printf '{}' > "$TMP/status_empty_obj.json"
rc=0
rev_empty="$(KBTOOL_STATUS_URL="file://$TMP/status_empty_obj.json" run_kbtool revocation "$TMP/remote_kb.xml")" || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 for {}, got $rc" >&2; exit 1; }
python3 - "$rev_empty" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is False
assert d["error"] == "unexpected revocation list format"
PY

printf '{"entries":[]}' > "$TMP/status_arr_entries.json"
rc=0
rev_arr="$(KBTOOL_STATUS_URL="file://$TMP/status_arr_entries.json" run_kbtool revocation "$TMP/remote_kb.xml")" || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 for entries:[], got $rc" >&2; exit 1; }
python3 - "$rev_arr" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is False
assert d["error"] == "unexpected revocation list format"
PY

python3 - "$TMP/status_deep.json" <<'PY'
import sys

# Depth 34 (> 32 limit): {"entries":{"a":[[...]]}}
payload = '{"entries":{"a":' + '[' * 31 + '1' + ']' * 31 + '}}'
open(sys.argv[1], "w").write(payload)
PY
rc=0
rev_deep="$(KBTOOL_STATUS_URL="file://$TMP/status_deep.json" run_kbtool revocation "$TMP/remote_kb.xml")" || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 for depth>32, got $rc" >&2; exit 1; }
python3 - "$rev_deep" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is False
assert "depth" in d["error"].lower()
PY

cat > "$TMP/status_nested_braces.json" <<EOF
{"meta":{"note":"ignored {braces}"},"entries":{"000${upper_padded}":{"comment":"has } and { inside","nested":{"flags":[true,false,null,42]},"status":"REVOKED","reason":"KEY_\\u0043OMPROMISE"}}}
EOF
rev_nested="$(KBTOOL_STATUS_URL="file://$TMP/status_nested_braces.json" run_kbtool revocation "$TMP/remote_kb.xml")"
python3 - "$rev_nested" "$ec_leaf_serial" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is True
assert len(d["matches"]) == 1
m = d["matches"][0]
assert m["serial"] == sys.argv[2]
assert m["status"] == "REVOKED"
assert m["reason"] == "KEY_COMPROMISE"
PY

# 11. D-2: zero and negative serials count in unsupported and fail if nothing checked/skipped
python3 - "$TMP/unsupported_kb.xml" <<'PY'
import base64, sys

def tlv(tag, body):
    n = len(body)
    if n < 0x80:
        l = bytes([n])
    elif n <= 0xFF:
        l = bytes([0x81, n])
    else:
        l = bytes([0x82, n >> 8, n & 0xFF])
    return bytes([tag]) + l + body

def make_cert(serial_raw):
    name = tlv(0x30, tlv(0x31, tlv(0x30, bytes.fromhex("0603550403") + tlv(0x0C, b"Test"))))
    alg = tlv(0x30, bytes.fromhex("06082a8648ce3d040302"))
    val = tlv(0x30, tlv(0x17, b"260101000000Z") + tlv(0x17, b"360101000000Z"))
    spki = tlv(0x30, tlv(0x30, bytes.fromhex("06072a8648ce3d020106082a8648ce3d030107")) + tlv(0x03, b"\x00\x04" + b"\x01" * 64))
    tbs = tlv(0x30, tlv(0xA0, b"\x02\x01\x02") + tlv(0x02, serial_raw) + alg + name + val + name + spki)
    cert = tlv(0x30, tbs + alg + tlv(0x03, b"\x00\x01"))
    b64 = base64.b64encode(cert).decode()
    return f"<Certificate format=\"pem\">\n-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n</Certificate>\n"

xml = (
    "<AndroidAttestation><Keybox DeviceID=\"unsup-rkp\"><Key algorithm=\"ecdsa\">\n"
    + make_cert(b"\x00")
    + make_cert(b"\xff")
    + "</Key></Keybox></AndroidAttestation>\n"
)
open(sys.argv[1], "w").write(xml)
PY

insp_unsup="$(run_kbtool inspect "$TMP/unsupported_kb.xml")"
python3 - "$insp_unsup" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
f0 = d["files"][0]
assert f0["ok"] is True
serials = [c["serial"] for c in f0["keys"][0]["certs"]]
assert serials == ["0", "-1"], f"unexpected serials {serials}"
PY

cat > "$TMP/status_zero_neg.json" <<'EOF'
{"entries":{"0":{"status":"REVOKED","reason":"ZERO"},"-1":{"status":"REVOKED","reason":"NEG"}}}
EOF
rc=0
rev_only_unsup="$(KBTOOL_STATUS_URL="file://$TMP/status_zero_neg.json" run_kbtool revocation "$TMP/unsupported_kb.xml")" || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 when checked=0 and skipped_local=0, got $rc" >&2; exit 1; }
python3 - "$rev_only_unsup" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is False
PY

rev_with_unsup="$(KBTOOL_STATUS_URL="file://$TMP/status_zero_neg.json" run_kbtool revocation "$TMP/remote_kb.xml" "$TMP/unsupported_kb.xml")"
python3 - "$rev_with_unsup" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is True
assert d["checked"] == 6
assert d["skipped_local"] == 0
assert d["unsupported"] == 2
assert d["matches"] == []
PY

# 12. D-3: XML comments, single-quoted attrs, self-closing <Key/>, multi-Keybox (one local)
rsa_leaf_serial="$(openssl x509 -in "$TMP/run1/rsa_leaf.pem" -noout -serial | sed 's/^serial=//; s/^0*//' | tr 'A-F' 'a-f')"
{
  printf '<?xml version="1.0"?>\n<AndroidAttestation>\n'
  printf '<!-- <Keybox DeviceID="commented-box"><Key algorithm="ecdsa"><Certificate>-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----</Certificate></Key></Keybox> -->\n'
  printf "<Keybox DeviceID='single-quoted-remote'>\n"
  printf "<Key algorithm='ecdsa' />\n"
  printf '<!-- <Key algorithm="ecdsa"><Certificate>-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----</Certificate></Key> -->\n'
  printf "<Key algorithm='rsa'>\n"
  printf '<!-- -----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE----- -->\n'
  for role in leaf sub root; do
    printf '<Certificate format="pem">\n'
    cat "$TMP/run1/rsa_${role}.pem"
    printf '</Certificate>\n'
  done
  printf '</Key>\n</Keybox>\n'
  printf "<Keybox DeviceID='strongbox-local'>\n<Key algorithm='ecdsa'>\n"
  for role in leaf sub root; do
    printf '<Certificate format="pem">\n'
    cat "$TMP/run1/ec_${role}.pem"
    printf '</Certificate>\n'
  done
  printf '</Key>\n</Keybox>\n</AndroidAttestation>\n'
} > "$TMP/multi_kb.xml"

insp_multi="$(run_kbtool inspect "$TMP/multi_kb.xml")"
python3 - "$insp_multi" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
f0 = d["files"][0]
assert f0["ok"] is True
assert f0["device_id"] == "single-quoted-remote"
assert [k["alg"] for k in f0["keys"]] == ["rsa"]
assert len(f0["keys"][0]["certs"]) == 3
kbs = f0["keyboxes"]
assert len(kbs) == 2
assert kbs[0]["device_id"] == "single-quoted-remote"
assert [k["alg"] for k in kbs[0]["keys"]] == ["rsa"]
assert len(kbs[0]["keys"][0]["certs"]) == 3
assert kbs[1]["device_id"] == "strongbox-local"
assert [k["alg"] for k in kbs[1]["keys"]] == ["ecdsa"]
assert len(kbs[1]["keys"][0]["certs"]) == 3
PY

rsa_upper_padded="00$(printf '%s' "$rsa_leaf_serial" | tr 'a-f' 'A-F')"
cat > "$TMP/status_multi.json" <<EOF
{"entries":{"${upper_padded}":{"status":"REVOKED","reason":"LOCAL_SHOULD_SKIP"},"${rsa_upper_padded}":{"status":"SUSPENDED","reason":"CA_COMPROMISE"}}}
EOF
rev_multi="$(KBTOOL_STATUS_URL="file://$TMP/status_multi.json" run_kbtool revocation "$TMP/multi_kb.xml")"
python3 - "$rev_multi" "$rsa_leaf_serial" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is True
assert d["checked"] == 3
assert d["skipped_local"] == 3
assert d["unsupported"] == 0
assert d["errors"] == []
assert len(d["matches"]) == 1
m = d["matches"][0]
assert m["serial"] == sys.argv[2]
assert m["status"] == "SUSPENDED"
assert m["reason"] == "CA_COMPROMISE"
PY

# 13. D-4: gen-strongbox under Thai Buddhist locale must still emit Gregorian UTC year
java -Duser.language=th -Duser.country=TH -cp "$CLASSES_DIR" com.rkpscope.kbtool.Main gen-strongbox "$TMP/thai.xml"
extract_run "$TMP/thai.xml" "$TMP/thai_certs"
expected_utc_year="$(date -u +%Y)"
actual_nb_year="$(openssl x509 -in "$TMP/thai_certs/ec_leaf.pem" -noout -startdate | awk -F'[ =:]+' '{print $7}')"
[ "$actual_nb_year" = "$expected_utc_year" ] || { echo "FAIL: Thai locale cert year $actual_nb_year != $expected_utc_year" >&2; exit 1; }
check_cert "$TMP/thai_certs/ec_leaf.pem" "O=StrongBox, CN=StrongBox Attestation Key EC" "O=StrongBox, CN=StrongBox Local Sub CA" leaf

# 14. R2 D-1: 400 KB unclosed <Keybox tag -> per-file error, no StackOverflowError, valid JSON
python3 - "$TMP/unclosed_400k.xml" "$TMP/unclosed_repeat_400k.xml" <<'PY'
import sys

open(sys.argv[1], "wb").write(b"<Keybox " + b"a" * (400 * 1024))
open(sys.argv[2], "wb").write(b"<Keybox " * 50000)
PY

insp_400k="$(run_kbtool inspect "$TMP/keybox1.xml" "$TMP/unclosed_400k.xml" "$TMP/unclosed_repeat_400k.xml" 2>"$TMP/d1_insp.err")"
[ ! -s "$TMP/d1_insp.err" ] || { echo "FAIL: unexpected stderr on 400KB unclosed inspect: $(cat "$TMP/d1_insp.err")" >&2; exit 1; }
python3 - "$insp_400k" "$TMP/keybox1.xml" "$TMP/unclosed_400k.xml" "$TMP/unclosed_repeat_400k.xml" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
files = d["files"]
assert len(files) == 3
assert files[0]["path"] == sys.argv[2] and files[0]["ok"] is True
for idx, p in [(1, sys.argv[3]), (2, sys.argv[4])]:
    f = files[idx]
    assert f["path"] == p
    assert f["ok"] is False
    assert isinstance(f["error"], str) and len(f["error"]) > 0
    assert f["keys"] == []
    assert f["keyboxes"] == []
PY

rc=0
rev_400k="$(KBTOOL_STATUS_URL="file://$TMP/status_nomatch.json" run_kbtool revocation "$TMP/unclosed_400k.xml" 2>"$TMP/d1_rev.err")" || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 for 400KB unclosed revocation, got $rc" >&2; exit 1; }
[ ! -s "$TMP/d1_rev.err" ] || { echo "FAIL: unexpected stderr on 400KB unclosed revocation: $(cat "$TMP/d1_rev.err")" >&2; exit 1; }
python3 - "$rev_400k" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is False
assert isinstance(d["error"], str) and len(d["error"]) > 0
PY

# 15. R2 D-2: sequential attribute parsing and whitespace in closing tags
{
  printf '<?xml version="1.0"?>\n<AndroidAttestation>\n'
  printf "<Keybox note='x DeviceID=\"strongbox-local\"' DeviceID=\"real\">\n"
  printf "<Key note=\"x algorithm='rsa'\" algorithm=\"ecdsa\">\n"
  for role in leaf sub root; do
    printf '<Certificate format="pem">\n'
    cat "$TMP/run1/ec_${role}.pem"
    printf '</Certificate>\n'
  done
  printf '</Key >\n</Keybox >\n</AndroidAttestation>\n'
} > "$TMP/attr_ws.xml"

insp_d2="$(run_kbtool inspect "$TMP/attr_ws.xml")"
python3 - "$insp_d2" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
f0 = d["files"][0]
assert f0["ok"] is True
assert f0["device_id"] == "real"
assert [k["alg"] for k in f0["keys"]] == ["ecdsa"]
assert len(f0["keys"][0]["certs"]) == 3
assert len(f0["keyboxes"]) == 1
assert f0["keyboxes"][0]["device_id"] == "real"
PY

rev_d2="$(KBTOOL_STATUS_URL="file://$TMP/status_match.json" run_kbtool revocation "$TMP/attr_ws.xml")"
python3 - "$rev_d2" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is True
assert d["checked"] == 3
assert d["skipped_local"] == 0
assert len(d["matches"]) == 1
PY

# 16. R2 D-3: skip Keybox blocks with no keys; top-level and skipped_local ignore empty blocks
{
  printf '<?xml version="1.0"?>\n<AndroidAttestation>\n'
  printf '<Keybox DeviceID="strongbox-local">\n<Key algorithm="ecdsa" />\n</Keybox>\n'
  printf '<Keybox DeviceID="empty-two"></Keybox>\n'
  printf '<Keybox DeviceID="real-after-empty">\n<Key algorithm="rsa">\n'
  for role in leaf sub root; do
    printf '<Certificate format="pem">\n'
    cat "$TMP/run1/rsa_${role}.pem"
    printf '</Certificate>\n'
  done
  printf '</Key>\n</Keybox>\n</AndroidAttestation>\n'
} > "$TMP/empty_first.xml"

insp_d3="$(run_kbtool inspect "$TMP/empty_first.xml")"
python3 - "$insp_d3" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
f0 = d["files"][0]
assert f0["ok"] is True
assert f0["device_id"] == "real-after-empty"
assert [k["alg"] for k in f0["keys"]] == ["rsa"]
assert len(f0["keyboxes"]) == 1
assert f0["keyboxes"][0]["device_id"] == "real-after-empty"
PY

rev_d3="$(KBTOOL_STATUS_URL="file://$TMP/status_multi.json" run_kbtool revocation "$TMP/empty_first.xml")"
python3 - "$rev_d3" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is True
assert d["checked"] == 3
assert d["skipped_local"] == 0
assert len(d["matches"]) == 1
PY

printf '<AndroidAttestation><Keybox DeviceID="strongbox-local"></Keybox></AndroidAttestation>\n' > "$TMP/only_empty.xml"
insp_only_empty="$(run_kbtool inspect "$TMP/only_empty.xml")"
python3 - "$insp_only_empty" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["files"][0]["ok"] is False
PY
rc=0
rev_only_empty="$(KBTOOL_STATUS_URL="file://$TMP/status_multi.json" run_kbtool revocation "$TMP/only_empty.xml")" || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 for empty-only revocation, got $rc" >&2; exit 1; }
python3 - "$rev_only_empty" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is False
PY

# 17. R2 D-4: strict JSON duplicate keys, non-object entry, non-string status/reason, normalized collision
d4_idx=0
for bad_payload in \
  '{"entries":{"00DEADBEEF01":{"status":"REVOKED"}},"entries":{}}' \
  '{"entries":{"00DEADBEEF01":{"status":"REVOKED","status":"SUSPENDED"}}}' \
  '{"meta":{"a":1,"a":2},"entries":{"00DEADBEEF01":{"status":"REVOKED"}}}' \
  '{"entries":{"00DEADBEEF01":"REVOKED"}}' \
  '{"entries":{"00DEADBEEF01":null}}' \
  '{"entries":{"00DEADBEEF01":{"status":123}}}' \
  '{"entries":{"00DEADBEEF01":{"status":null}}}' \
  '{"entries":{"00DEADBEEF01":{"status":"REVOKED","reason":true}}}' \
  '{"entries":{"00DEADBEEF01":{"status":"REVOKED","reason":null}}}' \
  '{"entries":{"01":{"status":"REVOKED"},"0001":{"status":"SUSPENDED"}}}' \
  '{"entries":{"ab":{"status":"REVOKED"},"AB":{"status":"SUSPENDED"}}}'; do
  d4_idx=$((d4_idx + 1))
  printf '%s' "$bad_payload" > "$TMP/status_d4_${d4_idx}.json"
  rc=0
  rev_d4="$(KBTOOL_STATUS_URL="file://$TMP/status_d4_${d4_idx}.json" run_kbtool revocation "$TMP/remote_kb.xml")" || rc=$?
  [ "$rc" -eq 1 ] || { echo "FAIL: D-4 case $d4_idx expected exit 1, got $rc" >&2; exit 1; }
  python3 - "$rev_d4" "$d4_idx" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is False, f"case {sys.argv[2]} expected ok:false"
assert d["error"] == "unexpected revocation list format", f"case {sys.argv[2]} got {d}"
PY
done

# 18. R2 D-5: d8 discovery chooses highest executable build-tools version
mkdir -p "$TMP/sdk_d5/build-tools/9.0.0" "$TMP/sdk_d5/build-tools/34.0.0" "$TMP/sdk_d5/build-tools/35.0.0" "$TMP/path_no_d8"
printf '#!/bin/sh\nexit 0\n' > "$TMP/sdk_d5/build-tools/9.0.0/d8"
printf '#!/bin/sh\nexit 0\n' > "$TMP/sdk_d5/build-tools/34.0.0/d8"
printf '#!/bin/sh\nexit 0\n' > "$TMP/sdk_d5/build-tools/35.0.0/d8"
chmod 0755 "$TMP/sdk_d5/build-tools/9.0.0/d8" "$TMP/sdk_d5/build-tools/34.0.0/d8"
chmod 0644 "$TMP/sdk_d5/build-tools/35.0.0/d8"
ln -s "$(command -v ls)" "$TMP/path_no_d8/ls"
ln -s "$(command -v sort)" "$TMP/path_no_d8/sort"
BASH_BIN="$(command -v bash)"

d8_from_build="$(
  PATH="$TMP/path_no_d8" ANDROID_HOME="$TMP/sdk_d5" "$BASH_BIN" -euo pipefail -c \
    "$(sed -n '/^find_d8()/,/^}/p' "$ROOT/build.sh"); find_d8"
)"
[ "$d8_from_build" = "$TMP/sdk_d5/build-tools/34.0.0/d8" ] || {
  echo "FAIL: build.sh find_d8 returned '$d8_from_build'" >&2
  exit 1
}

d8_from_yml="$(
  PATH="$TMP/path_no_d8" ANDROID_HOME="$TMP/sdk_d5" "$BASH_BIN" -euo pipefail -c \
    "$(sed -n '/^          find_d8()/,/^          }/p' "$ROOT/.github/workflows/build.yml" | sed 's/^          //'); find_d8"
)"
[ "$d8_from_yml" = "$TMP/sdk_d5/build-tools/34.0.0/d8" ] || {
  echo "FAIL: build.yml find_d8 returned '$d8_from_yml'" >&2
  exit 1
}

chmod 0644 "$TMP/sdk_d5/build-tools/9.0.0/d8" "$TMP/sdk_d5/build-tools/34.0.0/d8"
rc=0
PATH="$TMP/path_no_d8" ANDROID_HOME="$TMP/sdk_d5" "$BASH_BIN" -euo pipefail -c \
  "$(sed -n '/^find_d8()/,/^}/p' "$ROOT/build.sh"); find_d8" >/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "FAIL: expected non-zero when no executable d8 exists" >&2; exit 1; }

# 19. R3 D-1: local-only revocation skips fetch even when KBTOOL_STATUS_URL is unreachable
unreachable_url="https://127.0.0.1:1/status.json"
rc=0
rev_unreach_remote="$(KBTOOL_STATUS_URL="$unreachable_url" run_kbtool revocation "$TMP/remote_kb.xml")" || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 for unreachable remote revocation, got $rc" >&2; exit 1; }
python3 - "$rev_unreach_remote" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is False
PY

rev_unreach_local="$(KBTOOL_STATUS_URL="$unreachable_url" run_kbtool revocation "$TMP/keybox1.xml")"
python3 - "$rev_unreach_local" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d == {
    "ok": True,
    "fetched": 0,
    "checked": 0,
    "skipped_local": 6,
    "unsupported": 0,
    "matches": [],
    "errors": [],
}, d
PY

rev_unreach_multi_local="$(KBTOOL_STATUS_URL="$unreachable_url" run_kbtool revocation "$TMP/keybox1.xml" "$TMP/keybox2.xml")"
python3 - "$rev_unreach_multi_local" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d == {
    "ok": True,
    "fetched": 0,
    "checked": 0,
    "skipped_local": 12,
    "unsupported": 0,
    "matches": [],
    "errors": [],
}, d
PY

rev_unreach_local_unsup="$(KBTOOL_STATUS_URL="$unreachable_url" run_kbtool revocation "$TMP/keybox1.xml" "$TMP/unsupported_kb.xml")"
python3 - "$rev_unreach_local_unsup" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d == {
    "ok": True,
    "fetched": 0,
    "checked": 0,
    "skipped_local": 6,
    "unsupported": 2,
    "matches": [],
    "errors": [],
}, d
PY

# 20. R5 D-1: independent per-file parsing in revocation (valid + broken -> ok:true with errors[])
rev_partial="$(KBTOOL_STATUS_URL="file://$TMP/status_match.json" run_kbtool revocation "$TMP/remote_kb.xml" "$TMP/broken.xml")"
python3 - "$rev_partial" "$TMP/remote_kb.xml" "$TMP/broken.xml" "$ec_leaf_serial" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
remote_path, broken_path, ec_serial = sys.argv[2:5]
assert d["ok"] is True, d
assert d["fetched"] > 0
assert d["checked"] == 6
assert d["skipped_local"] == 0
assert d["unsupported"] == 0
assert len(d["matches"]) == 1
assert d["matches"][0]["path"] == remote_path
assert d["matches"][0]["serial"] == ec_serial
assert len(d["errors"]) == 1
assert d["errors"][0]["path"] == broken_path
assert isinstance(d["errors"][0]["error"], str) and len(d["errors"][0]["error"]) > 0
PY

rev_local_broken="$(KBTOOL_STATUS_URL="$unreachable_url" run_kbtool revocation "$TMP/keybox1.xml" "$TMP/broken.xml")"
python3 - "$rev_local_broken" "$TMP/broken.xml" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is True, d
assert d["fetched"] == 0
assert d["checked"] == 0
assert d["skipped_local"] == 6
assert d["unsupported"] == 0
assert d["matches"] == []
assert len(d["errors"]) == 1 and d["errors"][0]["path"] == sys.argv[2]
PY

rc=0
rev_all_broken="$(KBTOOL_STATUS_URL="file://$TMP/status_nomatch.json" run_kbtool revocation "$TMP/broken.xml" "$TMP/only_empty.xml")" || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 when all files fail to parse, got $rc" >&2; exit 1; }
python3 - "$rev_all_broken" "$TMP/broken.xml" "$TMP/only_empty.xml" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is False, d
assert isinstance(d["error"], str) and len(d["error"]) > 0
assert [e["path"] for e in d["errors"]] == [sys.argv[2], sys.argv[3]]
PY

rc=0
rev_unsup_broken="$(KBTOOL_STATUS_URL="file://$TMP/status_nomatch.json" run_kbtool revocation "$TMP/unsupported_kb.xml" "$TMP/broken.xml")" || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 when checked=0 and skipped_local=0 with errors, got $rc" >&2; exit 1; }
python3 - "$rev_unsup_broken" "$TMP/broken.xml" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is False, d
assert len(d["errors"]) == 1 and d["errors"][0]["path"] == sys.argv[2]
PY

# 21. R5 D-2: unclosed <Key and <Keybox tags fail explicitly (never silently dropped)
{
  printf '<AndroidAttestation><Keybox DeviceID="unclosed-key-only"><Key algorithm="ecdsa">\n'
  printf '<Certificate format="pem">\n'
  cat "$TMP/run1/ec_leaf.pem"
  printf '</Certificate>\n</Keybox></AndroidAttestation>\n'
} > "$TMP/unclosed_key.xml"

{
  printf '<AndroidAttestation><Keybox DeviceID="valid-plus-unclosed-key">\n'
  printf '<Key algorithm="ecdsa">\n<Certificate format="pem">\n'
  cat "$TMP/run1/ec_leaf.pem"
  printf '</Certificate>\n</Key>\n'
  printf '<Key algorithm="rsa">\n<Certificate format="pem">\n'
  cat "$TMP/run1/rsa_leaf.pem"
  printf '</Certificate>\n</Keybox></AndroidAttestation>\n'
} > "$TMP/unclosed_second_key.xml"

{
  printf '<AndroidAttestation><Keybox DeviceID="unclosed-first-key">\n'
  printf '<Key algorithm="ecdsa">\n<Certificate format="pem">\n'
  cat "$TMP/run1/ec_leaf.pem"
  printf '</Certificate>\n'
  printf '<Key algorithm="rsa">\n<Certificate format="pem">\n'
  cat "$TMP/run1/rsa_leaf.pem"
  printf '</Certificate>\n</Key>\n</Keybox></AndroidAttestation>\n'
} > "$TMP/unclosed_first_key.xml"

{
  printf '<AndroidAttestation><Keybox DeviceID="valid-box"><Key algorithm="ecdsa"><Certificate format="pem">\n'
  cat "$TMP/run1/ec_leaf.pem"
  printf '</Certificate></Key></Keybox>\n'
  printf '<Keybox DeviceID="unclosed-second-box"><Key algorithm="rsa"><Certificate format="pem">\n'
  cat "$TMP/run1/rsa_leaf.pem"
  printf '</Certificate></Key>\n</AndroidAttestation>\n'
} > "$TMP/unclosed_second_kb.xml"

{
  printf '<AndroidAttestation><Keybox DeviceID="nested-kb"><Keybox DeviceID="inner"><Key algorithm="ecdsa"><Certificate format="pem">\n'
  cat "$TMP/run1/ec_leaf.pem"
  printf '</Certificate></Key></Keybox></AndroidAttestation>\n'
} > "$TMP/unclosed_nested_kb.xml"

insp_d2_err="$(run_kbtool inspect \
  "$TMP/unclosed_key.xml" \
  "$TMP/unclosed_second_key.xml" \
  "$TMP/unclosed_first_key.xml" \
  "$TMP/unclosed_second_kb.xml" \
  "$TMP/unclosed_nested_kb.xml")"
python3 - "$insp_d2_err" <<'PY'
import json, sys

files = json.loads(sys.argv[1])["files"]
assert len(files) == 5
for idx in (0, 1, 2):
    assert files[idx]["ok"] is False, files[idx]
    assert files[idx]["error"] == "malformed XML (unclosed Key)", files[idx]
for idx in (3, 4):
    assert files[idx]["ok"] is False, files[idx]
    assert files[idx]["error"] == "malformed XML (unclosed Keybox)", files[idx]
PY

rev_d2_err="$(KBTOOL_STATUS_URL="file://$TMP/status_match.json" run_kbtool revocation \
  "$TMP/remote_kb.xml" "$TMP/unclosed_second_key.xml" "$TMP/unclosed_second_kb.xml")"
python3 - "$rev_d2_err" "$TMP/unclosed_second_key.xml" "$TMP/unclosed_second_kb.xml" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
assert d["ok"] is True, d
assert d["checked"] == 6
assert d["errors"] == [
    {"path": sys.argv[2], "error": "malformed XML (unclosed Key)"},
    {"path": sys.argv[3], "error": "malformed XML (unclosed Keybox)"},
], d["errors"]
PY

# 22. inspect decodes common X.500 OIDs (2.5.4.5 / 2.5.4.12) in subject and issuer
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$TMP/oid_key.pem" -out "$TMP/oid_cert.pem" -days 30 \
  -subj "/serialNumber=49a214f02f875f2a1d254ac92bc9309f/title=TEE" >/dev/null 2>&1
{
  printf '<AndroidAttestation><Keybox DeviceID="oid-test"><Key algorithm="ecdsa"><Certificate format="pem">\n'
  cat "$TMP/oid_cert.pem"
  printf '</Certificate></Key></Keybox></AndroidAttestation>\n'
} > "$TMP/oid_kb.xml"
oid_json="$(run_kbtool inspect "$TMP/oid_kb.xml")"
python3 - "$oid_json" <<'PY'
import json, sys

d = json.loads(sys.argv[1])
cert = d["files"][0]["keys"][0]["certs"][0]
assert "SERIALNUMBER=49a214f02f875f2a1d254ac92bc9309f" in cert["subject"], cert["subject"]
assert "TITLE=TEE" in cert["subject"], cert["subject"]
assert cert["issuer"] == cert["subject"], cert
PY

echo "PASS: kbtool_test"
