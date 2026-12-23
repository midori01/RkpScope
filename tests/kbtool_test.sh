#!/usr/bin/env bash
# kbtool.jar on a desktop JVM: key generation, the status list download, and
# their use through webui_ctrl.sh.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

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

# 1. A failed run leaves nothing behind
run run_kbtool gen-strongbox "$TMP/missing/out.xml"
same "unwritable output: exit" "$rc" 1
run run_kbtool gen-strongbox "$TMP/one.xml"
same "gen-strongbox" "$rc:$out" 0:
[ -z "$(find "$TMP" -name '*.part')" ] || fail "partial file left behind"
"$RKPCTL" keybox-wellformed "$TMP/one.xml" || fail "generated keybox is not well-formed"
"$RKPCTL" keybox-local "$TMP/one.xml" || fail "generated keybox is not recognized"

# 2. The chains verify, match their keys, and carry the right names and usage
# split <xml> <dir>: writes ecdsa_1.pem (leaf) to ecdsa_3.pem (root), ecdsa_key.pem and the same for rsa
split() {
  mkdir "$2"
  awk -v dir="$2" '
    /<Key algorithm=/ { split($0, q, "\""); alg = q[2]; n = 0 }
    /^-----BEGIN/ { out = dir "/" alg "_" (/CERTIFICATE/ ? ++n : "key") ".pem" }
    out { print > out }
    /^-----END/ { close(out); out = "" }
  ' "$1"
}
split "$TMP/one.xml" "$TMP/one"
cert() { openssl x509 -in "$1" -noout "${@:2}"; }
for alg in ecdsa rsa; do
  c="$TMP/one/$alg"
  openssl verify -CAfile "${c}_3.pem" -untrusted "${c}_2.pem" "${c}_1.pem" >/dev/null || fail "$alg chain"
  same "$alg key" "$(openssl pkey -in "${c}_key.pem" -pubout 2>/dev/null)" "$(cert "${c}_1.pem" -pubkey)"
  for spec in "1|pathlen:0" "2|pathlen:1" "3|CA:TRUE"; do
    text="$(cert "${c}_${spec%%|*}.pem" -text)"
    for want in "${spec#*|}" "Certificate Sign" "Subject Key Identifier" "Authority Key Identifier"; do
      [[ "$text" == *"$want"* ]] || fail "$alg certificate ${spec%%|*}: no $want"
    done
  done
done
run_kbtool inspect "$TMP/one.xml" | python3 -c '
import json, sys
kb = json.load(sys.stdin)["files"][0]
assert kb["device_id"] == "strongbox-local", kb
assert [k["alg"] for k in kb["keys"]] == ["ecdsa", "rsa"], kb
for key, alg, suffix in zip(kb["keys"], ("ecdsa", "rsa"), ("", " RSA")):
    assert [c["subject"] for c in key["certs"]] == [
        "CN=StrongBox Attestation Key " + alg.replace("ecdsa", "EC").replace("rsa", "RSA") + ",O=StrongBox",
        f"CN=StrongBox Local Sub CA{suffix},O=StrongBox",
        f"CN=StrongBox Local Root CA{suffix},O=StrongBox",
    ], key
    assert all(c["not_after"] - c["not_before"] == 3650 * 86400 for c in key["certs"]), key
' || fail "inspect of the generated keybox"

# 3. Every run makes new keys, and dates do not depend on the locale
java -Duser.language=th -Duser.country=TH -cp "$CLASSES_DIR" com.rkpscope.kbtool.Main gen-strongbox "$TMP/two.xml"
split "$TMP/two.xml" "$TMP/two"
[[ "$(cert "$TMP/two/ecdsa_1.pem" -startdate)" == *" $(date -u +%Y) GMT" ]] || fail "Thai locale changed the year"
for alg in ecdsa rsa; do
  ! cmp -s "$TMP/one/${alg}_key.pem" "$TMP/two/${alg}_key.pem" || fail "$alg key repeated"
  for i in 1 2 3; do
    [ "$(cert "$TMP/one/${alg}_$i.pem" -serial)" != "$(cert "$TMP/two/${alg}_$i.pem" -serial)" ] || fail "$alg serial $i repeated"
  done
done

# 4. Revocation downloads the list only when a certificate needs it
sed 's/strongbox-local/remote/' "$TMP/one.xml" > "$TMP/remote.xml"
serial="$(cert "$TMP/one/ecdsa_1.pem" -serial | cut -d= -f2)"
echo "{\"entries\":{\"$serial\":{\"status\":\"REVOKED\",\"reason\":\"KEY_COMPROMISE\"}}}" > "$TMP/list.json"
export KBTOOL_STATUS_URL="file://$TMP/list.json"
run run_kbtool revocation "$TMP/remote.xml" "$TMP/one.xml"
[[ "$rc" = 0 && "$out" == *'"checked":6,"skipped_local":6,'*'"reason":"KEY_COMPROMISE"'* ]] || fail "revocation: $rc $out"
export KBTOOL_STATUS_URL="file://$TMP/none.json"
run run_kbtool revocation "$TMP/remote.xml"
[[ "$rc" = 1 && "$out" == '{"ok":false,"error":"'* ]] || fail "revocation without a list: $rc $out"
run run_kbtool revocation "$TMP/one.xml"
[[ "$rc" = 0 && "$out" == *'"skipped_local":6,'* ]] || fail "revocation of a local keybox: $rc $out"
[ -z "$(find "$TMP" -name '.revocation.list.*')" ] || fail "status list left behind"

echo "PASS: kbtool_test"
