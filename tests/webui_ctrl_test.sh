#!/usr/bin/env bash
# webui_ctrl.sh: settings, package lists, StrongBox files, revocation cache and
# the rkpvb kernel feature.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

CERT=MFYwT6ADAgECAgIBqzAAMA8xDTALBgNVBAMMBFRlc3QwHhcNMjYwMTAxMDAwMDAwWhcNMzYwMTAxMDAwMDAwWjAPMQ0wCwYDVQQDDARUZXN0MAAwAAMBAA==
STATE="$TMP/state"
OMK="$TMP/omk"
K="$TMP/kernel"
SB="$OMK/keybox_strongbox.xml"
BAK="$STATE/keybox_strongbox.xml.bak"
mkdir -p "$TMP/mod/lkm" "$STATE" "$OMK" "$TMP/omk_mod" "$K"
cp "$ROOT"/src/shell/{asn1_rkp,webui_ctrl}.sh "$ROOT/src/config/detectors.list" "$TMP/mod/"
cp "$ROOT/module.prop.in" "$TMP/mod/module.prop"

fake chown <<<'[ ! -f "$T/fail_chown" ]'
fake chcon <<<'[ ! -f "$T/fail_chcon" ]'
fake stat <<'SH'
case "$2" in
  %C) echo u:object_r:keystore_data_file:s0 ;;
  %u) awk -v p="${3##*/}" '$1 == p { print $2; ok = 1 } END { exit !ok }' "$T/uids" ;;
  '%a %u:%g') echo "$(PATH="$REAL_PATH" stat -c %a "$3") 1017:1017" ;;
  *) PATH="$REAL_PATH"; exec stat "$@" ;;
esac
SH
fake am <<<'[ "$2" != com.fails ]'
fake pm <<'SH'
[ "$4" != -U ] || [ -f "$T/pm_uids" ] || exit 1
uid=${4:+ uid:10200}
case "$3" in
  -s) printf 'package:com.system%s\r\n' "$uid" ;;
  -3) printf 'package:com.user%s\r\n' "$uid" ;;
esac
SH
fake kbtool <<'SH'
. "$T/gate.sh"
cmd=$1
shift
case "$cmd" in
  gen-strongbox)
    echo partial > "$1.part"
    gate kbtool gen || exit 1
    rm "$1.part"
    cat "$T/generated.xml" > "$1"
    ;;
  inspect) exec "$RKP_RKPCTL" inspect "$@" ;;
  revocation)
    [ ! -f "$T/during" ] || . "$T/during"
    exec "$RKP_RKPCTL" revocation "list=$T/list.json" "$@"
    ;;
esac
SH
# Stands in for Hot Apply: needs the lock to be free, fails on request
cat > "$TMP/mod/post-fs-data.sh" <<'SH'
STATE_DIR="$RKP_STATE_DIR"
. "$RKP_MODDIR/asn1_rkp.sh"
BUSYBOX_BIN=""
rkp_lock_acquire 0 || { echo "lock still held" >&2; exit 9; }
[ ! -f "$T/concurrent" ] || cat "$T/concurrent" > "$STATE_DIR/user.conf"
[ ! -f "$T/fail_apply" ] || { echo "Failed: test" >&2; exit 7; }
SH
chmod +x "$TMP/mod/post-fs-data.sh"

ctrl() {
  ${RUN:-} env PATH="$TMP/bin:$PATH" RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$STATE" \
    RKP_OMK_DIR="$OMK" RKP_OMK_MOD_DIR="$TMP/omk_mod" RKP_KBTOOL_CMD="$TMP/bin/kbtool" \
    RKP_RKPVB_PROC_DIR="$K" RKP_RKPVB_TARGETS="$K/targets" RKP_RKPVB_ENABLE="$K/enable" \
    RKP_RKPVB_STATUS="$K/status" RKP_RKPVB_CONFIG_GZ="$K/config.gz" RKP_RKPVB_MODULES="$K/modules" \
    RKP_RKPVB_SYS_MODULE="$K/none" RKP_RKPVB_BOOT_ID="$K/boot_id" RKP_RKPVB_UNAME_R=6.12.92-android16-6-g1 \
    RKP_RKPVB_INSMOD="$TMP/bin/insmod" RKP_RKPVB_RMMOD="$TMP/bin/rmmod" \
    RKP_RKPVB_PACKAGES_LIST="$K/packages.list" \
    "${SH:-sh}" "$TMP/mod/webui_ctrl.sh" "$@"
}
section() { ctrl snapshot | awk -v h="===$1===" '$0 == h { on = 1; next } /^===/ { on = 0 } on'; }
ok() { run ctrl "$@"; [ "$rc" -eq 0 ] || fail "$*: exit $rc: $out"; }
refused() { local want="$1"; shift; run ctrl "$@"; same "$*: exit" "$rc" "$want"; }
conf() { grep -v '^#' "$STATE/user.conf" 2>/dev/null | cut -d= -f2 | tr -d '\n'; }
no_leftovers() {
  [ -z "$(find "$STATE" "$OMK" -name '*.tmp.*' -o -name '*.part' -o -name '.user.conf.*' -o -name '.hotapply.*')" ] ||
    fail "$1 left temporary files"
}

# 1. Settings: sync_omk, spoof_vendor, debug
ok patch-conf debug=1
same "patch-conf" "$(conf)" 101
ok patch-conf sync_omk=0 spoof_vendor=1
same "patch-conf keeps the rest" "$(conf)" 011
for bad in "patch-conf" "patch-conf foo=1" "patch-conf debug=2" "set-conf 1 0" "set-conf 1 0 9"; do
  refused 2 $bad
done
same "bad settings" "$(conf)" 011
ok set-conf 1 0 0
same "set-conf" "$(conf)" 100
: > "$TMP/fail_apply"
for change in "patch-conf debug=1" "set-conf 0 1 1" reset-conf; do
  refused 7 $change
  same "failed $change" "$(conf)" 100
  [[ "$out" == "Settings were not changed: Failed: test"* ]] || fail "failed $change says: $out"
done
rm "$STATE/user.conf"
refused 7 patch-conf debug=1
[ ! -e "$STATE/user.conf" ] || fail "a failed first patch-conf left user.conf"
echo sync_omk=1 > "$STATE/user.conf"
echo sync_omk=0 > "$TMP/concurrent"
refused 7 patch-conf debug=1
same "failed patch-conf keeps a concurrent edit" "$(conf)" 0
rm "$TMP/fail_apply" "$TMP/concurrent"
term_at cp '*/.user.conf.prev.*' ctrl patch-conf debug=1
same "TERM in patch-conf: exit" "$rc" 143
same "TERM in patch-conf" "$(conf)" 0
ok reset-conf
[ ! -e "$STATE/user.conf" ] || fail "reset-conf kept user.conf"
no_leftovers "settings"

# 2. Package lists: command, exit status, then full | stealth | keep | green
while IFS='|' read -r args want full stealth keep green; do
  printf 'com.a\n# note\ncom.b\n' > "$STATE/user_full.list"
  printf 'com.d' > "$STATE/user_stealth.list"
  rm -f "$STATE/user_keep.list"
  printf 'com.g der\ncom.h\n' > "$STATE/user_green.list"
  refused "$want" $args
  for list in full stealth keep green; do
    same "$args: $list" "$(tr '\n' ',' 2>/dev/null < "$STATE/user_$list.list" || true)" "${!list}"
  done
done 2>/dev/null <<'CASES'
set-app com.b default|0|com.a,# note,|com.d,||com.g der,com.h,
set-app com.b keep|0|com.a,# note,|com.d,|com.b,|com.g der,com.h,
set-app com.google.android.gms.unstable full|3|com.a,# note,com.b,|com.d||com.g der,com.h,
set-app com.a;x full|2|com.a,# note,com.b,|com.d||com.g der,com.h,
set-apps stealth com.a com.b com.a|0|# note,|com.d,com.a,com.b,||com.g der,com.h,
set-apps full com.google.android.gms.unstable|0|com.a,# note,com.b,|com.d||com.g der,com.h,
set-apps full com.c ../bad|2|com.a,# note,com.b,|com.d||com.g der,com.h,
green-set com.g octet|0|com.a,# note,com.b,|com.d||com.h,com.g,
green-set com.h der|0|com.a,# note,com.b,|com.d||com.g der,com.h der,
green-set com.g 0|0|com.a,# note,com.b,|com.d||com.h,
CASES
printf 'com.x\r\n\ncom.y\n' | ctrl set-apps keep
same "set-apps from stdin" "$(tr '\n' , < "$STATE/user_keep.list")" com.x,com.y,
rm "$STATE"/user_*.list
same "list-pkgs without -U" "$(ctrl list-pkgs)" $'com.system\t1\t\ncom.user\t0\t'
: > "$TMP/pm_uids"
same "list-pkgs" "$(ctrl list-pkgs)" $'com.system\t1\t10200\ncom.user\t0\t10200'
ok restart-apps com.a com.android.systemui com.google.android.gms com.midori.supermanager com.fails
same "restart-apps" "$out" $'stopped=1 skipped=3\nfailed=com.fails'

# 3. OMK scope and keybox state in the snapshot
echo 'scoop = ["com.a", "com.b"]
[filter]
deny_packages = ["com.b"]' > "$OMK/injector.toml"
runtime() { printf 'active=1\nprovider=%s\nrkp_mfr=\nkeybox_path=%s\n' "$1" "$OMK/keybox.xml" > "$STATE/runtime.state"; }
keybox() {
  cat <<XML
<AndroidAttestation><NumberOfKeyboxes>1</NumberOfKeyboxes><Keybox DeviceID="$1">
<Key algorithm="ecdsa"><PrivateKey>-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----</PrivateKey><Certificate>-----BEGIN CERTIFICATE-----
$CERT
-----END CERTIFICATE-----</Certificate></Key></Keybox></AndroidAttestation>
XML
}
runtime omk
keybox oem > "$OMK/keybox.xml"
[[ "$(section SCOPE)" == *$'deny=com.b\nscope_mode=list\nscope=com.a' ]] || fail "snapshot scope: $(section SCOPE)"
same "snapshot keybox" "$(section KEYBOX)" $'rkp_status=non_rkp\nlive_rkp_mfr='

# 4. Generating, removing and restoring never lose the user's own keybox
python3 - "$CERT" > "$TMP/generated.xml" <<'PY'
import sys
key = "\n".join(["-----BEGIN %s-----\nAAAA\n-----END %s-----"] + ["-----BEGIN CERTIFICATE-----\n" + sys.argv[1] + "\n-----END CERTIFICATE-----"] * 3)
print("<AndroidAttestation><NumberOfKeyboxes>1</NumberOfKeyboxes>\n<Keybox DeviceID=\"strongbox-local\">")
for alg, kind in ("ecdsa", "EC PRIVATE KEY"), ("rsa", "RSA PRIVATE KEY"):
    print('<Key algorithm="%s">\n%s\n</Key>' % (alg, key % (kind, kind)))
print("</Keybox></AndroidAttestation>")
PY
# put <file> <kind>: none, local, invalid, badcert, or the id of a user's keybox
put() {
  case "$2" in
    none) rm -f "$1" ;;
    local) cp "$TMP/generated.xml" "$1" ;;
    invalid) echo '<Keybox DeviceID="invalid"/>' > "$1" ;;
    badcert) CERT=AAAA keybox badcert > "$1" ;;
    *) keybox "$2" > "$1" ;;
  esac
}
# is <label> <file> <kind>: byte for byte
is() {
  put "$TMP/want" "$3"
  if [ "$3" = none ]; then [ ! -e "$2" ]; else cmp -s "$2" "$TMP/want"; fi || fail "$1: ${2##*/} is not '$3'"
}
# sb_case <command> <active before> <backup before> <exit> <active after> <backup after>
sb_case() {
  put "$SB" "$2"
  put "$BAK" "$3"
  run ctrl "$1"
  name="$1 with $2, backup $3$(sed 's/^/, failing /' "$TMP/fail")"
  same "$name: exit" "$rc" "$4"
  is "$name" "$SB" "$5"
  is "$name" "$BAK" "$6"
  [ ! -e "$BAK" ] || [ "$3" = "$6" ] || same "$name: backup mode" "$(stat -c %a "$BAK")" 600
}
sb_case sb-generate none none 0 local none
sb_case sb-generate mine none 0 local mine
sb_case sb-generate mine old 0 local mine
sb_case sb-generate local old 0 local old
sb_case sb-generate invalid old 0 local old
sb_case sb-remove mine old 0 none mine
sb_case sb-remove local old 0 none old
sb_case sb-remove local none 0 none none
sb_case sb-remove invalid old 0 none old
sb_case sb-restore mine old 0 old mine
sb_case sb-restore local old 0 old old
sb_case sb-restore invalid old 0 old old
sb_case sb-restore mine none 1 mine none
sb_case sb-restore mine invalid 1 mine invalid
sb_case sb-restore mine badcert 1 mine badcert
for tool in chown chcon; do
  : > "$TMP/fail_$tool"
  sb_case sb-generate mine old 1 mine old
  sb_case sb-restore mine old 1 mine old
  rm "$TMP/fail_$tool"
done
cp "$TMP/generated.xml" "$TMP/generated.good"
echo '<bad/>' > "$TMP/generated.xml"
sb_case sb-generate mine old 1 mine old
mv "$TMP/generated.good" "$TMP/generated.xml"
for fault in "kbtool gen" "mv */keybox_strongbox.xml" "mv */keybox_strongbox.xml.bak"; do
  clear_faults
  fail_at ${fault% *} "${fault#* }"
  sb_case sb-generate mine old 1 mine "$([ "$fault" = "mv */keybox_strongbox.xml" ] && echo mine || echo old)"
  [ "$fault" = "kbtool gen" ] || sb_case sb-restore mine old 1 mine old
  no_leftovers "failing $fault"
done
# Both the swap and its undo fail: the message says where the old file is
clear_faults
: > "$TMP/sticky"
fail_at mv '*/keybox_strongbox.xml.bak'
sb_case sb-restore mine old 1 old old
saved="$(sed -n 's/.*is saved at //p' <<<"$out")"
is "failed swap" "$saved" mine
rm -f "$saved"
clear_faults
for SH in "${SHELLS[@]}"; do
  keybox mine > "$SB"
  term_at kbtool gen ctrl sb-generate
  same "$SH: TERM while generating: exit" "$rc" 143
  is "$SH: TERM while generating" "$SB" mine
  no_leftovers "$SH: TERM while generating"
done
unset SH

# 5. None of this happens when OMK is not the active provider
refuse_strongbox() {
  [[ "$(section STRONGBOX)" == "omk=0"$'\n'"omk_reason=$1"* ]] || fail "gating $1: $(section STRONGBOX)"
  for cmd in sb-generate sb-remove sb-restore; do sb_case "$cmd" mine old 1 mine old; done
}
runtime tricky_store
refuse_strongbox provider
runtime omk
touch "$TMP/omk_mod/disable"
refuse_strongbox module
rm "$TMP/omk_mod/disable"

# 6. A revocation result is kept only for the files it was made for
echo '{"entries":{"01ab":{"status":"REVOKED"}}}' > "$TMP/list.json"
cached() { ctrl keybox-info | python3 -c 'import json, sys; print((json.load(sys.stdin)["revocation"] or {}).get("checked"))'; }
ok revocation-check
same "revocation cache" "$(cached)" 2
echo >> "$SB"
same "revocation cache after an edit" "$(cached)" None
rm "$STATE/revocation.last"
for during in 'echo >> "$T/omk/keybox.xml"' 'rm -f "$T/omk/keybox_strongbox.xml"' 'cat "$T/generated.xml" > "$T/omk/keybox_strongbox.xml"'; do
  echo "$during" > "$TMP/during"
  refused 1 revocation-check
  [[ "$out" == *"keybox changed during the check"* && ! -e "$STATE/revocation.last" ]] || fail "$during: $out"
done
rm "$TMP/during"
echo '{}' > "$TMP/list.json"
refused 1 revocation-check
[ ! -e "$STATE/revocation.last" ] || fail "failed revocation-check was cached"

# 7. rkpvb targets
targets() { cat "$K/targets"; }
echo old > "$K/targets"
echo 0 > "$K/enable"
printf 'com.duck\ncom.chunqiu der\n' > "$STATE/user_green.list"
: > "$TMP/uids"
ok rkpvb-sync
same "rkpvb-sync without uids keeps the targets" "$(targets)" old
printf 'com.duck 10101\ncom.chunqiu 10102\ncom.other 10103\n' > "$TMP/uids"
ok rkpvb-sync
same "rkpvb-sync from data dirs" "$(targets)" $'10101 com.duck\n10102 com.chunqiu der'
same "rkpvb-sync enables" "$(cat "$K/enable")" 1
printf 'com.duck 10201 0 /x\ncom.other 10203 0 /x\n' > "$K/packages.list"
ok rkpvb-sync
same "rkpvb-sync from packages.list" "$(targets)" "10201 com.duck"
ok green-set com.other der
same "green-set syncs" "$(targets)" $'10201 com.duck\n10203 com.other der'
for i in {1..40}; do echo "com.n$i" >> "$STATE/user_green.list"; echo "com.n$i $((11000 + i))" >> "$K/packages.list"; done
ok rkpvb-sync
same "rkpvb-sync limit" "$(targets | wc -l)" 32
echo com.duck > "$STATE/user_green.list"
ok green-set com.duck 0
same "green-set without apps turns it off" "$(cat "$K/enable"; targets)" 0
[ -f "$STATE/user_green.list" ] || fail "an empty green list would bring back the defaults"
echo com.duck > "$STATE/user_green.list"
rm "$K/targets"
ok rkpvb-sync
[ ! -e "$K/targets" ] || fail "rkpvb-sync created the kernel node"

# 8. rkpvb-diag: config, loaded, status file -> source, interface
echo 1 > "$K/targets"
while read -r config loaded status source interface; do
  rm -rf "$K/config.gz" "$K/modules" "$K/status"
  [ "$config" = - ] || echo "CONFIG_RKPVB=$config" | gzip > "$K/config.gz"
  case "$loaded" in yes) echo 'rkpvb 1 0 - Live 0x0' ;; no) echo 'ext4 1 0 - Live 0x0' ;; esac > "$K/modules"
  [ "$loaded" != - ] || rm "$K/modules"
  case "$status" in ok) printf 'enabled 1\ntargets 5\n' > "$K/status" ;; bad) echo junk > "$K/status" ;; esac
  got="$(ctrl rkpvb-diag | python3 -c 'import json, sys; d = json.load(sys.stdin); print(d["source"], d["interface"])')"
  same "rkpvb-diag $config $loaded $status" "$got" "$source $interface"
done <<'CASES'
y no ok builtin available
- no ok builtin available
- - ok unknown available
y yes ok unknown available
m yes bad lkm_loaded invalid
CASES

# 9. Loading the kernel module, and not again after a boot that hung
fake insmod <<'SH'
echo "${1##*/}" > "$T/inserted"
echo 'enabled 1' > "$T/kernel/status"
SH
fake rmmod <<<'exit 1'
: > "$TMP/mod/lkm/rkpvb-android16-6.12.ko"
echo 'rkpvb 1 0 - Live 0x0' > "$K/modules"
rm -f "$K/status" "$K/config.gz"
echo first-boot > "$K/boot_id"
ok rkpvb-load-lkm
same "load" "$out $(cat "$TMP/inserted")" "loaded rkpvb-android16-6.12.ko rkpvb-android16-6.12.ko"
[ -f "$STATE/rkpvb_lkm_autoload" ] || fail "load did not enable autoload"
mv "$K/boot_id" "$K/no_boot_id"
run ctrl rkpvb-unload-lkm
same "unload without a boot id" "$rc $(ls "$STATE/rkpvb_lkm_autoload")" "1 $STATE/rkpvb_lkm_autoload"
mv "$K/no_boot_id" "$K/boot_id"
mv "$K/enable" "$K/enable.bak"
mkdir "$K/enable"
run ctrl rkpvb-unload-lkm
same "unload that cannot turn it off" "$rc $(find "$STATE" -name .rkpvb_lkm_stopped)" "1 "
rmdir "$K/enable"
mv "$K/enable.bak" "$K/enable"
ok rkpvb-unload-lkm
same "unload" "$out $(cat "$K/enable")" "disabled_until_reboot 0"
[ ! -f "$STATE/rkpvb_lkm_autoload" ] || fail "unload kept autoload"
ok patch-conf debug=1
ok green-set com.other octet
same "settings after unload" "$(cat "$K/enable"; targets)" 0
ok rkpvb-load-lkm
same "enabled again" "$(cat "$K/enable")" 1
ok rkpvb-unload-lkm
echo next-boot > "$K/boot_id"
ok rkpvb-sync
same "loaded by hand after a reboot" "$(cat "$K/enable")" 1
echo new-boot > "$K/boot_id"
for previous in none old-boot; do
  rm -f "$K/status" "$TMP/inserted"
  echo 1 > "$STATE/rkpvb_lkm_autoload"
  [ "$previous" = none ] || echo "$previous" > "$STATE/.rkpvb_lkm_booting"
  ok rkpvb-boot
  if [ "$previous" = none ]; then
    [ -f "$TMP/inserted" ] || fail "boot did not load the module"
  else
    [ -f "$STATE/rkpvb_lkm_safe" ] && [ ! -f "$TMP/inserted" ] || fail "no safe mode after a hung boot"
  fi
done

# 10. Without rkpctl, lists must not look empty and keyboxes must not be judged
for cmd in snapshot list-pkgs sb-generate sb-remove sb-restore; do
  RKP_RKPCTL="$TMP/none" refused 1 "$cmd"
  same "$cmd without rkpctl" "$out" "could not run $TMP/none"
done

echo "PASS: webui_ctrl_test"
