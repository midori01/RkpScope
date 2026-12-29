#!/usr/bin/env bash
# post-fs-data.sh and uninstall.sh against a scratch copy of the device paths.
# A failed or interrupted apply must leave the device exactly as it was.
set -euo pipefail

# The parts are independent and slow, so they run side by side.
if [ $# -eq 0 ]; then
  pids=()
  for part in apply restore signals/{0..2}; do bash "$0" "$part" & pids+=($!); done
  rc=0
  for pid in "${pids[@]}"; do wait "$pid" || rc=1; done
  [ "$rc" -ne 0 ] || echo "PASS: boot_flow_test"
  exit "$rc"
fi
. "$(dirname "$0")/lib.sh"

XIAOMI_CERT=MDgwMaADAgECAgEBMAAwADAAMAAwAKMdMBswGQYKKwYBBAHWeQIBHgQLBAmhA2ZYaWFvbWkwAAMBAA==
PLAIN_CERT=MA4wDAIBAgIBATAMAKEDAgEE
D="$TMP/dev"
STATE="$D/state"
CFG="$D/omk/config.toml"

fake getprop <<'SH'
cat "$T/dev/props/$1" 2>/dev/null
SH
fake resetprop <<'SH'
. "$T/gate.sh"
: > "$T/dev/resetprop.used"
if [ "$1" = --delete ]; then rm -f "$T/dev/props/$2"; exit; fi
[ "$1" != -n ] || shift
gate resetprop "$1" || exit 1
printf '%s\n' "$2" > "$T/dev/props/$1"
SH

mkdir -p "$TMP/mod"
cp "$ROOT/src/shell/asn1_rkp.sh" "$ROOT/src/config/detectors.list" "$TMP/mod/"
echo 'exit 0' > "$TMP/mod/strongbox_off.sh"
for script in post-fs-data.sh uninstall.sh; do
  sed -e "s|/data/adb/rkp_scope|$STATE|g; s|/data/misc/keystore/omk|$D/omk|g" \
      -e "s|/data/adb/|$D/adb/|g; s|/vendor/build.prop|$D/build.prop|g" \
      -e "s|/proc/sys/kernel/random/boot_id|$D/boot_id|g" \
      "$ROOT/src/shell/$script" > "$TMP/mod/$script"
done

keybox() {
  printf '<AndroidAttestation><Keybox><Key algorithm="ecdsa">-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----</Key></Keybox></AndroidAttestation>\n' "$1"
}
props() { for p in "" _for_attestation; do echo "$1" > "$D/props/ro.product.manufacturer$p"; done; }
apply() { ${RUN:-} env PATH="$TMP/bin:$PATH" "${SH:-sh}" "$TMP/mod/post-fs-data.sh" "$@"; }
uninstall() { PATH="$TMP/bin:$PATH" sh "$TMP/mod/uninstall.sh"; }

# setup <stock|nokey|twokeys|noattest|applied|switch|inactive>
setup() {
  clear_faults
  rm -rf "$D"
  mkdir -p "$D/props" "$STATE" "$D/omk" "$D/adb/modules/oh_my_keymint" "$D/adb/tricky_store"
  props Google
  echo Google > "$D/props/ro.product.vendor.manufacturer"
  echo Google > "$D/props/ro.product.system.manufacturer"
  echo ro.product.vendor.manufacturer=Google > "$D/build.prop"
  echo boot-1 > "$D/boot_id"
  cp "$ROOT/module.prop.in" "$TMP/mod/module.prop"
  rm -f "$TMP/mod/status.log"
  printf '[other]\r\nmanufacturer = "Keep"\r\n[device]\r\nmanufacturer = "Google" # c\r\n' > "$CFG"
  chmod 0600 "$CFG"
  keybox "$XIAOMI_CERT" > "$D/omk/keybox.xml"
  case "$1" in
    nokey) printf '[device]\r\nbrand = "google"' > "$CFG" ;;
    twokeys) printf '"manufacturer" = "Other"\r\n' >> "$CFG" ;;
    noattest) rm "$D/props/ro.product.manufacturer_for_attestation" ;;
    applied) apply --hot-apply >/dev/null ;;
    switch)
      setup applied
      mkdir "$D/adb/modules/tricky_store"
      keybox "$XIAOMI_CERT" > "$D/adb/tricky_store/keybox.xml"
      echo spoof_vendor=1 > "$STATE/user.conf"
      ;;
    inactive)
      setup stock
      echo spoof_vendor=1 > "$STATE/user.conf"
      apply --hot-apply >/dev/null
      keybox "$PLAIN_CERT" > "$D/omk/keybox.xml"
      ;;
  esac
  rm -f "$D/resetprop.used"
}

# Everything an apply may change
state() {
  for f in "$D"/props/* "$CFG" "$STATE"/{runtime.state,boot.state,real_omk_mfr}; do
    echo "== ${f##*/} $(stat -c %a "$f" 2>/dev/null)"
    cat "$f" 2>/dev/null || true
  done
}
no_leftovers() {
  [ -z "$(find "$STATE" "$D/omk" "$TMP/mod" -name '*.tmp.*' -o -name '*.rollback.*')" ] || fail "$1 left temporary files"
}
prop() { cat "$D/props/ro.product.$1" 2>/dev/null || echo none; }

part_apply() {
# 1. A normal apply, and undoing it
setup stock
run apply --hot-apply
same "apply exit" "$rc" 0
same "apply prop" "$(prop manufacturer)" Xiaomi
has "$CFG" $'manufacturer = "Xiaomi" # c\r' "apply"
has "$STATE/runtime.state" active=1 "apply"
has "$STATE/real_omk_mfr" Google "apply"
has "$TMP/mod/module.prop" "description=✅ Xiaomi · Oh My Keymint · Protecting GMS and Pixel apps" "apply"
no_leftovers "apply"
keybox "$PLAIN_CERT" > "$D/omk/keybox.xml"
run apply --hot-apply
same "undo exit" "$rc" 0
same "undo prop" "$(prop manufacturer)" Google
has "$CFG" $'manufacturer = "Google" # c\r' "undo"
has "$STATE/runtime.state" active=0 "undo"
has "$TMP/mod/module.prop" "description=💤 Inactive · No RKP manufacturer in the Oh My Keymint keybox" "undo"
[ ! -e "$STATE/real_omk_mfr" ] || fail "undo kept the backup"

# 2. A failing Hot Apply changes nothing and says so
while read -r from tool pattern; do
  name="$from, $tool $pattern"
  setup "$from"
  before="$(state)"
  fail_at "$tool" "$pattern"
  run apply --hot-apply
  same "$name: exit" "$rc" 1
  same "$name: state" "$(state)" "$before"
  no_leftovers "$name"
  [[ "$out" == Failed:* && "$(cat "$TMP/mod/status.log")" == Failed:* ]] || fail "$name: not reported: $out"
done <<'CASES'
stock resetprop *
stock resetprop *for_attestation
stock mv */real_omk_mfr
stock mv */config.toml
stock mv */runtime.state
stock cp *.rollback.*
nokey resetprop *for_attestation
twokeys no fault
noattest mv */runtime.state
switch resetprop *vendor.manufacturer
switch mv */runtime.state
inactive resetprop *vendor.manufacturer
CASES

# Undoing puts the props back first and keeps the backup if OMK cannot be restored
setup inactive
fail_at mv '*/config.toml'
run apply --hot-apply
same "undo without OMK: exit" "$rc" 1
same "undo without OMK: prop" "$(prop manufacturer)" Google
has "$STATE/runtime.state" active=0 "undo without OMK"
has "$STATE/real_omk_mfr" Google "undo without OMK"
setup inactive
fail_at mv '*/runtime.state'
run apply --hot-apply
same "undo without a new state: exit" "$rc" 0
[ ! -e "$STATE/runtime.state" ] || fail "undo kept a stale runtime.state"

# 3. A failing boot goes on with the stock identity
for fault in "resetprop *" "mv */runtime.state" both; do
  setup stock
  config="$(cat "$CFG")"
  echo active=1 > "$STATE/runtime.state"
  [ "$fault" = "mv */runtime.state" ] || fail_at resetprop '*'
  [ "$fault" = "resetprop *" ] || fail_at mv '*/runtime.state'
  run apply
  same "boot, $fault: exit" "$rc" 0
  same "boot, $fault: prop" "$(prop manufacturer)" Google
  same "boot, $fault: config" "$(cat "$CFG")" "$config"
  same "boot, $fault: live value" "$(sed -n 2p "$STATE/boot.state")" Google
  ! grep -qxF active=1 "$STATE/runtime.state" 2>/dev/null || fail "boot, $fault: still marked active"
  no_leftovers "boot, $fault"
done
setup stock
printf '[other]\n' > "$CFG"
run apply
same "boot without [device]: exit" "$rc" 0
same "boot without [device]: prop" "$(prop manufacturer)" Xiaomi
[[ "$(cat "$TMP/mod/status.log")" == "Failed: could not sync OMK"* ]] || fail "boot without [device]: not reported"
has "$TMP/mod/module.prop" "description=❌ Failed · could not sync OMK config.toml to 'Xiaomi'" "boot without [device]"

}

part_signals() {
# 4. TERM before the new state is written rolls back; after that it is kept
for SH in ${SHELLS[$1]:-}; do
  while read -r from tool pattern; do
    name="$SH: TERM, $from, $tool $pattern"
    setup "$from"
    before="$(state)"
    term_at "$tool" "$pattern" apply --hot-apply
    same "$name: exit" "$rc" 143
    same "$name: state" "$(state)" "$before"
    no_leftovers "$name"
  done <<'CASES'
stock resetprop *for_attestation
inactive resetprop *for_attestation
CASES

  setup stock
  config="$(cat "$CFG")"
  term_at cp '*.rollback.*' apply --hot-apply
  same "$SH: TERM during the snapshot: exit" "$rc" 143
  same "$SH: TERM during the snapshot: config" "$(cat "$CFG")" "$config"
  [ ! -e "$D/resetprop.used" ] || fail "$SH: TERM during the snapshot changed props"
  no_leftovers "$SH: TERM during the snapshot"

  setup switch
  term_at mv '*/runtime.state' apply --hot-apply
  same "$SH: TERM at commit: exit" "$rc" 0
  has "$STATE/runtime.state" provider=tricky_store "$SH: TERM at commit"
  same "$SH: TERM at commit: vendor" "$(prop vendor.manufacturer)" Xiaomi
  has "$CFG" $'manufacturer = "Google" # c\r' "$SH: TERM at commit"
  [ ! -e "$STATE/real_omk_mfr" ] || fail "$SH: TERM at commit kept the backup"

  setup inactive
  term_at mv '*/status.log' apply --hot-apply
  same "$SH: TERM after undoing: exit" "$rc" 0
  has "$STATE/runtime.state" active=0 "$SH: TERM after undoing"
  has "$CFG" $'manufacturer = "Google" # c\r' "$SH: TERM after undoing"
  same "$SH: TERM after undoing: prop" "$(prop manufacturer)" Google
  [ ! -e "$STATE/real_omk_mfr" ] || fail "$SH: TERM after undoing kept the backup"

  setup inactive
  term_at mv '*/config.toml' apply --hot-apply
  same "$SH: TERM while undoing: exit" "$rc" 143
  same "$SH: TERM while undoing: prop" "$(prop manufacturer)" Google
  [ ! -e "$STATE/runtime.state" ] || fail "$SH: TERM while undoing kept runtime.state"
done
unset SH

}

part_restore() {
# Updating a running module: the WebUI and scripts at once, the rest after a reboot
setup applied
echo boot-1 > "$STATE/boot.state"
live="$D/adb/modules/rkp_scope"; new="$TMP/new"
for dir in "$live" "$new"; do
  mkdir -p "$dir"/{webroot,zygisk,bin,lib,lkm}
  for f in webroot/{index.html,styles.css,app.js} {asn1_rkp,webui_ctrl,post-fs-data,strongbox_off,action,uninstall}.sh \
    bin/{rkpctl,omk_db_clean} kbtool.jar {detectors,user_green,user_stealth}.list zygisk/arm64-v8a.so lib/libomk_nosb.so module.prop; do
    echo "${dir##*/}" > "$dir/$f"
  done
done
echo rkp_scope > "$live/lkm/dropped.ko"
rmdir "$new/lkm"
contents() { (cd "$live" && find . -type f -exec grep -H . {} + | sort); }
sed "s|/data/adb/rkp_scope|$STATE|g; s|/data/adb/|$D/adb/|g; s|/proc/sys/kernel/random/boot_id|$D/boot_id|g" \
  "$ROOT/src/shell/customize.sh" > "$TMP/customize.sh"
update() {
  env PATH="$TMP/bin:$PATH" ARCH=arm64 BOOTMODE=true MODPATH="$new" KSU_HAS_HOT_INSTALL=true sh -c '
    set_perm() { :; }; set_perm_recursive() { :; }; ui_print() { echo "$*"; }
    . "$1"; echo "hot=${MODULE_HOT_INSTALL_REQUEST:-}"' _ "$TMP/customize.sh" 2>/dev/null
}
before="$(contents)"
printf 'debug=1\ngreen_vbstate=0\n' > "$STATE/user.conf"
echo com.duck > "$STATE/user_green.list"
for fault in 'cp */.update/post-fs-data.sh' 'mv */webui_ctrl.sh' 'mv */rkp_scope/action.sh'; do
  fail_at ${fault% *} "${fault#* }"
  run update
  same "update, $fault: message" "$(tail -n 2 <<<"$out")" $'- Reboot to activate RKP Scope.\nhot='
  same "update, $fault: files" "$(contents)" "$before"
  clear_faults
done
mv "$new/webroot/app.js" "$new/none"
run update
same "update, incomplete: files" "$(contents)" "$before"
mv "$new/none" "$new/webroot/app.js"
same "update: Green RKP stays off" "$(cat "$STATE/user.conf" "$STATE/user_green.list")" debug=1
echo com.duck > "$STATE/user_green.list"
run update
same "update: Green RKP is switched off only once" "$(cat "$STATE/user_green.list")" com.duck
same "update: message" "$(tail -n 2 <<<"$out")" $'- The new WebUI is ready now. Reboot to finish the update.\nhot='
same "update: kept until the reboot" "$(contents | grep -v ':new$')" \
  $'./bin/omk_db_clean:rkp_scope\n./lib/libomk_nosb.so:rkp_scope\n./module.prop:rkp_scope\n./zygisk/arm64-v8a.so:rkp_scope'
same "update: new files" "$(contents | grep -c ':new$')" 14
[ ! -e "$live/.update" ] && [ ! -e "$live/.old" ] || fail "update left temporary files"
cp "$new/zygisk/arm64-v8a.so" "$live/zygisk/"
run update
same "update: same library" "$(tail -n 1 <<<"$out")" hot=true
mkdir "$live/system"
echo old > "$live/webui_ctrl.sh"
run update
same "update: StrongBox disabled" "$(tail -n 1 <<<"$out") $(cat "$live/webui_ctrl.sh")" "hot= new"
echo boot-2 > "$D/boot_id"
echo old > "$live/webui_ctrl.sh"
run update
same "update: module not started in this boot" "$(cat "$live/webui_ctrl.sh")" old

# 5. If even the rollback fails, the original config stays available
setup stock
cp "$CFG" "$TMP/config.orig"
fail_at mv '*/runtime.state'
fail_at cp '*.rkpscope.tmp.*'
run apply --hot-apply
same "failed rollback: exit" "$rc" 1
saved="$(find "$STATE" -name 'config.toml.rollback.*')"
cmp -s "$saved" "$TMP/config.orig" || fail "failed rollback lost the original config"
has "$TMP/mod/status.log" "Failed: OMK rollback failed; original saved at $saved" "failed rollback"

# 6. A staged config with the wrong SELinux context or owner is not installed
fake chcon <<<'exit 1'
fake stat <<'SH'
case "$BAD:$2:$3" in
  owner:%u*.rkpscope.tmp.*) echo 0:0 0 ;;
  context:%C:*.rkpscope.tmp.*) echo u:object_r:app_data_file:s0 ;;
  context:%C:*) echo u:object_r:keystore_data_file:s0 ;;
  *) PATH="$REAL_PATH"; exec stat "$@" ;;
esac
SH
for bad in context owner; do
  setup stock
  before="$(state)"
  BAD="$bad" run apply --hot-apply
  same "wrong $bad: exit" "$rc" 1
  same "wrong $bad: state" "$(state)" "$before"
done
rm "$TMP/bin/chcon" "$TMP/bin/stat"

# 7. Without a working rkpctl nothing is touched
fake no-rkpctl <<<'exit 1'
fake half-rkpctl <<<'[ "$1" = check ]'
fake omk-rkpctl <<<'[ "$1" != omk-mfr ] || exit 1; exec "$REAL_RKPCTL" "$@"'
export REAL_RKPCTL="$RKP_RKPCTL"
for kind in no half omk; do
  for mode in "" --hot-apply; do
    [ "$kind$mode" != omk ] || continue # a boot without OMK is covered in 3
    setup stock
    before="$(state)"
    RKP_RKPCTL="$TMP/bin/$kind-rkpctl" run apply $mode
    same "$kind rkpctl $mode: exit" "$rc" "$([ -z "$mode" ] && echo 0 || echo 1)"
    same "$kind rkpctl $mode: state" "$(state)" "$before"
    [ ! -e "$D/resetprop.used" ] || fail "$kind rkpctl $mode: changed props"
  done
done

# 8. A disabled provider is not used through its leftover keybox
setup stock
touch "$D/adb/modules/oh_my_keymint/disable"
[[ "$(apply --dry-run)" == *"Keystore provider : none"* ]] || fail "disabled OMK still used"

# 9. Turning the sync off and uninstalling restore the original bytes
for from in stock nokey; do
  for undo in sync-off uninstall; do
    setup "$from"
    cp "$CFG" "$TMP/config.orig"
    apply --hot-apply >/dev/null
    ! cmp -s "$CFG" "$TMP/config.orig" || fail "$from: config not synced"
    if [ "$undo" = sync-off ]; then
      echo sync_omk=0 > "$STATE/user.conf"
      apply --hot-apply >/dev/null
      [ ! -e "$STATE/real_omk_mfr" ] || fail "$from: $undo kept the backup"
    else
      mv "$CFG" "$TMP/config.away"
      uninstall
      [ -f "$STATE/real_omk_mfr" ] || fail "$from: uninstall without config lost the backup"
      mv "$TMP/config.away" "$CFG"
      uninstall
      [ ! -e "$STATE" ] || fail "$from: uninstall left its state"
    fi
    cmp -s "$CFG" "$TMP/config.orig" || fail "$from: $undo did not restore the config"
  done
done

setup applied
echo sb > "$STATE/keybox_strongbox.xml.bak"
echo sb | tee "$D/omk/keybox_strongbox.xml" > "$D/omk/keybox_strongbox.xml.bak"
fail_at mv '*/config.toml'
uninstall
same "failed uninstall keeps" "$(ls -A "$STATE" | tr '\n' ' ')" "keybox_strongbox.xml.bak real_omk_mfr "
clear_faults
uninstall
same "uninstall keeps" "$(ls -A "$STATE")" keybox_strongbox.xml.bak
[ "$(cat "$D"/omk/keybox_strongbox.xml{,.bak})" = $'sb\nsb' ] || fail "uninstall touched the StrongBox files"

# 10. Only one apply at a time
if command -v flock >/dev/null; then
  setup stock
  for sh in "${SHELLS[@]}"; do
    STATE_DIR="$STATE" "$sh" -ec '
      . "$1"; BUSYBOX_BIN=""
      rkp_lock_acquire 0
      ! "$2" -c "STATE_DIR=\"$STATE_DIR\"; . \"$1\"; rkp_lock_acquire 0" 9>&- || exit 1
      rkp_lock_release
      rkp_lock_acquire 0' _ "$TMP/mod/asn1_rkp.sh" "$sh" || fail "$sh: lock"
  done
fi
}

"part_${1%/*}" "${1#*/}"
