#!/system/bin/sh
# Synchronizes device manufacturer properties with the active RKP keybox map[3]
# value and maintains scope-aware package rules for the Zygisk companion.

MODDIR="${0%/*}"
MODPROP="$MODDIR/module.prop"
STATUS_LOG="$MODDIR/status.log"

STATE_DIR="/data/adb/rkp_scope"
CONF_FILE="$STATE_DIR/user.conf"
STATE_FILE="$STATE_DIR/runtime.state"
RULES_FILE="$STATE_DIR/scope.rules"
DETECTORS_FILE="$STATE_DIR/detectors.list"
MOD_DETECTORS="$MODDIR/detectors.list"
GREEN_LIST="$STATE_DIR/user_green.list"
MOD_GREEN="$MODDIR/user_green.list"
STEALTH_LIST="$STATE_DIR/user_stealth.list"
MOD_STEALTH="$MODDIR/user_stealth.list"
REAL_OMK_FILE="$STATE_DIR/real_omk_mfr"
OMK_DIR="/data/misc/keystore/omk"
OMK_MOD_DIR="/data/adb/modules/oh_my_keymint"
OMK_CFG="$OMK_DIR/config.toml"
BOOT_STATE="$STATE_DIR/boot.state"

# shellcheck source=asn1_rkp.sh
. "$MODDIR/asn1_rkp.sh"

BUSYBOX_BIN=$(detect_busybox)

RESETPROP_BIN=""
for cand in /data/adb/ksu/bin/resetprop /data/adb/ap/bin/resetprop /data/adb/magisk/resetprop; do
  if [ -x "$cand" ]; then
    RESETPROP_BIN="$cand"
    break
  fi
done
[ -n "$RESETPROP_BIN" ] || RESETPROP_BIN=$(command -v resetprop 2>/dev/null || true)

ensure_state_dir() {
  if [ ! -d "$STATE_DIR" ]; then
    mkdir -p "$STATE_DIR" 2>/dev/null || return 1
  fi
  chmod 0755 "$STATE_DIR" 2>/dev/null || true
}

write_file_atomic() {
  dest="$1"
  body="$2"
  mode="${3:-0644}"
  [ -d "$dest" ] && return 1
  tmp="${dest}.tmp.$$"
  if printf '%s' "$body" > "$tmp" 2>/dev/null; then
    chmod "$mode" "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$dest" || { rm -f "$tmp"; return 1; }
  else
    rm -f "$tmp"
    return 1
  fi
}

read_state_field() {
  key="$1"
  [ -r "$STATE_FILE" ] || return 0
  run_awk -v k="$key" -F'=' '$1 == k { print substr($0, index($0, "=") + 1); exit }' "$STATE_FILE" 2>/dev/null | tr -d '\r'
}

CFG_SYNC_OMK=1
CFG_SPOOF_VENDOR=0
CFG_DEBUG=0

load_user_conf() {
  [ -f "$CONF_FILE" ] || return 0
  while IFS= read -r raw || [ -n "$raw" ]; do
    raw=$(printf '%s' "$raw" | tr -d '\r')
    case "$raw" in
      sync_omk=0|sync_omk=1) CFG_SYNC_OMK="${raw#*=}" ;;
      spoof_vendor=0|spoof_vendor=1) CFG_SPOOF_VENDOR="${raw#*=}" ;;
      debug=0|debug=1) CFG_DEBUG="${raw#*=}" ;;
    esac
  done < "$CONF_FILE"
}

is_module_enabled() {
  mdir="/data/adb/modules/$1"
  [ -d "$mdir" ] && [ ! -f "$mdir/disable" ] && [ ! -f "$mdir/remove" ]
}

is_pixel_hardware() {
  for prop in ro.product.vendor.brand ro.product.vendor.manufacturer ro.product.system.brand ro.product.system.manufacturer; do
    val=$(getprop "$prop" 2>/dev/null | tr 'A-Z' 'a-z')
    [ "$val" = "google" ] && return 0
  done
  grep -qs "com.google.android.feature.PIXEL_EXPERIENCE" \
    /system/etc/sysconfig/*.xml /product/etc/sysconfig/*.xml /system_ext/etc/sysconfig/*.xml 2>/dev/null && return 0
  return 1
}

PIXEL_ALLOWLIST="
com.google.android.GoogleCamera
com.google.android.apps.privacy.wildlife
com.google.android.apps.stargate
com.google.android.apps.scone
com.google.android.apps.safetyhub
com.google.android.apps.weather
com.google.android.apps.diagnosticstool
com.google.android.apps.dreamliner
com.google.android.apps.turbo
com.google.android.apps.turboadapter
com.google.android.as
com.google.android.as.oss
com.google.android.aicore
com.google.android.apps.recorder
com.google.android.apps.nexuslauncher
com.google.android.apps.tips
com.google.android.apps.customization.pixel
com.google.android.apps.wallpaper.pixel
com.google.android.apps.aiwallpapers
com.google.android.apps.emojiwallpaper
com.google.android.apps.magicportrait
com.google.android.apps.camera.services
com.google.android.apps.pulse
com.google.android.apps.agentunderstander
com.google.android.pcs
com.google.android.pixelsystemservice
com.google.android.settings.intelligence
com.google.pixel.camera.services
com.google.pixel.livewallpaper
com.google.android.googlequicksearchbox
com.google.android.apps.pixel.psi
com.google.android.apps.pixel.agent
com.google.android.apps.pixel.aurelius
com.google.android.apps.pixel.creativeassistant
com.google.android.apps.pixel.customizationbundle
com.google.android.apps.pixel.dcservice
com.google.android.apps.pixel.launcherconnector
com.google.android.apps.pixel.nowplaying
com.google.android.apps.pixel.relationships
com.google.android.apps.pixel.subzero
com.google.android.apps.pixel.support
com.google.android.apps.pixel.tabby
"

refresh_scope_rules() {
  ensure_state_dir || return 1

  gms_block="exact|gms|com.google.android.gms
exact|gms|com.google.android.gms:persistent
"

  pixel_block=""
  if is_pixel_hardware; then
    pm_list=""
    if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
      if command -v pm >/dev/null 2>&1; then
        pm_list=$(pm list packages 2>/dev/null || true)
      elif [ -x /system/bin/pm ]; then
        pm_list=$(/system/bin/pm list packages 2>/dev/null || true)
      fi
    fi

    if [ -n "$pm_list" ]; then
      allow_flat=$(printf '%s\n' "$PIXEL_ALLOWLIST" | tr '\n' ' ')
      pixel_block=$(printf '%s\n' "$pm_list" | run_awk -v allow_str="$allow_flat" '
        BEGIN {
          cnt = split(allow_str, arr, /[ \t]+/)
          for (i = 1; i <= cnt; i++) {
            if (arr[i] != "") allow[arr[i]] = 1
          }
        }
        /^package:/ {
          pkg = substr($0, 9)
          sub(/\r$/, "", pkg)
          if (pkg ~ /^com\.google\.android\.apps\.pixel\./ || (pkg in allow)) {
            if (!seen[pkg]++) printf "pkg|pixel|%s\n", pkg
          }
        }
      ')
    elif [ -s "$RULES_FILE" ] && grep -q '^pkg|pixel|' "$RULES_FILE" 2>/dev/null; then
      # PackageManager is unavailable during early post-fs-data boot: keep existing pixel rules.
      pixel_block=$(grep '^pkg|pixel|' "$RULES_FILE" 2>/dev/null || true)
    else
      pixel_block=$(printf '%s\n' "$PIXEL_ALLOWLIST" | run_awk 'NF > 0 && !seen[$0]++ { printf "pkg|pixel|%s\n", $0 }')
    fi
  fi

  out_body="# Auto-generated by RKP Scope
${gms_block}"
  if [ -n "$pixel_block" ]; then
    out_body="${out_body}${pixel_block}
"
  fi
  write_file_atomic "$RULES_FILE" "$out_body" 0644
  if [ -r "$MOD_DETECTORS" ]; then
    det_body=$(cat "$MOD_DETECTORS" 2>/dev/null || true)
    [ -n "$det_body" ] && write_file_atomic "$DETECTORS_FILE" "${det_body}
" 0644 || true
  fi
  if [ ! -f "$GREEN_LIST" ] && [ -r "$MOD_GREEN" ]; then
    write_file_atomic "$GREEN_LIST" "$(cat "$MOD_GREEN")
" 0644 || true
  fi
  if [ ! -f "$STEALTH_LIST" ] && [ -r "$MOD_STEALTH" ]; then
    write_file_atomic "$STEALTH_LIST" "$(cat "$MOD_STEALTH")
" 0644 || true
  fi
}

set_module_description() {
  [ -f "$MODPROP" ] || return 0
  new_desc="$1"
  # status.log keeps the details in parentheses.
  case "$new_desc" in
    "Failed: "*) new_desc="❌ Failed · ${new_desc#Failed: }"; new_desc=${new_desc%%" ("*} ;;
  esac
  tmp="${MODPROP}.tmp.$$"
  if run_awk -v d="$new_desc" '
    BEGIN { done = 0 }
    /^description=/ { print "description=" d; done = 1; next }
    { print }
    END { if (!done) print "description=" d }
  ' "$MODPROP" > "$tmp"; then
    chmod 0644 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$MODPROP"
  else
    rm -f "$tmp"
  fi
}

select_active_keybox() {
  KEYBOX_PATH=""
  KEYBOX_LABEL=""
  KEYBOX_SLUG=""
  KEYBOX_IS_RKP=0
  KEYBOX_MFR=""

  probe_xml() {
    lbl="$1"
    slug="$2"
    fpath="$3"
    [ -r "$fpath" ] || return 1
    res=$(extract_keybox_rkp_mfr "$fpath") || stop_on_parser_failure
    case "$res" in
      RKP:*)
        m="${res#RKP:}"
        if [ -n "$m" ] && is_valid_mfr "$m"; then
          KEYBOX_PATH="$fpath"
          KEYBOX_LABEL="$lbl"
          KEYBOX_SLUG="$slug"
          KEYBOX_IS_RKP=1
          KEYBOX_MFR="$m"
          return 0
        fi
        if [ -z "$KEYBOX_PATH" ]; then
          KEYBOX_PATH="$fpath"
          KEYBOX_LABEL="$lbl"
          KEYBOX_SLUG="$slug"
          KEYBOX_IS_RKP=1
        fi
        ;;
      *)
        if [ -z "$KEYBOX_PATH" ]; then
          KEYBOX_PATH="$fpath"
          KEYBOX_LABEL="$lbl"
          KEYBOX_SLUG="$slug"
        fi
        ;;
    esac
    return 1
  }

  # Authoritative enabled Keystore providers first; do not fall through to stale keyboxes.
  if is_module_enabled teesim; then
    if [ -r /data/adb/teesim/config.json ]; then
      for ref in $(run_awk '
        {
          ln = $0
          while (match(ln, /"[^"]*\.xml"/)) {
            s = substr(ln, RSTART + 1, RLENGTH - 2)
            print s
            ln = substr(ln, RSTART + RLENGTH)
          }
        }
      ' /data/adb/teesim/config.json); do
        case "$ref" in
          /*) cand="$ref" ;;
          *) cand="/data/adb/teesim/$ref" ;;
        esac
        probe_xml "TEESimulator" "teesim" "$cand" && return 0
      done
    fi
    probe_xml "TEESimulator" "teesim" "/data/adb/teesim/keybox.xml" && return 0
    [ -n "$KEYBOX_PATH" ] && return 0
  fi

  if is_module_enabled tricky_store; then
    probe_xml "TrickyStore" "tricky_store" "/data/adb/tricky_store/keybox.xml" && return 0
    if [ -r /data/adb/tricky_store/target.txt ]; then
      for hdr in $(run_awk '/^[ \t]*\[[^]]+\.xml\][ \t]*$/ { s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); print s }' /data/adb/tricky_store/target.txt); do
        case "$hdr" in
          /*) cand="$hdr" ;;
          *) cand="/data/adb/tricky_store/$hdr" ;;
        esac
        probe_xml "TrickyStore" "tricky_store" "$cand" && return 0
      done
    fi
    [ -n "$KEYBOX_PATH" ] && return 0
  fi

  if is_module_enabled oh_my_keymint; then
    if [ -r /data/misc/keystore/omk/keybox.xml ]; then
      probe_xml "Oh My Keymint" "omk" "/data/misc/keystore/omk/keybox.xml" || true
      return 0
    fi
    probe_xml "Oh My Keymint" "omk" "/data/adb/modules/oh_my_keymint/keybox.xml" && return 0
    [ -n "$KEYBOX_PATH" ] && return 0
  fi

  # Legacy fallback paths only when no enabled provider module owns an active keybox.
  for spec in \
    "Oh My Keymint|omk|/data/misc/keystore/omk/keybox.xml" \
    "TrickyStore|tricky_store|/data/adb/tricky_store/keybox.xml" \
    "TEESimulator|teesim|/data/adb/TEESimulator/keybox.xml" \
    "Oh My Keymint|omk|/data/adb/omk/keybox.xml"
  do
    lbl="${spec%%|*}"
    rest="${spec#*|}"
    slug="${rest%%|*}"
    path="${rest#*|}"
    case "$slug" in
      omk) mod_dir="/data/adb/modules/oh_my_keymint" ;;
      tricky_store) mod_dir="/data/adb/modules/tricky_store" ;;
      teesim) mod_dir="/data/adb/modules/teesim" ;;
      *) mod_dir="" ;;
    esac
    if [ -n "$mod_dir" ] && [ -d "$mod_dir" ] && { [ -f "$mod_dir/disable" ] || [ -f "$mod_dir/remove" ]; }; then
      continue
    fi
    probe_xml "$lbl" "$slug" "$path" && return 0
  done
  return 0
}

begin_omk_transaction() {
  ensure_state_dir || true
  OMK_ROLLBACK_FILE="$STATE_DIR/config.toml.rollback.$$"
  if ! cp -p "$OMK_CFG" "$OMK_ROLLBACK_FILE" 2>/dev/null; then
    rm -f "$OMK_ROLLBACK_FILE"
    OMK_ROLLBACK_FILE=""
    return 1
  fi
  TXN=1
  OMK_SYNCED=1
}

restore_omk_backup() {
  OMK_RESTORED=0
  OMK_RESTORE_FAILED=0
  if [ -f "$REAL_OMK_FILE" ] && [ -f "$OMK_CFG" ]; then
    orig=$(head -n 1 "$REAL_OMK_FILE" 2>/dev/null | tr -d '\r')
    if [ "$orig" = "@absent" ] || is_valid_mfr "$orig"; then
      rc=0
      rs_cnt=$(omk_toml_mfr_count "$OMK_CFG" 2>/dev/null) || rs_cnt=""
      if [ "$orig" = "@absent" ] && [ "$rs_cnt" = "0" ]; then
        rc=2
      elif [ "$rs_cnt" = "1" ] && [ "$(omk_toml_get_mfr "$OMK_CFG" 2>/dev/null)" = "$orig" ]; then
        rc=2
      elif [ "${1:-}" = "active" ] && ! begin_omk_transaction; then
        OMK_RESTORE_FAILED=1
        return
      elif [ "$orig" = "@absent" ]; then
        omk_toml_del_mfr "$OMK_CFG" >/dev/null 2>&1 || rc=$?
      else
        omk_toml_set_mfr "$OMK_CFG" "$orig" 1 >/dev/null 2>&1 || rc=$?
      fi
      case "$rc" in
        0) OMK_RESTORED=1 ;;
        2) ;;
        *)
          OMK_RESTORE_FAILED=1
          ;;
      esac
      if [ "${1:-}" = "active" ] && [ "$OMK_RESTORED" = "0" ]; then
        OMK_SYNCED=0
      fi
    fi
    [ "$OMK_RESTORE_FAILED" = "0" ] || return 0
    if [ "${1:-}" = "active" ]; then
      OMK_DELETE_BACKUP=1
    else
      rm -f "$REAL_OMK_FILE"
    fi
  fi
}

restore_vendor_mfr() {
  vendor_mfr=$(run_awk '/^ro\.product\.vendor\.manufacturer=/ {
    sub(/^[^=]*=/, "")
    sub(/\r$/, "")
    print
    exit
  }' /vendor/build.prop 2>/dev/null)
  cur_v=$(getprop ro.product.vendor.manufacturer 2>/dev/null | tr -d '\r')
  if [ -n "$vendor_mfr" ] && [ -n "$PREV_RKP_MFR" ] && [ "$cur_v" = "$PREV_RKP_MFR" ] && [ "$cur_v" != "$vendor_mfr" ]; then
    "$RESETPROP_BIN" -n ro.product.vendor.manufacturer "$vendor_mfr" || return 1
    post_v=$(getprop ro.product.vendor.manufacturer 2>/dev/null | tr -d '\r')
    [ "$post_v" = "$vendor_mfr" ] || return 1
  fi
  return 0
}

rollback_props() {
  rb_mfr="$1"
  rb_attest="$2"
  rb_vendor="$3"
  [ -n "$RESETPROP_BIN" ] || return 0
  cur_m=$(getprop ro.product.manufacturer 2>/dev/null | tr -d '\r')
  cur_a=$(getprop ro.product.manufacturer_for_attestation 2>/dev/null | tr -d '\r')
  cur_v=$(getprop ro.product.vendor.manufacturer 2>/dev/null | tr -d '\r')
  if [ -z "$rb_mfr" ]; then
    [ -n "$cur_m" ] && { "$RESETPROP_BIN" --delete ro.product.manufacturer 2>/dev/null || true; }
  elif is_valid_mfr "$rb_mfr" && [ "$cur_m" != "$rb_mfr" ]; then
    "$RESETPROP_BIN" -n ro.product.manufacturer "$rb_mfr" || true
  fi
  if [ -z "$rb_attest" ]; then
    [ -n "$cur_a" ] && { "$RESETPROP_BIN" --delete ro.product.manufacturer_for_attestation 2>/dev/null || true; }
  elif is_valid_mfr "$rb_attest" && [ "$cur_a" != "$rb_attest" ]; then
    "$RESETPROP_BIN" -n ro.product.manufacturer_for_attestation "$rb_attest" || true
  fi
  if [ -z "$rb_vendor" ]; then
    [ -n "$cur_v" ] && { "$RESETPROP_BIN" --delete ro.product.vendor.manufacturer 2>/dev/null || true; }
  elif is_valid_mfr "$rb_vendor" && [ "$cur_v" != "$rb_vendor" ]; then
    "$RESETPROP_BIN" -n ro.product.vendor.manufacturer "$rb_vendor" || true
  fi
}

rollback_omk() {
  [ "$OMK_SYNCED" = "1" ] || return 0
  rb_tmp="${OMK_CFG}.rkpscope.tmp.$$"
  if cp -p "$OMK_ROLLBACK_FILE" "$rb_tmp" 2>/dev/null &&
    omk_preserve_metadata "$OMK_CFG" "$rb_tmp" 1 &&
    mv -f "$rb_tmp" "$OMK_CFG"; then
    OMK_SYNCED=0
    [ "$OMK_CREATED_BACKUP" = "1" ] && rm -f "$REAL_OMK_FILE"
    return 0
  fi
  rm -f "$rb_tmp"
  OMK_ROLLBACK_FAILED=1
  fail_msg="Failed: OMK rollback failed; original saved at $OMK_ROLLBACK_FILE"
  return 1
}

omk_failed_status_msg() {
  if [ "${OMK_RESTORE_FAILED:-0}" = "1" ]; then
    printf 'Failed: could not restore OMK config.toml manufacturer (%s, OMK=failed, GMS=%s, PixelCamera=%s, PixelApps=%s)\n' \
      "$KEYBOX_LABEL" "$GMS_STATE" "$CAM_STATE" "${PIX_COUNT:-0}"
  else
    printf "Failed: could not sync OMK config.toml to '%s' (%s, OMK=failed, GMS=%s, PixelCamera=%s, PixelApps=%s)\n" \
      "$KEYBOX_MFR" "$KEYBOX_LABEL" "$GMS_STATE" "$CAM_STATE" "${PIX_COUNT:-0}"
  fi
}

OMK_ROLLBACK_FILE=""
OMK_ROLLBACK_FAILED=0
TXN=0
TXN_INACTIVE=0
cleanup_on_exit() {
  [ "$OMK_ROLLBACK_FAILED" = "0" ] && [ -n "$OMK_ROLLBACK_FILE" ] && rm -f "$OMK_ROLLBACK_FILE"
  rkp_lock_release
}

on_signal() {
  trap '' HUP INT TERM
  if [ "$TXN" = "1" ]; then
    rollback_props "$CUR_MFR" "$CUR_ATTEST" "$CUR_VENDOR"
    if ! rollback_omk; then
      write_file_atomic "$STATUS_LOG" "$fail_msg
" 0644 || true
      set_module_description "$fail_msg"
      echo "$fail_msg" >&2
    fi
    TXN=0
  elif [ "$TXN_INACTIVE" = "1" ]; then
    rollback_props "$pre_mfr" "$pre_attest" "$pre_vendor"
    TXN_INACTIVE=0
  elif [ "$TXN_INACTIVE" = "2" ]; then
    rm -f "$STATE_FILE" 2>/dev/null || true
    TXN_INACTIVE=0
  fi
  exit 143
}

first_partition_mfr() {
  exclude_val="$1"
  for prop in ro.product.vendor.manufacturer ro.product.system.manufacturer ro.product.odm.manufacturer ro.product.product.manufacturer ro.product.system_ext.manufacturer; do
    v=$(getprop "$prop" 2>/dev/null | tr -d '\r')
    if is_valid_mfr "$v" && [ "$v" != "$exclude_val" ]; then
      printf '%s\n' "$v"
      return 0
    fi
  done
  return 1
}

agreed_hardware_mfr() {
  exclude_val="$1"
  v_ven=$(getprop ro.product.vendor.manufacturer 2>/dev/null | tr -d '\r')
  v_sys=$(getprop ro.product.system.manufacturer 2>/dev/null | tr -d '\r')
  if is_valid_mfr "$v_ven" && [ "$v_ven" = "$v_sys" ] && [ "$v_ven" != "$exclude_val" ]; then
    printf '%s\n' "$v_ven"
    return 0
  fi
  return 1
}

write_runtime_state() {
  active_flag="$1"
  provider_slug="$2"
  rkp_mfr="$3"
  stock_mfr="$4"
  stock_attest="$5"
  keybox_path="${6:-}"
  ensure_state_dir || return 1
  body="version=1
active=${active_flag}
provider=${provider_slug}
rkp_mfr=${rkp_mfr}
stock_mfr=${stock_mfr}
stock_attest_mfr=${stock_attest}
spoof_vendor=${CFG_SPOOF_VENDOR}
debug=${CFG_DEBUG}
keybox_path=${keybox_path}
"
  write_file_atomic "$STATE_FILE" "$body" 0644
}

if [ -z "${1:-}" ]; then
  sb_omk=0
  if [ -f "$STATE_DIR/strongbox_off" ]; then
    select_active_keybox
    eval_omk_strongbox_gating "$KEYBOX_SLUG"
  fi
  sh "$MODDIR/strongbox_off.sh" post-fs-data "$sb_omk"
fi

case "${1:-}" in
  --dry-run|--scan-apps) ;;
  --hot-apply)
    ensure_state_dir || true
    rkp_lock_acquire 30 || { echo "Busy: another apply is still running; try again." >&2; exit 1; }
    trap '_rc=$?; cleanup_on_exit; exit "$_rc"' EXIT
    trap on_signal HUP INT TERM
    ;;
  *)
    ensure_state_dir || true
    rkp_lock_acquire 5 || true
    trap '_rc=$?; cleanup_on_exit; exit "$_rc"' EXIT
    trap on_signal HUP INT TERM
    ;;
esac

load_user_conf

if [ "$1" = "--scan-apps" ]; then
  refresh_scope_rules
  exit 0
fi

# Without the parser every keybox would look non-RKP and the current alignment
# would be undone, so leave everything as it is.
stop_on_parser_failure() {
  fail_msg="Failed: could not run $RKPCTL"
  if [ "$RUN_MODE" != "--dry-run" ]; then
    write_file_atomic "$STATUS_LOG" "$fail_msg
" 0644 || true
    set_module_description "$fail_msg"
  fi
  echo "$fail_msg" >&2
  [ "$RUN_MODE" = "--hot-apply" ] && exit 1
  exit 0
}
RUN_MODE="${1:-}"
rkpctl_ready || stop_on_parser_failure

select_active_keybox

if [ "$1" = "--dry-run" ]; then
  echo "Keystore provider : ${KEYBOX_LABEL:-none}"
  echo "Provider slug     : ${KEYBOX_SLUG:-none}"
  echo "Keybox path       : ${KEYBOX_PATH:-none}"
  echo "RKP keybox        : $KEYBOX_IS_RKP"
  echo "RKP map[3] mfr    : ${KEYBOX_MFR:-none}"
  echo "Current mfr prop  : $(getprop ro.product.manufacturer 2>/dev/null)"
  echo "Current attest mfr: $(getprop ro.product.manufacturer_for_attestation 2>/dev/null)"
  if [ -f "$OMK_CFG" ]; then
    echo "OMK config mfr    : $(omk_toml_get_mfr "$OMK_CFG" || true)"
  fi
  exit 0
fi

refresh_scope_rules

PREV_RKP_MFR=$(read_state_field "rkp_mfr")
SAVED_STOCK_MFR=$(read_state_field "stock_mfr")
SAVED_STOCK_ATTEST=$(read_state_field "stock_attest_mfr")
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
FIRST_RUN_THIS_BOOT=1
boot_mfr=""
if [ -f "$BOOT_STATE" ] && [ "$(head -n 1 "$BOOT_STATE")" = "$BOOT_ID" ]; then
  FIRST_RUN_THIS_BOOT=0
  [ "$1" = "--hot-apply" ] && boot_mfr=$(sed -n '2p' "$BOOT_STATE")
fi

if [ -z "$KEYBOX_PATH" ] || [ "$KEYBOX_IS_RKP" -ne 1 ] || [ -z "$KEYBOX_MFR" ]; then
  if [ "$1" != "--hot-apply" ] && [ "$FIRST_RUN_THIS_BOOT" = "1" ]; then
    cur_m=$(getprop ro.product.manufacturer 2>/dev/null | tr -d '\r')
    cur_a=$(getprop ro.product.manufacturer_for_attestation 2>/dev/null | tr -d '\r')
    write_file_atomic "$BOOT_STATE" "$BOOT_ID
$cur_m
" 0600
    is_valid_mfr "$cur_m" && SAVED_STOCK_MFR="$cur_m"
    is_valid_mfr "$cur_a" && SAVED_STOCK_ATTEST="$cur_a"
  elif [ "$1" = "--hot-apply" ]; then
    pre_mfr=$(getprop ro.product.manufacturer 2>/dev/null | tr -d '\r')
    pre_attest=$(getprop ro.product.manufacturer_for_attestation 2>/dev/null | tr -d '\r')
    pre_vendor=$(getprop ro.product.vendor.manufacturer 2>/dev/null | tr -d '\r')
    vendor_failed=0
    if [ -n "$RESETPROP_BIN" ]; then
      TXN_INACTIVE=1
      is_valid_mfr "$SAVED_STOCK_MFR" && { "$RESETPROP_BIN" -n ro.product.manufacturer "$SAVED_STOCK_MFR" || true; }
      is_valid_mfr "$SAVED_STOCK_ATTEST" && { "$RESETPROP_BIN" -n ro.product.manufacturer_for_attestation "$SAVED_STOCK_ATTEST" || true; }
      restore_vendor_mfr || vendor_failed=1
    fi
    post_mfr=$(getprop ro.product.manufacturer 2>/dev/null | tr -d '\r')
    post_attest=$(getprop ro.product.manufacturer_for_attestation 2>/dev/null | tr -d '\r')
    prop_failed=0
    is_valid_mfr "$SAVED_STOCK_MFR" && [ "$post_mfr" != "$SAVED_STOCK_MFR" ] && prop_failed=1
    is_valid_mfr "$SAVED_STOCK_ATTEST" && [ "$post_attest" != "$SAVED_STOCK_ATTEST" ] && prop_failed=1
    [ "$vendor_failed" = "1" ] && prop_failed=1
    if [ "$prop_failed" = "1" ]; then
      rollback_props "$pre_mfr" "$pre_attest" "$pre_vendor"
      TXN_INACTIVE=0
      fail_msg="Failed: could not apply manufacturer props (stock=${SAVED_STOCK_MFR:-none}/${SAVED_STOCK_ATTEST:-none}, mfr=${post_mfr:-none}, attest=${post_attest:-none})"
      write_file_atomic "$STATUS_LOG" "$fail_msg
" 0644 || true
      set_module_description "$fail_msg"
      echo "$fail_msg" >&2
      exit 1
    fi
    TXN_INACTIVE=2
  fi
  restore_omk_backup
  if ! write_runtime_state 0 "${KEYBOX_SLUG:-}" "" "${SAVED_STOCK_MFR:-}" "${SAVED_STOCK_ATTEST:-}" "${KEYBOX_PATH:-}"; then
    rm -f "$STATE_FILE" 2>/dev/null || true
    if [ -e "$STATE_FILE" ] || [ -L "$STATE_FILE" ]; then
      TXN_INACTIVE=0
      fail_msg="Failed: could not write runtime.state"
      write_file_atomic "$STATUS_LOG" "$fail_msg
" 0644 || true
      set_module_description "$fail_msg"
      if [ "$1" = "--hot-apply" ]; then
        echo "$fail_msg" >&2
        exit 1
      fi
      exit 0
    fi
  fi
  TXN_INACTIVE=0
  trap '' HUP INT TERM
  if [ "$OMK_RESTORE_FAILED" = "1" ]; then
    fail_msg="Failed: could not restore OMK config.toml manufacturer"
    write_file_atomic "$STATUS_LOG" "$fail_msg
" 0644
    set_module_description "$fail_msg"
    if [ "$1" = "--hot-apply" ]; then
      echo "$fail_msg" >&2
      exit 1
    fi
    exit 0
  fi
  msg="Inactive: no RKP map[3] manufacturer found (provider=${KEYBOX_LABEL:-none}, keybox=${KEYBOX_PATH:-none})"
  write_file_atomic "$STATUS_LOG" "$msg
" 0644
  if [ -n "$KEYBOX_PATH" ]; then
    set_module_description "💤 Inactive · No RKP manufacturer in the $KEYBOX_LABEL keybox"
  else
    set_module_description "💤 Inactive · No keybox found"
  fi
  if [ "$1" = "--hot-apply" ]; then
    echo "$msg"
    if is_valid_mfr "$SAVED_STOCK_MFR"; then
      need_stop=0
      [ "$pre_mfr" != "$SAVED_STOCK_MFR" ] && need_stop=1
      is_valid_mfr "$SAVED_STOCK_ATTEST" && [ "$pre_attest" != "$SAVED_STOCK_ATTEST" ] && need_stop=1
      [ "$OMK_RESTORED" = "1" ] && need_stop=1
      if [ "$need_stop" = "1" ]; then
        echo "New app launches use stock '$SAVED_STOCK_MFR'. Force-stop running apps to pick it up."
      fi
      if [ -n "$boot_mfr" ] && [ "$boot_mfr" != "$SAVED_STOCK_MFR" ]; then
        echo "The running system_server keeps '$boot_mfr' until it restarts."
      fi
    fi
    if [ -n "$PREV_RKP_MFR" ]; then
      echo "Apps in keystore scope may need to sign in or re-enroll biometrics/payments if the provider retired keys bound to the previous keybox; reboot for detection-sensitive use."
    fi
  fi
  exit 0
fi

CUR_MFR=$(getprop ro.product.manufacturer 2>/dev/null | tr -d '\r')
CUR_ATTEST=$(getprop ro.product.manufacturer_for_attestation 2>/dev/null | tr -d '\r')
CUR_VENDOR=$(getprop ro.product.vendor.manufacturer 2>/dev/null | tr -d '\r')

STOCK_MFR=""
STOCK_ATTEST=""
if [ "$1" != "--hot-apply" ] && [ "$FIRST_RUN_THIS_BOOT" = "1" ]; then
  # Cold boot pre-Zygote: record untouched OEM identity before applying resetprop.
  if [ "$CUR_MFR" = "$KEYBOX_MFR" ] && [ "$SAVED_STOCK_MFR" != "$CUR_MFR" ] && is_valid_mfr "$SAVED_STOCK_MFR"; then
    STOCK_MFR="$SAVED_STOCK_MFR"
  elif is_valid_mfr "$CUR_MFR"; then
    STOCK_MFR="$CUR_MFR"
  elif is_valid_mfr "$SAVED_STOCK_MFR"; then
    STOCK_MFR="$SAVED_STOCK_MFR"
  else
    STOCK_MFR=$(first_partition_mfr "$KEYBOX_MFR" || true)
  fi

  if [ "$CUR_ATTEST" = "$KEYBOX_MFR" ] && [ "$SAVED_STOCK_ATTEST" != "$CUR_ATTEST" ] && is_valid_mfr "$SAVED_STOCK_ATTEST"; then
    STOCK_ATTEST="$SAVED_STOCK_ATTEST"
  elif is_valid_mfr "$CUR_ATTEST"; then
    STOCK_ATTEST="$CUR_ATTEST"
  elif is_valid_mfr "$SAVED_STOCK_ATTEST"; then
    STOCK_ATTEST="$SAVED_STOCK_ATTEST"
  elif is_valid_mfr "$STOCK_MFR"; then
    STOCK_ATTEST="$STOCK_MFR"
  fi
else
  # Live hot-apply / post-boot: never clobber stock identity with an earlier RKP override.
  if is_valid_mfr "$SAVED_STOCK_MFR"; then
    if [ -n "$PREV_RKP_MFR" ] && [ "$SAVED_STOCK_MFR" = "$PREV_RKP_MFR" ]; then
      healed=$(agreed_hardware_mfr "$PREV_RKP_MFR" || true)
      if is_valid_mfr "$healed"; then
        STOCK_MFR="$healed"
      else
        STOCK_MFR="$SAVED_STOCK_MFR"
      fi
    else
      STOCK_MFR="$SAVED_STOCK_MFR"
    fi
  elif [ -z "$PREV_RKP_MFR" ] && is_valid_mfr "$CUR_MFR"; then
    STOCK_MFR="$CUR_MFR"
  else
    STOCK_MFR=$(first_partition_mfr "$KEYBOX_MFR" || true)
    if [ -z "$STOCK_MFR" ] && is_valid_mfr "$CUR_MFR"; then
      STOCK_MFR="$CUR_MFR"
    fi
  fi

  if is_valid_mfr "$SAVED_STOCK_ATTEST"; then
    if [ -n "$PREV_RKP_MFR" ] && [ "$SAVED_STOCK_ATTEST" = "$PREV_RKP_MFR" ] && is_valid_mfr "$STOCK_MFR" && [ "$STOCK_MFR" != "$SAVED_STOCK_ATTEST" ]; then
      STOCK_ATTEST="$STOCK_MFR"
    else
      STOCK_ATTEST="$SAVED_STOCK_ATTEST"
    fi
  elif [ -z "$PREV_RKP_MFR" ] && is_valid_mfr "$CUR_ATTEST"; then
    STOCK_ATTEST="$CUR_ATTEST"
  elif is_valid_mfr "$STOCK_MFR"; then
    STOCK_ATTEST="$STOCK_MFR"
  fi
fi

CAM_STATE="off"
GMS_STATE="off"
PIX_COUNT=0
if [ -r "$RULES_FILE" ]; then
  grep -q '|com\.google\.android\.GoogleCamera$' "$RULES_FILE" 2>/dev/null && CAM_STATE="protected"
  grep -q '^exact|gms|' "$RULES_FILE" 2>/dev/null && GMS_STATE="protected"
  PIX_COUNT=$(grep -c '^pkg|pixel|' "$RULES_FILE" 2>/dev/null || true)
  [ -n "$PIX_COUNT" ] || PIX_COUNT=0
fi

OMK_STATE="n/a"
OMK_MODIFIED=0
OMK_SYNCED=0
OMK_CREATED_BACKUP=0
OMK_DELETE_BACKUP=0
if [ "$CFG_SYNC_OMK" = "1" ] && [ "$KEYBOX_SLUG" = "omk" ] && [ -f "$OMK_CFG" ]; then
  backup_failed=0
  if [ ! -f "$REAL_OMK_FILE" ]; then
    cur_omk=$(omk_toml_get_mfr "$OMK_CFG") || backup_failed=1
    cur_cnt=$(omk_toml_mfr_count "$OMK_CFG") || backup_failed=1
    if [ "$backup_failed" = "1" ]; then
      :
    elif { is_valid_mfr "$cur_omk" && [ "$cur_omk" != "$KEYBOX_MFR" ]; } ||
      { [ -z "$cur_omk" ] && [ "$cur_cnt" = "0" ]; }; then
      ensure_state_dir || true
      if write_file_atomic "$REAL_OMK_FILE" "${cur_omk:-@absent}
" 0600; then
        OMK_CREATED_BACKUP=1
      else
        backup_failed=1
      fi
    fi
  fi
  if [ "$backup_failed" = "0" ] && begin_omk_transaction; then
    rc=0
    omk_toml_set_mfr "$OMK_CFG" "$KEYBOX_MFR" 1 || rc=$?
    case "$rc" in
      0) OMK_STATE="synced"; OMK_MODIFIED=1 ;;
      2) OMK_STATE="aligned"; OMK_SYNCED=0 ;;
      *) OMK_STATE="failed"; OMK_SYNCED=0 ;;
    esac
  else
    OMK_STATE="failed"
  fi
elif [ "$CFG_SYNC_OMK" != "1" ] || [ "$KEYBOX_SLUG" != "omk" ]; then
  restore_omk_backup active
  if [ "$OMK_RESTORE_FAILED" = "1" ]; then
    OMK_STATE="failed"
  elif [ "$OMK_RESTORED" = "1" ]; then
    OMK_STATE="restored"
    OMK_MODIFIED=1
  fi
fi

if [ "$OMK_STATE" = "failed" ]; then
  [ "$OMK_CREATED_BACKUP" = "1" ] && rm -f "$REAL_OMK_FILE"
  OMK_CREATED_BACKUP=0
  if [ "$1" = "--hot-apply" ]; then
    TXN=0
    msg=$(omk_failed_status_msg)
    write_file_atomic "$STATUS_LOG" "$msg
" 0644 || true
    set_module_description "$msg"
    echo "$msg" >&2
    exit 1
  fi
fi

vendor_failed=0
TXN=1
if [ -n "$RESETPROP_BIN" ]; then
  [ "$CUR_MFR" != "$KEYBOX_MFR" ] && { "$RESETPROP_BIN" -n ro.product.manufacturer "$KEYBOX_MFR" || true; }
  [ "$CUR_ATTEST" != "$KEYBOX_MFR" ] && { "$RESETPROP_BIN" -n ro.product.manufacturer_for_attestation "$KEYBOX_MFR" || true; }
  if [ "$CFG_SPOOF_VENDOR" = "1" ]; then
    [ "$CUR_VENDOR" != "$KEYBOX_MFR" ] && { "$RESETPROP_BIN" -n ro.product.vendor.manufacturer "$KEYBOX_MFR" || true; }
  elif [ "$1" = "--hot-apply" ]; then
    restore_vendor_mfr || vendor_failed=1
  fi
fi

post_mfr=$(getprop ro.product.manufacturer 2>/dev/null | tr -d '\r')
post_attest=$(getprop ro.product.manufacturer_for_attestation 2>/dev/null | tr -d '\r')
post_vendor=$(getprop ro.product.vendor.manufacturer 2>/dev/null | tr -d '\r')
prop_failed=0
if [ "$post_mfr" != "$KEYBOX_MFR" ] || [ "$post_attest" != "$KEYBOX_MFR" ] || [ "$vendor_failed" = "1" ]; then
  prop_failed=1
elif [ "$CFG_SPOOF_VENDOR" = "1" ] && [ "$post_vendor" != "$KEYBOX_MFR" ]; then
  prop_failed=1
fi
if [ "$prop_failed" = "1" ]; then
  rollback_props "$CUR_MFR" "$CUR_ATTEST" "$CUR_VENDOR"
  fail_msg="Failed: could not apply manufacturer props (expected=$KEYBOX_MFR, mfr=${post_mfr:-none}, attest=${post_attest:-none})"
  rollback_omk || true
  TXN=0
  write_file_atomic "$STATUS_LOG" "$fail_msg
" 0644 || true
  set_module_description "$fail_msg"
  if [ "$1" = "--hot-apply" ]; then
    echo "$fail_msg" >&2
    exit 1
  fi
  if [ "$FIRST_RUN_THIS_BOOT" = "1" ]; then
    live_mfr=$(getprop ro.product.manufacturer 2>/dev/null | tr -d '\r')
    write_file_atomic "$BOOT_STATE" "$BOOT_ID
${live_mfr}
" 0600
  fi
  if ! write_runtime_state 0 "${KEYBOX_SLUG:-}" "" "${STOCK_MFR:-}" "${STOCK_ATTEST:-}" "${KEYBOX_PATH:-}"; then
    rm -f "$STATE_FILE" 2>/dev/null || true
  fi
  exit 0
fi

trap '' HUP INT TERM
if ! write_runtime_state 1 "${KEYBOX_SLUG:-}" "$KEYBOX_MFR" "${STOCK_MFR:-}" "${STOCK_ATTEST:-}" "${KEYBOX_PATH:-}"; then
  trap on_signal HUP INT TERM
  rollback_props "$CUR_MFR" "$CUR_ATTEST" "$CUR_VENDOR"
  fail_msg="Failed: could not write runtime.state"
  rollback_omk || true
  TXN=0
  write_file_atomic "$STATUS_LOG" "$fail_msg
" 0644 || true
  set_module_description "$fail_msg"
  if [ "$1" = "--hot-apply" ]; then
    echo "$fail_msg" >&2
    exit 1
  fi
  if [ "$FIRST_RUN_THIS_BOOT" = "1" ]; then
    live_mfr=$(getprop ro.product.manufacturer 2>/dev/null | tr -d '\r')
    write_file_atomic "$BOOT_STATE" "$BOOT_ID
${live_mfr}
" 0600 || true
  fi
  rm -f "$STATE_FILE" 2>/dev/null || true
  exit 0
fi
TXN=0
[ "$OMK_DELETE_BACKUP" = "1" ] && rm -f "$REAL_OMK_FILE"

if [ "$1" != "--hot-apply" ] && [ "$FIRST_RUN_THIS_BOOT" = "1" ]; then
  write_file_atomic "$BOOT_STATE" "$BOOT_ID
$KEYBOX_MFR
" 0600 || true
fi

if [ "$OMK_STATE" = "failed" ]; then
  msg=$(omk_failed_status_msg)
  desc="$msg"
else
  covered=""
  [ "$GMS_STATE" = "off" ] || covered="GMS"
  [ "$PIX_COUNT" = "0" ] || covered="${covered:+$covered and }Pixel apps"
  desc="✅ $KEYBOX_MFR · $KEYBOX_LABEL${covered:+ · Protecting $covered}"
  msg="Active: mfr=$KEYBOX_MFR ($KEYBOX_LABEL, OMK=$OMK_STATE, GMS=$GMS_STATE, PixelCamera=$CAM_STATE, PixelApps=${PIX_COUNT:-0})"
fi
write_file_atomic "$STATUS_LOG" "$msg
" 0644
set_module_description "$desc"

if [ "$1" = "--hot-apply" ]; then
  echo "$msg"
  if [ "$CUR_MFR" != "$KEYBOX_MFR" ] || [ "$CUR_ATTEST" != "$KEYBOX_MFR" ] || [ "$OMK_MODIFIED" = "1" ]; then
    echo "New app launches use '$KEYBOX_MFR'. Force-stop running apps to pick it up."
  else
    echo "Manufacturer properties already aligned."
  fi
  if [ -n "$PREV_RKP_MFR" ] && [ "$PREV_RKP_MFR" != "$KEYBOX_MFR" ]; then
    echo "Apps in keystore scope may need to sign in or re-enroll biometrics/payments if the provider retired keys bound to the previous keybox; reboot for detection-sensitive use."
  fi
  if [ -n "$boot_mfr" ] && [ "$boot_mfr" != "$KEYBOX_MFR" ]; then
    echo "The running system_server keeps '$boot_mfr' until it restarts."
  fi
fi
exit 0
