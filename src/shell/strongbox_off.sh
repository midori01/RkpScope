#!/system/bin/sh
MODDIR="${0%/*}"
STATE_DIR="/data/adb/rkp_scope"
FLAG="$STATE_DIR/strongbox_off"
STATUS="$STATE_DIR/strongbox_off.status"
LOG="$STATE_DIR/strongbox_off.log"
PENDING="$STATE_DIR/strongbox_off.pending"
APPLIED="$STATE_DIR/strongbox_off.applied"
MODE_FILE="$STATE_DIR/strongbox_off.mode"
PIN="$STATE_DIR/strongbox_off.pin"
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id)"
OMK_WRAPPER="/data/adb/omk/keymint"
CITADEL_XML="/vendor/etc/vintf/manifest/android.hardware.security.keymint-service-v3.citadel.xml"
PERMISSIONS_XML="/vendor/etc/permissions/android.hardware.strongbox_keystore_v3.xml"
SHARESECRET_XML="/vendor/etc/vintf/manifest/android.hardware.security.sharesecret-service.citadel.xml"
BB="/data/adb/ksu/bin/busybox"
[ -x "$BB" ] || BB="busybox"
TB="/system/bin/toybox"
SUSFS="/data/adb/ksu/bin/ksu_susfs"
phase="$1"

. "$MODDIR/asn1_rkp.sh"
BUSYBOX_BIN=$(detect_busybox)

log() {
  printf '%s [%s] %s\n' "$(date +%H:%M:%S 2>/dev/null || echo boot)" "$phase" "$1" >> "$LOG"
}

sus_pin_alive() {
  { read -r pin_pid pin_boot; } 2>/dev/null < "$PIN" &&
    [ "$pin_boot" = "$BOOT_ID" ] &&
    { tr '\000' '\n' < "/proc/$pin_pid/cmdline"; } 2>/dev/null | grep -qxF rkp_scope_strongbox_pin
}

pin_sus_paths() {
  [ "$#" -gt 0 ] || return 0
  sus_pin_alive && return 0
  rm -f "$PIN" || return 1
  "$BB" setsid "$BB" sh -c '
    pin="$1" boot_id="$2"
    shift 2
    fd=3
    for path do
      eval "exec $fd<\"\$path\"" || exit 1
      fd=$((fd + 1))
    done
    umask 022
    tmp="$pin.tmp.$$"
    if ! { printf "%s %s\n" "$$" "$boot_id" > "$tmp" && mv -f "$tmp" "$pin"; }; then
      rm -f "$tmp"
      exit 1
    fi
    while :; do sleep 86400; done
  ' rkp_scope_strongbox_pin "$PIN" "$BOOT_ID" "$@" </dev/null >/dev/null 2>&1 &
  pin_pid=$!
  while [ ! -f "$PIN" ] && kill -0 "$pin_pid" 2>/dev/null; do
    "$BB" usleep 10000
  done
  [ ! -f "$PIN" ] || log "pinned $# sus_path inodes (pid $pin_pid)"
}

write_status() {
  tmp="$STATUS.tmp.$$"
  printf 'state=%s\nreason=%s\nvintf=%s\npm=%s\nsm=%s\ncitadel=%s\nks2=%s\npreload=%s\ntime=%s\nboot_id=%s\n' \
    "$1" "$2" "${vintf_ok:-}" "${pm_ok:-}" "${sm_ok:-}" "${citadel_state:-}" "${ks_state:-}" \
    "${preload:-}" "$(date +%s)" "$BOOT_ID" > "$tmp" &&
    chmod 0644 "$tmp" && mv -f "$tmp" "$STATUS" || rm -f "$tmp"
}

remove_managed_omk_wrapper() {
  if [ "$(omk_wrapper_owner "$OMK_WRAPPER")" = "rkp_scope" ]; then
    rm -f "$OMK_WRAPPER"
  fi
}

skip_feature() {
  rm -rf "$MODDIR/system"
  rm -f "$PENDING" "$MODE_FILE"
  write_status "$1" "${2:-}"
}

fail_mount() {
  rm -f "$FLAG" "$PENDING"
  write_status failed "$1"
}

ensure_whiteout() {
  target="$1"
  if [ ! -c "$target" ]; then
    rm -rf "$target"
    "$BB" mknod -m 0644 "$target" c 0 0 || { log "ERROR: mknod failed for $target"; return 1; }
  fi
  "$TB" setfattr -n trusted.overlay.whiteout -v y "$target" 2>/dev/null || true
  chown 0:0 "$target" 2>/dev/null || true
  chmod 0644 "$target" 2>/dev/null || true
  "$BB" chcon u:object_r:vendor_configs_file:s0 "$target" 2>/dev/null || \
    "$TB" chcon u:object_r:vendor_configs_file:s0 "$target" 2>/dev/null || true
}

filter_strongbox_xml() {
  src="$1"
  out_vf="$2"
  tmp_vf="$out_vf.tmp.$$"
  if [ "${3:-}" = "perm" ]; then
    set -- strongbox_perm_xml
  else
    set -- strongbox_vintf_xml "$mode"
  fi
  if "$@" "$src" filter > "$tmp_vf" &&
     [ -s "$tmp_vf" ] &&
     { "$@" "$tmp_vf"; [ "$?" -eq 1 ]; } &&
     mv -f "$tmp_vf" "$out_vf"; then
    chown 0:0 "$out_vf" 2>/dev/null || true
    chmod 0644 "$out_vf" 2>/dev/null || true
    "$BB" chcon u:object_r:vendor_configs_file:s0 "$out_vf" 2>/dev/null || true
    return 0
  fi
  rm -f "$tmp_vf"
  return 1
}

post_fs_data_dedicated() {
  if ! perm_list="$(strongbox_perm_paths)" || [ -z "$perm_list" ] || ! rm -rf "$MODDIR/system"; then
    rm -f "$FLAG"
    skip_feature failed overlay
    return
  fi
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    if ! mkdir -p "$MODDIR/system${p%/*}"; then
      rm -f "$FLAG"
      skip_feature failed overlay
      return
    fi
    if ! perm_action="$(strongbox_perm_xml "$p" classify)"; then
      rm -f "$FLAG"
      skip_feature failed manifest
      return
    fi
    if [ "$perm_action" = "whiteout" ]; then
      if ! ensure_whiteout "$MODDIR/system$p"; then
        rm -f "$FLAG"
        skip_feature failed overlay
        return
      fi
    elif ! filter_strongbox_xml "$p" "$MODDIR/system$p" perm; then
      rm -f "$FLAG"
      skip_feature failed manifest
      return
    fi
  done <<EOF
$perm_list
EOF

  if ! vintf_list="$(strongbox_find_vintf "$mode")" || [ -z "$vintf_list" ]; then
    rm -f "$FLAG"
    skip_feature failed manifest
    return
  fi
  while IFS= read -r vf; do
    if ! mkdir -p "$MODDIR/system${vf%/*}"; then
      rm -f "$FLAG"
      skip_feature failed overlay
      return
    fi
    if ! filter_strongbox_xml "$vf" "$MODDIR/system$vf"; then
      rm -f "$FLAG"
      skip_feature failed manifest
      return
    fi
  done <<EOF
$vintf_list
EOF

  # Also hide sibling SKU VINTF manifests (e.g. manifest_yupik.xml / manifest_shima.xml)
  # and dedicated *strongbox* HAL binaries/init rc files via overlay/whiteout (+ sus_path).
  extra_sus=""
  for vf in /vendor/etc/vintf/manifest_*.xml /odm/etc/vintf/manifest_*.xml; do
    [ -f "$vf" ] && [ -r "$vf" ] || continue
    case "
$vintf_list
" in
      *"
$vf
"*) continue ;;
    esac
    if strongbox_vintf_xml "$mode" "$vf" 2>/dev/null; then
      if mkdir -p "$MODDIR/system${vf%/*}" && filter_strongbox_xml "$vf" "$MODDIR/system$vf"; then
        extra_sus="${extra_sus}${vf}
"
      fi
    fi
  done
  for sp in /vendor/bin/hw/*strongbox* /vendor/etc/init/*strongbox*.rc /vendor/etc/init/hw/*strongbox*.rc /odm/bin/hw/*strongbox* /odm/etc/init/*strongbox*.rc; do
    [ -e "$sp" ] || continue
    if mkdir -p "$MODDIR/system${sp%/*}" && ensure_whiteout "$MODDIR/system$sp"; then
      extra_sus="${extra_sus}${sp}
"
    fi
  done

  chown 0:0 "$MODDIR/system" 2>/dev/null || true
  chmod 0755 "$MODDIR/system" 2>/dev/null || true
  "$BB" chcon u:object_r:system_file:s0 "$MODDIR/system" 2>/dev/null || true

  find "$MODDIR/system" -mindepth 1 -type d | while IFS= read -r d; do
    case "$d" in
      "$MODDIR/system/vendor"|"$MODDIR/system/vendor/etc"|"$MODDIR/system/vendor/bin"|"$MODDIR/system/vendor/bin/hw"|"$MODDIR/system/odm"|"$MODDIR/system/odm/bin"|"$MODDIR/system/odm/bin/hw")
        context=vendor_file ;;
      *) context=vendor_configs_file ;;
    esac
    chown 0:2000 "$d" 2>/dev/null || true
    chmod 0755 "$d" 2>/dev/null || true
    "$BB" chcon "u:object_r:$context:s0" "$d" 2>/dev/null || true
  done

  log "post-fs-data prepared successfully"
  if [ -x "$SUSFS" ]; then
    set --
    while IFS= read -r p; do
      [ -n "$p" ] || continue
      if [ -e "$p" ] && "$SUSFS" add_sus_path "$p" >> "$LOG" 2>&1; then
        set -- "$@" "$p"
      fi
    done <<EOF
$perm_list
$vintf_list
$extra_sus
EOF
    pin_sus_paths "$@"
    log "ksu_susfs add_sus_path applied ($#)"
  fi
  write_status pending ""
}

post_fs_data() {
  remove_managed_omk_wrapper
  rm -f "$APPLIED"
  mkdir -p "$STATE_DIR" || return 1
  [ ! -f "$LOG" ] || mv -f "$LOG" "$LOG.prev"
  : > "$LOG"
  chmod 0644 "$LOG"

  standalone="/data/adb/modules/disable_strongbox"
  omk_dir="/data/adb/modules/oh_my_keymint"
  if [ ! -f "$FLAG" ]; then
    skip_feature off
    return
  elif [ -f "$PENDING" ] && [ "$(cat "$PENDING")" != "$BOOT_ID" ]; then
    log "WARNING: previous boot did not complete; auto-disabling StrongBox toggle (anti-bootloop)"
    rm -f "$FLAG"
    skip_feature auto_off
    return
  elif [ "${KSU:-}" != "true" ]; then
    skip_feature unsupported root
    return
  elif [ -d "$standalone" ] && [ ! -f "$standalone/disable" ] && [ ! -f "$standalone/remove" ]; then
    skip_feature conflict module
    return
  elif ! detected="$(strongbox_detect_arch)"; then
    skip_feature unsupported device
    return
  elif [ "$1" != "1" ]; then
    skip_feature unsupported omk
    return
  elif [ "$(omk_wrapper_owner "$OMK_WRAPPER")" = "foreign" ]; then
    skip_feature conflict wrapper
    return
  elif [ ! -f "$omk_dir/keymint" ] && [ ! -f "$omk_dir/libs/arm64-v8a/keymint" ] &&
       [ ! -f "$omk_dir/libs/x86_64/keymint" ]; then
    rm -f "$FLAG"
    skip_feature failed omk_layout
    return
  elif [ ! -x "$MODDIR/bin/omk_db_clean" ] || [ ! -r "$MODDIR/lib/libomk_nosb.so" ]; then
    rm -f "$FLAG"
    skip_feature failed helpers
    return
  fi

  mode_tmp="$MODE_FILE.tmp.$$"
  if ! { printf '%s\n' "$detected" > "$mode_tmp" &&
         chmod 0644 "$mode_tmp" && mv -f "$mode_tmp" "$MODE_FILE" &&
         printf '%s\n' "$BOOT_ID" > "$PENDING"; }; then
    rm -f "$FLAG" "$mode_tmp"
    skip_feature failed overlay
    return
  fi
  chmod 0644 "$PENDING"
  log "armed boot.pending guard"

  IFS= read -r mode < "$MODE_FILE"
  if [ "$mode" != "aidl" ]; then
    post_fs_data_dedicated
    return
  fi

  if ! (
    mkdir -p \
      "$MODDIR/system/vendor/etc/permissions" \
      "$MODDIR/system/vendor/etc/vintf/manifest" || exit 1
    for p in "$PERMISSIONS_XML" "$CITADEL_XML" "$SHARESECRET_XML"; do
      ensure_whiteout "$MODDIR/system$p" || exit 1
    done
  ); then
    rm -f "$FLAG"
    skip_feature failed overlay
    return
  fi

  STOCK_MANIFEST="/vendor/etc/vintf/manifest.xml"
  OUT_MANIFEST="$MODDIR/system/vendor/etc/vintf/manifest.xml"
  if ! {
    [ -r "$STOCK_MANIFEST" ] &&
    if grep -qF "IRemotelyProvisionedComponent/strongbox" "$STOCK_MANIFEST"; then
      TMP_MANIFEST="$OUT_MANIFEST.tmp.$$"
      "$BB" awk '
        /<hal[ >]/ { in_hal = 1; buf = $0 ORS; next }
        in_hal {
          buf = buf $0 ORS
          if (/<\/hal>/) {
            if (index(buf, "IRemotelyProvisionedComponent/strongbox") == 0) printf "%s", buf
            in_hal = 0; buf = ""
          }
          next
        }
        { print }
      ' "$STOCK_MANIFEST" > "$TMP_MANIFEST" &&
      [ -s "$TMP_MANIFEST" ] &&
      grep -qF "<manifest" "$TMP_MANIFEST" &&
      grep -qF "</manifest>" "$TMP_MANIFEST" &&
      grep -qF "android.hardware.boot" "$TMP_MANIFEST" &&
      { grep -qF "IRemotelyProvisionedComponent/strongbox" "$TMP_MANIFEST"; [ "$?" -eq 1 ]; } &&
      [ "$(grep -cF '<fqname>' "$TMP_MANIFEST")" -eq "$(( $(grep -cF '<fqname>' "$STOCK_MANIFEST") - 1 ))" ] &&
      if "$BB" cmp -s "$TMP_MANIFEST" "$OUT_MANIFEST" 2>/dev/null; then
        rm -f "$TMP_MANIFEST"
      else
        mv -f "$TMP_MANIFEST" "$OUT_MANIFEST" && log "refreshed manifest.xml from stock vendor"
      fi
    elif [ "$?" -eq 1 ]; then
      rm -f "$OUT_MANIFEST"
    else
      false
    fi
  }; then
    log "WARNING: manifest.xml filter validation failed"
    rm -f "$FLAG"
    skip_feature failed manifest
    return
  fi

  chown 0:0 "$MODDIR/system" 2>/dev/null || true
  chmod 0755 "$MODDIR/system" 2>/dev/null || true
  "$BB" chcon u:object_r:system_file:s0 "$MODDIR/system" 2>/dev/null || true

  for d in "$MODDIR/system/vendor" "$MODDIR/system/vendor/etc"; do
    chown 0:2000 "$d" 2>/dev/null || true
    chmod 0755 "$d" 2>/dev/null || true
    "$BB" chcon u:object_r:vendor_file:s0 "$d" 2>/dev/null || true
  done

  for d in \
    "$MODDIR/system/vendor/etc/permissions" \
    "$MODDIR/system/vendor/etc/vintf" \
    "$MODDIR/system/vendor/etc/vintf/manifest"; do
    chown 0:2000 "$d" 2>/dev/null || true
    chmod 0755 "$d" 2>/dev/null || true
    "$BB" chcon u:object_r:vendor_configs_file:s0 "$d" 2>/dev/null || true
  done

  if [ -f "$OUT_MANIFEST" ]; then
    chown 0:0 "$OUT_MANIFEST" 2>/dev/null || true
    chmod 0644 "$OUT_MANIFEST" 2>/dev/null || true
    "$BB" chcon u:object_r:vendor_configs_file:s0 "$OUT_MANIFEST" 2>/dev/null || true
  fi

  log "post-fs-data prepared successfully"
  if [ -x "$SUSFS" ]; then
    set --
    for p in \
      "$PERMISSIONS_XML" \
      "$CITADEL_XML" \
      "$SHARESECRET_XML"; do
      if [ -e "$p" ] && "$SUSFS" add_sus_path "$p" >> "$LOG" 2>&1; then
        set -- "$@" "$p"
      fi
    done
    pin_sus_paths "$@"
    log "ksu_susfs add_sus_path applied ($#/3)"
  else
    log "NOTE: ksu_susfs not found; relying on mountify only"
  fi
  write_status pending ""
}

dedicated_vintf_status() {
  if ! vintf_files="$(find "$MODDIR/system" -type f -path '*/etc/vintf/*.xml')" ||
     [ -z "$vintf_files" ]; then
    printf '%s\n' unknown
    return
  fi
  result=off
  while IFS= read -r overlay; do
    stock="${overlay#"$MODDIR/system"}"
    if [ ! -r "$stock" ]; then
      result=unknown
    elif strongbox_vintf_xml "$mode" "$stock"; then
      printf '%s\n' ON
      return
    elif [ "$?" -ne 1 ]; then
      result=unknown
    fi
  done <<EOF
$vintf_files
EOF
  printf '%s\n' "$result"
}

post_mount() {
  [ "$(cat "$PENDING" 2>/dev/null)" = "$BOOT_ID" ] || return 0
  if ! { IFS= read -r mode && { IFS= read -r hal_svc || :; }; } 2>/dev/null < "$MODE_FILE"; then
    fail_mount mount
    return
  fi

  case "$mode" in
    hidl|keymint)
      if ! perm_overlays="$(find "$MODDIR/system" \( -type c -o -type f \) \
        \( -path '*/etc/permissions/*.xml' -o -path '*/etc/sysconfig/*.xml' \))" ||
         [ -z "$perm_overlays" ]; then
        fail_mount mount
        return
      fi
      while IFS= read -r overlay; do
        [ -n "$overlay" ] || continue
        stock="${overlay#"$MODDIR/system"}"
        if ! { if [ -c "$overlay" ]; then
                 [ ! -e "$stock" ]
               else
                 [ -r "$stock" ] && { strongbox_perm_xml "$stock"; [ "$?" -eq 1 ]; }
               fi; }; then
          fail_mount mount
          return
        fi
      done <<EOF
$perm_overlays
EOF
      if [ "$(dedicated_vintf_status)" != "off" ]; then
        fail_mount mount
        return
      fi
      if ! resolved_svc="$(strongbox_hal_service "$mode")" || [ "$resolved_svc" != "$hal_svc" ]; then
        fail_mount hal
        return
      fi

      /system/bin/setprop ctl.stop "$hal_svc"
      i=0
      while [ "$i" -lt 30 ]; do
        [ "$(/system/bin/getprop "init.svc.$hal_svc")" != "stopped" ] || break
        "$BB" usleep 100000 2>/dev/null || sleep 0.1
        i=$((i + 1))
      done
      if [ "$(/system/bin/getprop "init.svc.$hal_svc")" != "stopped" ]; then
        /system/bin/setprop ctl.start "$hal_svc"
        fail_mount hal
        return
      fi
      ;;
    aidl)
      [ -d "$MODDIR/system/vendor" ] || return 0
      for hidden in \
        "$PERMISSIONS_XML" \
        "$CITADEL_XML" \
        "$SHARESECRET_XML"; do
        if [ -e "$hidden" ]; then
          log "ERROR: $hidden still visible after mountify; aborting service changes"
          fail_mount mount
          return
        fi
      done

      if [ ! -r /vendor/etc/vintf/manifest.xml ] ||
         ! { grep -qF "IRemotelyProvisionedComponent/strongbox" /vendor/etc/vintf/manifest.xml; [ "$?" -eq 1 ]; }; then
        log "WARNING: manifest.xml overlay verification failed"
        fail_mount mount
        return
      fi
      log "verified /vendor/etc whiteouts and manifest.xml active"
      ;;
    *)
      fail_mount mount
      return
      ;;
  esac

  wrapper_tmp="$OMK_WRAPPER.tmp.$$"
  failure=wrapper
  if {
    mkdir -p /data/adb/omk &&
    cat <<'WEOF' > "$wrapper_tmp" &&
#!/system/bin/sh
# Managed by rkp_scope
OMK="/data/adb/modules/oh_my_keymint"
REAL_BIN=""
for cand in "$OMK/keymint" "$OMK/libs/arm64-v8a/keymint" "$OMK/libs/x86_64/keymint"; do
  if [ -f "$cand" ]; then
    chmod 0755 "$cand" 2>/dev/null || true
    REAL_BIN="$cand"
    break
  fi
done
[ -n "$REAL_BIN" ] || { rm -f "$0"; exit 127; }

MODDIR="/data/adb/modules/rkp_scope"
CLEANER="$MODDIR/bin/omk_db_clean"
PRELOAD="$MODDIR/lib/libomk_nosb.so"
if [ "$(cat /data/adb/rkp_scope/strongbox_off.applied 2>/dev/null)" = "$(cat /proc/sys/kernel/random/boot_id)" ] &&
   [ -r "$PRELOAD" ]; then
  [ -x "$CLEANER" ] && "$CLEANER" 2>/dev/null || true
  export LD_PRELOAD="${PRELOAD}${LD_PRELOAD:+:$LD_PRELOAD}"
fi
exec "$REAL_BIN" "$@"
WEOF
    chmod 0755 "$wrapper_tmp" &&
    chown 0:0 "$wrapper_tmp" &&
    "$BB" chcon u:object_r:system_file:s0 "$wrapper_tmp" &&
    [ "$(omk_wrapper_owner "$OMK_WRAPPER")" != "foreign" ]
  }; then
    clean_out="$("$MODDIR/bin/omk_db_clean" 2>&1)"
    clean_rc=$?
    [ -z "$clean_out" ] || log "$clean_out"
    if [ "$clean_rc" -ne 0 ]; then
      failure=db
    elif [ "$(omk_wrapper_owner "$OMK_WRAPPER")" != "foreign" ] &&
         mv -f "$wrapper_tmp" "$OMK_WRAPPER" &&
         printf '%s\n' "$BOOT_ID" > "$APPLIED" &&
         chmod 0644 "$APPLIED"; then
      failure=""
    fi
  fi
  if [ -n "$failure" ]; then
    rm -f "$wrapper_tmp" "$APPLIED"
    remove_managed_omk_wrapper
    [ "$mode" = "aidl" ] || /system/bin/setprop ctl.start "$hal_svc"
    fail_mount "$failure"
    return
  fi
  log "OMK keymint wrapper ensured"

  if [ "$mode" = "aidl" ]; then
    citadel_state="$(/system/bin/getprop init.svc.vendor.keymint-citadel 2>/dev/null)"
    citadel_pid="$(/system/bin/pidof android.hardware.security.keymint-service.citadel 2>/dev/null)"
    log "before stop: vendor.keymint-citadel state=$citadel_state pid=$citadel_pid"

    /system/bin/setprop ctl.stop vendor.keymint-citadel
    i=0
    while [ "$i" -lt 30 ]; do
      c_pid="$(/system/bin/pidof android.hardware.security.keymint-service.citadel 2>/dev/null)"
      c_state="$(/system/bin/getprop init.svc.vendor.keymint-citadel 2>/dev/null)"
      if [ -z "$c_pid" ] && [ "$c_state" = "stopped" ]; then
        break
      fi
      if [ "$i" -eq 20 ] && [ -n "$c_pid" ]; then
        log "vendor.keymint-citadel still alive (pid=$c_pid), sending SIGTERM"
        kill -TERM $c_pid 2>/dev/null || true
      fi
      "$BB" usleep 100000 2>/dev/null || sleep 1
      i=$((i + 1))
    done

    c_pid="$(/system/bin/pidof android.hardware.security.keymint-service.citadel 2>/dev/null)"
    c_state="$(/system/bin/getprop init.svc.vendor.keymint-citadel 2>/dev/null)"
    log "after stop: vendor.keymint-citadel state=$c_state pid=$c_pid"
    if [ -n "$c_pid" ] || [ "$c_state" != "stopped" ]; then
      log "ERROR: failed to stop vendor.keymint-citadel; skipping keystore2 restart"
      remove_managed_omk_wrapper
      rm -f "$APPLIED"
      fail_mount citadel
      return
    fi
  fi

  "$BB" usleep 200000 2>/dev/null || sleep 1

  old_ks_pid="$(/system/bin/pidof keystore2 2>/dev/null)"
  log "restarting keystore2 (old_pid=$old_ks_pid)"
  /system/bin/setprop ctl.stop keystore2

  i=0
  while [ "$i" -lt 30 ]; do
    k_pid="$(/system/bin/pidof keystore2 2>/dev/null)"
    k_state="$(/system/bin/getprop init.svc.keystore2 2>/dev/null)"
    if [ -z "$k_pid" ] && [ "$k_state" = "stopped" ]; then
      break
    fi
    "$BB" usleep 100000 2>/dev/null || sleep 1
    i=$((i + 1))
  done

  new_ks_pid=""
  for attempt in 1 2; do
    /system/bin/setprop ctl.start keystore2
    i=0
    while [ "$i" -lt 40 ]; do
      new_ks_pid="$(/system/bin/pidof keystore2 2>/dev/null)"
      k_state="$(/system/bin/getprop init.svc.keystore2 2>/dev/null)"
      if [ "$k_state" = "running" ] && [ -n "$new_ks_pid" ] && [ "$new_ks_pid" != "$old_ks_pid" ]; then
        break 2
      fi
      "$BB" usleep 100000 2>/dev/null || sleep 1
      i=$((i + 1))
    done
  done

  citadeld_state="$(/system/bin/getprop init.svc.vendor.citadeld 2>/dev/null)"
  log "post-mount done: keystore2 old_pid=$old_ks_pid new_pid=$new_ks_pid state=$k_state citadeld=$citadeld_state"
  if [ "$k_state" != "running" ] || [ -z "$new_ks_pid" ] || [ "$new_ks_pid" = "$old_ks_pid" ]; then
    if [ "$mode" != "aidl" ]; then
      rm -f "$APPLIED"
      remove_managed_omk_wrapper
      /system/bin/setprop ctl.start "$hal_svc"
    fi
    fail_mount keystore2
  fi
}

boot_completed() {
  state=""
  reason=""
  if grep -qxF "boot_id=$BOOT_ID" "$STATUS" 2>/dev/null; then
    state=$("$BB" sed -n 's/^state=//p' "$STATUS" 2>/dev/null)
    reason=$("$BB" sed -n 's/^reason=//p' "$STATUS" 2>/dev/null)
  fi
  if [ "$(cat "$PENDING" 2>/dev/null)" = "$BOOT_ID" ]; then
    rm -f "$PENDING"
    state="${state:-pending}"
  fi
  mode=""
  { IFS= read -r mode; IFS= read -r hal_svc; } 2>/dev/null < "$MODE_FILE"
  if [ -z "$mode" ] && [ ! -e "$CITADEL_XML" ]; then
    vintf_ok= pm_ok= sm_ok= citadel_state= ks_state= preload= write_status "${state:-off}" "$reason"
    return
  fi
  vintf_ok="off"
  if [ "$mode" = "hidl" ] || [ "$mode" = "keymint" ]; then
    vintf_ok="$(dedicated_vintf_status)"
  else
    [ -e "$CITADEL_XML" ] && vintf_ok="ON"
  fi

  pm_ok="off"
  if ! pm_features="$(/system/bin/pm list features 2>/dev/null)"; then
    pm_ok="unknown"
  elif printf '%s\n' "$pm_features" | grep -qF "android.hardware.strongbox_keystore"; then
    pm_ok="ON"
  fi

  sm_ok="off"
  if ! sm_services="$(/system/bin/service list 2>/dev/null)"; then
    sm_ok="unknown"
  elif printf '%s\n' "$sm_services" | grep -qF "IKeyMintDevice/strongbox"; then
    sm_ok="ON"
  fi

  if [ "$mode" = "hidl" ]; then
    hidl_services="$(/system/bin/lshal --types=b -i 2>/dev/null)"
    if printf '%s\n' "$hidl_services" | grep -qE 'IKeymasterDevice/strongbox([[:space:]]|$)'; then
      sm_ok="ON"
    elif printf '%s\n' "$hidl_services" | grep -qE 'IKeymasterDevice/default([[:space:]]|$)'; then
      sm_ok="off"
    else
      sm_ok="unknown"
    fi
  fi
  if [ "$mode" = "hidl" ] || [ "$mode" = "keymint" ]; then
    citadel_state=""
    if [ -n "$hal_svc" ]; then
      citadel_state="$(/system/bin/getprop "init.svc.$hal_svc")"
    fi
  else
    citadel_state="$(/system/bin/getprop init.svc.vendor.keymint-citadel)"
  fi
  ks_state="$(/system/bin/getprop init.svc.keystore2)"
  ks_pid="$(/system/bin/pidof keystore2)"
  preload="NONE"
  for pid in $(/system/bin/pidof keymint); do
    preload="INACTIVE"
    if grep -qsF "libomk_nosb.so" "/proc/$pid/maps"; then
      preload="ACTIVE"
      break
    fi
  done

  if [ "$state" = "pending" ]; then
    log "boot verified: VINTF=$vintf_ok, PM=$pm_ok, SM=$sm_ok, citadel=$citadel_state, ks2=$ks_state($ks_pid)"
    if [ "$vintf_ok" = "off" ] && [ "$pm_ok" = "off" ] && [ "$sm_ok" = "off" ] &&
       [ "$citadel_state" = "stopped" ] && [ "$ks_state" = "running" ] && [ "$preload" = "ACTIVE" ]; then
      state="active"
    else
      state="partial"
    fi
  fi
  write_status "${state:-off}" "$reason"
}

case "$phase" in
  post-fs-data) post_fs_data "$2" ;;
  post-mount) post_mount ;;
  boot-completed) boot_completed ;;
  cleanup)
    remove_managed_omk_wrapper
    if sus_pin_alive; then
      kill -TERM "-$pin_pid" 2>/dev/null
    fi
    rm -f "$FLAG" "$STATUS" "$PENDING" "$APPLIED" "$MODE_FILE" "$PIN" "$LOG" "$LOG.prev"
    ;;
esac
