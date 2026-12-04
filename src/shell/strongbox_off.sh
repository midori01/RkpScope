#!/system/bin/sh
MODDIR="${0%/*}"
STATE_DIR="/data/adb/rkp_scope"
FLAG="$STATE_DIR/strongbox_off"
STATUS="$STATE_DIR/strongbox_off.status"
LOG="$STATE_DIR/strongbox_off.log"
PENDING="$STATE_DIR/strongbox_off.pending"
APPLIED="$STATE_DIR/strongbox_off.applied"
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

log() {
  printf '%s [%s] %s\n' "$(date +%H:%M:%S 2>/dev/null || echo boot)" "$phase" "$1" >> "$LOG"
}

write_status() {
  tmp="$STATUS.tmp.$$"
  printf 'state=%s\nreason=%s\nvintf=%s\npm=%s\nsm=%s\ncitadel=%s\nks2=%s\npreload=%s\ntime=%s\n' \
    "$1" "$2" "${vintf_ok:-}" "${pm_ok:-}" "${sm_ok:-}" "${citadel_state:-}" "${ks_state:-}" \
    "${preload:-}" "$(date +%s)" > "$tmp" &&
    chmod 0644 "$tmp" && mv -f "$tmp" "$STATUS" || rm -f "$tmp"
}

remove_managed_omk_wrapper() {
  if [ "$(omk_wrapper_owner "$OMK_WRAPPER")" = "rkp_scope" ]; then
    rm -f "$OMK_WRAPPER"
  fi
}

skip_feature() {
  rm -rf "$MODDIR/system"
  rm -f "$PENDING"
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
  elif [ ! -e "$CITADEL_XML" ] || [ ! -e "$PERMISSIONS_XML" ]; then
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

  if ! printf '%s\n' "$BOOT_ID" > "$PENDING"; then
    rm -f "$FLAG"
    skip_feature failed overlay
    return
  fi
  chmod 0644 "$PENDING"
  log "armed boot.pending guard"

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
    sus_cnt=0
    for p in \
      "$PERMISSIONS_XML" \
      "$CITADEL_XML" \
      "$SHARESECRET_XML"; do
      if [ -e "$p" ] && "$SUSFS" add_sus_path "$p" >> "$LOG" 2>&1; then
        sus_cnt=$((sus_cnt + 1))
      fi
    done
    log "ksu_susfs add_sus_path applied ($sus_cnt/3)"
  else
    log "NOTE: ksu_susfs not found; relying on mountify only"
  fi
  write_status pending ""
}

post_mount() {
  [ "$(cat "$PENDING" 2>/dev/null)" = "$BOOT_ID" ] && [ -d "$MODDIR/system/vendor" ] || return 0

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
    fail_mount "$failure"
    return
  fi
  log "OMK keymint wrapper ensured"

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
    fail_mount keystore2
  fi
}

boot_completed() {
  state=$("$BB" sed -n 's/^state=//p' "$STATUS" 2>/dev/null)
  reason=$("$BB" sed -n 's/^reason=//p' "$STATUS" 2>/dev/null)
  if [ "$(cat "$PENDING" 2>/dev/null)" = "$BOOT_ID" ]; then
    rm -f "$PENDING"
    state="${state:-pending}"
  fi
  vintf_ok="off"
  [ -e "$CITADEL_XML" ] && vintf_ok="ON"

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

  citadel_state="$(/system/bin/getprop init.svc.vendor.keymint-citadel)"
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
    rm -f "$FLAG" "$STATUS" "$PENDING" "$APPLIED" "$LOG" "$LOG.prev"
    ;;
esac
