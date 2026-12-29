#!/system/bin/sh
SKIPUNZIP=0

if [ "$ARCH" != "arm64" ]; then
  abort "! Only arm64-v8a is supported."
fi

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
set_perm "$MODPATH/post-mount.sh" 0 0 0755
set_perm "$MODPATH/boot-completed.sh" 0 0 0755
set_perm "$MODPATH/strongbox_off.sh" 0 0 0755
set_perm "$MODPATH/bin/omk_db_clean" 0 0 0755
set_perm "$MODPATH/bin/rkpctl" 0 0 0755
set_perm "$MODPATH/lib/libomk_nosb.so" 0 0 0644
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
set_perm "$MODPATH/webui_ctrl.sh" 0 0 0755
set_perm "$MODPATH/asn1_rkp.sh" 0 0 0644
[ -f "$MODPATH/zygisk/arm64-v8a.so" ] && set_perm "$MODPATH/zygisk/arm64-v8a.so" 0 0 0644

STATE_DIR="/data/adb/rkp_scope"
mkdir -p "$STATE_DIR" 2>/dev/null || true
chmod 0755 "$STATE_DIR" 2>/dev/null || true

# Seed stock_mfr from agreed read-only partition properties if runtime.state does not exist yet.
if [ ! -f "$STATE_DIR/runtime.state" ]; then
  v_ven=$(getprop ro.product.vendor.manufacturer 2>/dev/null | tr -d '\r')
  v_sys=$(getprop ro.product.system.manufacturer 2>/dev/null | tr -d '\r')
  stock_m=""
  [ -n "$v_ven" ] && [ "$v_ven" = "$v_sys" ] && stock_m="$v_ven"
  if [ -n "$stock_m" ]; then
    cat > "$STATE_DIR/runtime.state" <<EOF
version=1
active=0
provider=
rkp_mfr=
stock_mfr=$stock_m
stock_attest_mfr=$stock_m
spoof_vendor=0
debug=0
EOF
    chmod 0644 "$STATE_DIR/runtime.state" 2>/dev/null || true
  fi
fi

run_sh() {
  if [ -x /data/adb/ksu/bin/busybox ]; then
    /data/adb/ksu/bin/busybox sh "$@"
  else
    sh "$@"
  fi
}

# The Green RKP master switch is gone: keep it off for those who had turned it off.
if grep -q '^green_vbstate=0' "$STATE_DIR/user.conf" 2>/dev/null; then
  echo > "$STATE_DIR/user_green.list" && sed -i '/^green_vbstate=/d' "$STATE_DIR/user.conf"
fi

ui_print "- Scanning Pixel & GMS package scope..."
run_sh "$MODPATH/post-fs-data.sh" --scan-apps >/dev/null 2>&1 || true

ui_print "- Probing active RKP keybox..."
run_sh "$MODPATH/post-fs-data.sh" --dry-run | while IFS= read -r ln; do
  ui_print "  $ln"
done

LIVE_MODPATH="/data/adb/modules/rkp_scope"

# Puts the new WebUI and the scripts it calls into the running module. The
# native library and the StrongBox overlay stay as they are until the reboot.
refresh_live_module() (
  staged="$LIVE_MODPATH/.update"
  old="$LIVE_MODPATH/.old"
  items="webroot lkm bin/rkpctl kbtool.jar asn1_rkp.sh webui_ctrl.sh post-fs-data.sh
    strongbox_off.sh action.sh uninstall.sh detectors.list user_green.list user_stealth.list"
  cd "$MODPATH" && [ -s webroot/index.html ] && [ -s webroot/styles.css ] && [ -s webroot/app.js ] || exit 1
  rm -rf "$staged" "$old"
  mkdir -p "$staged/bin" "$old/bin" "$LIVE_MODPATH/bin" || exit 1
  rc=0
  for i in $items; do
    if [ "$i" = lkm ] && [ ! -d lkm ]; then
      mkdir "$staged/lkm"
    else
      cp -pR "$i" "$staged/$i"
    fi && { [ ! -e "$LIVE_MODPATH/$i" ] || cp -pR "$LIVE_MODPATH/$i" "$old/$i"; } || { rc=1; break; }
  done
  if [ "$rc" = 0 ]; then
    for i in $items; do
      { [ ! -d "$LIVE_MODPATH/$i" ] || rm -rf "${LIVE_MODPATH:?}/$i"; } &&
        mv -f "$staged/$i" "$LIVE_MODPATH/$i" || { rc=1; break; }
    done
    if [ "$rc" != 0 ]; then
      for i in $items; do
        rm -rf "${LIVE_MODPATH:?}/$i"
        [ ! -e "$old/$i" ] || mv "$old/$i" "$LIVE_MODPATH/$i" || cp -pR "$old/$i" "$LIVE_MODPATH/$i"
      done
    fi
  fi
  rm -rf "$staged" "$old"
  exit "$rc"
)

live=0
if [ "${BOOTMODE:-false}" = "true" ] && [ -f "$LIVE_MODPATH/zygisk/arm64-v8a.so" ] &&
   [ ! -f "$LIVE_MODPATH/disable" ] && [ ! -f "$LIVE_MODPATH/remove" ] &&
   [ -f "$STATE_DIR/boot.state" ] &&
   [ "$(head -n 1 "$STATE_DIR/boot.state")" = "$(cat /proc/sys/kernel/random/boot_id)" ]; then
  live=1
fi
if [ "$live" = 1 ] && [ "${KSU_HAS_HOT_INSTALL:-}" = "true" ] && [ ! -d "$LIVE_MODPATH/system" ] &&
   cmp -s "$LIVE_MODPATH/zygisk/arm64-v8a.so" "$MODPATH/zygisk/arm64-v8a.so"; then
  export MODULE_HOT_INSTALL_REQUEST=true
  export MODULE_HOT_RUN_SCRIPT=action.sh
  ui_print "- Native library unchanged. Hot install requested."
elif [ "$live" = 1 ] && refresh_live_module; then
  ui_print "- The new WebUI is ready now. Reboot to finish the update."
else
  ui_print "- Reboot to activate RKP Scope."
fi
