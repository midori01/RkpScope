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

ui_print "- Scanning Pixel & GMS package scope..."
run_sh "$MODPATH/post-fs-data.sh" --scan-apps >/dev/null 2>&1 || true

ui_print "- Probing active RKP keybox..."
run_sh "$MODPATH/post-fs-data.sh" --dry-run | while IFS= read -r ln; do
  ui_print "  $ln"
done

LIVE_MODPATH="/data/adb/modules/rkp_scope"
if [ "${KSU_HAS_HOT_INSTALL:-}" = "true" ] && [ "${BOOTMODE:-false}" = "true" ] &&
   [ -d "$LIVE_MODPATH" ] && [ ! -f "$LIVE_MODPATH/disable" ] &&
   [ ! -f "$LIVE_MODPATH/remove" ] && [ -f "$LIVE_MODPATH/zygisk/arm64-v8a.so" ] &&
   cmp -s "$LIVE_MODPATH/zygisk/arm64-v8a.so" "$MODPATH/zygisk/arm64-v8a.so" &&
   [ ! -d "$LIVE_MODPATH/system" ] &&
   [ -f "$STATE_DIR/boot.state" ] &&
   [ "$(head -n 1 "$STATE_DIR/boot.state")" = "$(cat /proc/sys/kernel/random/boot_id)" ]; then
  export MODULE_HOT_INSTALL_REQUEST=true
  export MODULE_HOT_RUN_SCRIPT=action.sh
  ui_print "- Native library unchanged. Hot install requested."
else
  ui_print "- Reboot to activate RKP Scope."
fi
