#!/system/bin/sh
MODDIR="${0%/*}"
sh "$MODDIR/strongbox_off.sh" boot-completed
sh "$MODDIR/webui_ctrl.sh" rkpvb-sync >/dev/null 2>&1 || true
