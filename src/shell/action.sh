#!/system/bin/sh
MODDIR="${0%/*}"
SB_OFF_STATUS="/data/adb/rkp_scope/strongbox_off.status"

rc=0
if [ -x /data/adb/ksu/bin/busybox ]; then
  /data/adb/ksu/bin/busybox sh "$MODDIR/post-fs-data.sh" --hot-apply || rc=$?
else
  sh "$MODDIR/post-fs-data.sh" --hot-apply || rc=$?
fi
if [ -r "$SB_OFF_STATUS" ]; then
  printf '\nStrongBox status\n'
  sed '/^time=/d' "$SB_OFF_STATUS"
fi
exit "$rc"
