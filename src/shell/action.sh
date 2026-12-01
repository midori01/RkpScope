#!/system/bin/sh
MODDIR="${0%/*}"

if [ -x /data/adb/ksu/bin/busybox ]; then
  exec /data/adb/ksu/bin/busybox sh "$MODDIR/post-fs-data.sh" --hot-apply
else
  exec sh "$MODDIR/post-fs-data.sh" --hot-apply
fi
