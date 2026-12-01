#!/system/bin/sh
# Refresh installed Pixel package scope rules once PackageManagerService is up.

MODDIR="${0%/*}"

attempts=0
while [ "$attempts" -lt 60 ]; do
  [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && break
  sleep 2
  attempts=$((attempts + 1))
done
sleep 2

if [ -x /data/adb/ksu/bin/busybox ]; then
  /data/adb/ksu/bin/busybox sh "$MODDIR/post-fs-data.sh" --scan-apps >/dev/null 2>&1
else
  sh "$MODDIR/post-fs-data.sh" --scan-apps >/dev/null 2>&1
fi
