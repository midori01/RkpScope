#!/system/bin/sh
MODDIR="${0%/*}"
sh "$MODDIR/strongbox_off.sh" cleanup
OMK_CFG="/data/misc/keystore/omk/config.toml"
REAL_OMK_FILE="/data/adb/rkp_scope/real_omk_mfr"

omk_restore_failed=0
# shellcheck source=asn1_rkp.sh
if [ -f "$REAL_OMK_FILE" ] && [ ! -f "$OMK_CFG" ]; then
  omk_restore_failed=1
elif [ -f "$MODDIR/asn1_rkp.sh" ]; then
  . "$MODDIR/asn1_rkp.sh"
  BUSYBOX_BIN=$(detect_busybox)
  if [ -f "$REAL_OMK_FILE" ] && [ -f "$OMK_CFG" ]; then
    orig=$(head -n 1 "$REAL_OMK_FILE" 2>/dev/null | tr -d '\r')
    if [ "$orig" = "@absent" ] || is_valid_mfr "$orig"; then
      rc=0
      if [ "$orig" = "@absent" ]; then
        omk_toml_del_mfr "$OMK_CFG" >/dev/null 2>&1 || rc=$?
      else
        omk_toml_set_mfr "$OMK_CFG" "$orig" 1 >/dev/null 2>&1 || rc=$?
      fi
      case "$rc" in
        0|2) ;;
        *) omk_restore_failed=1 ;;
      esac
    fi
  fi
fi

keep_sb=0
[ -f /data/adb/rkp_scope/keybox_strongbox.xml.bak ] && keep_sb=1

if [ "$omk_restore_failed" = "1" ] || [ "$keep_sb" = "1" ]; then
  for entry in /data/adb/rkp_scope/* /data/adb/rkp_scope/.*; do
    base="${entry##*/}"
    case "$base" in
      .|..) continue ;;
      real_omk_mfr) [ "$omk_restore_failed" = "1" ] && continue ;;
      keybox_strongbox.xml.bak) [ "$keep_sb" = "1" ] && continue ;;
    esac
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    rm -rf "$entry"
  done
else
  rm -rf /data/adb/rkp_scope
fi
