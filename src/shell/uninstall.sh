#!/system/bin/sh
MODDIR="${0%/*}"
OMK_CFG="/data/misc/keystore/omk/config.toml"
REAL_OMK_FILE="/data/adb/rkp_scope/real_omk_mfr"

# shellcheck source=asn1_rkp.sh
if [ -f "$MODDIR/asn1_rkp.sh" ]; then
  . "$MODDIR/asn1_rkp.sh"
  BUSYBOX_BIN=$(detect_busybox)
  if [ -f "$REAL_OMK_FILE" ] && [ -f "$OMK_CFG" ]; then
    orig=$(head -n 1 "$REAL_OMK_FILE" 2>/dev/null | tr -d '\r')
    if is_valid_mfr "$orig"; then
      omk_toml_set_mfr "$OMK_CFG" "$orig" 1 >/dev/null 2>&1 || true
    fi
  fi
fi

rm -rf /data/adb/rkp_scope
rm -f /dev/.rkp_scope_boot
