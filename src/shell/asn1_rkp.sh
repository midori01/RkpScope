# POSIX / BusyBox helpers for RKP inspection and OMK TOML edits.
# Parsing itself lives in the rkpctl binary, which shares its code with the
# Zygisk companion.
RKPCTL="${RKP_RKPCTL:-${MODDIR:-}/bin/rkpctl}"

rkpctl_ready() {
  "$RKPCTL" check 2>/dev/null
}

detect_busybox() {
  for cand in /data/adb/ksu/bin/busybox /data/adb/ap/bin/busybox /data/adb/magisk/busybox; do
    if [ -x "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  command -v busybox 2>/dev/null || true
}

run_awk() {
  if [ -n "${BUSYBOX_BIN:-}" ]; then
    "$BUSYBOX_BIN" awk "$@"
  else
    awk "$@"
  fi
}

is_valid_mfr() {
  [ -n "$1" ] || return 1
  [ "${#1}" -le 48 ] || return 1
  case "$1" in
    *[!A-Za-z0-9._\ -]*) return 1 ;;
  esac
  return 0
}

# Reads the manufacturer (CBOR map key 3) from the RKP ProvisioningInfo
# extension (OID 1.3.6.1.4.1.11129.2.1.30) of a keybox's certificates.
# Outputs:
#   "RKP:<manufacturer>"  RKP extension with non-empty text map[3]
#   "RKP:"                RKP extension present without map[3]
#   ""                    no RKP extension present
extract_keybox_rkp_mfr() {
  [ -r "$1" ] || return 0
  "$RKPCTL" keybox-rkp "$1"
}

omk_toml_get_mfr() {
  "$RKPCTL" omk-mfr get "$1"
}

omk_toml_mfr_count() {
  "$RKPCTL" omk-mfr count "$1"
}

# Updates [device].manufacturer in OMK config.toml atomically.
# Returns: 0 = updated, 2 = already matching, 1 = error.
omk_toml_set_mfr() {
  is_valid_mfr "$2" || return 1
  omk_toml_edit_mfr "$1" "$2" "${3:-1}"
}

# Returns: 0 = removed, 2 = nothing to remove, 1 = error.
omk_toml_del_mfr() {
  omk_toml_edit_mfr "$1" "" 1
}

omk_preserve_metadata() (
  metadata=$(stat -c '%u:%g %a' "$1" 2>/dev/null) || return 1
  chown "${metadata% *}" "$2" 2>/dev/null || true
  chmod "${metadata##* }" "$2" 2>/dev/null || true
  staged_metadata=$(stat -c '%u:%g %a' "$2" 2>/dev/null) || return 1
  [ "$metadata" = "$staged_metadata" ] || return 1
  [ "$3" = "1" ] || return 0

  context=$(stat -c %C "$1" 2>/dev/null) || context=""
  case "$context" in
    ""|\?)
      chcon "u:object_r:keystore_data_file:s0" "$2" 2>/dev/null || true
      ;;
    *)
      chcon "$context" "$2" 2>/dev/null || true
      staged_context=$(stat -c %C "$2" 2>/dev/null) || return 1
      [ "$context" = "$staged_context" ]
      ;;
  esac
)

omk_toml_edit_mfr() {
  cfg="$1"
  new_mfr="$2"
  preserve_selinux="$3"
  [ -f "$cfg" ] || return 1

  cur_cnt=$(omk_toml_mfr_count "$cfg" 2>/dev/null) || return 1
  if [ -z "$new_mfr" ]; then
    want_cnt=0
    [ "$cur_cnt" = "0" ] && return 2
  else
    want_cnt=1
    [ "$cur_cnt" = "1" ] && [ "$(omk_toml_get_mfr "$cfg" 2>/dev/null)" = "$new_mfr" ] && return 2
  fi

  tmp="${cfg}.rkpscope.tmp.$$"
  if ! "$RKPCTL" omk-edit "$cfg" ${new_mfr:+"$new_mfr"} > "$tmp"; then
    rm -f "$tmp"
    return 1
  fi

  tmp_cnt=$(omk_toml_mfr_count "$tmp" 2>/dev/null) || { rm -f "$tmp"; return 1; }
  if [ "$tmp_cnt" != "$want_cnt" ] || { [ "$want_cnt" = "1" ] && [ "$(omk_toml_get_mfr "$tmp" 2>/dev/null)" != "$new_mfr" ]; }; then
    rm -f "$tmp"
    return 1
  fi

  omk_preserve_metadata "$cfg" "$tmp" "$preserve_selinux" || { rm -f "$tmp"; return 1; }
  mv -f "$tmp" "$cfg" || { rm -f "$tmp"; return 1; }
  return 0
}

omk_wrapper_owner() {
  if [ -f "$1" ] && [ ! -L "$1" ]; then
    case "$(sed -n '2p;2q' "$1")" in
      '# Managed by rkp_scope') printf '%s\n' rkp_scope; return ;;
      '# Managed by disable_strongbox module') printf '%s\n' disable_strongbox; return ;;
    esac
  fi
  if [ -e "$1" ] || [ -L "$1" ]; then
    printf '%s\n' foreign
  fi
}

eval_omk_strongbox_gating() {
  sb_prov=${1-$(read_state_field "provider")}
  if [ "$sb_prov" != "omk" ]; then
    sb_omk=0
    sb_omk_reason="provider"
  elif [ ! -d "$OMK_MOD_DIR" ] || [ -f "$OMK_MOD_DIR/disable" ] || [ -f "$OMK_MOD_DIR/remove" ]; then
    sb_omk=0
    sb_omk_reason="module"
  elif [ ! -d "$OMK_DIR" ]; then
    sb_omk=0
    sb_omk_reason="dir"
  else
    sb_omk=1
    sb_omk_reason="none"
  fi
}

# Serializes alignment and keybox edits with a kernel flock on fd 9.
# Returns 0 when locked (or when no flock tool exists), 1 on timeout.
rkp_lock_acquire() {
  lk_wait="${1:-30}"
  lk_dir="${STATE_DIR:-/data/adb/rkp_scope}"
  [ -d "$lk_dir" ] && [ -w "$lk_dir" ] || return 0
  if command -v flock >/dev/null 2>&1; then
    lk_cmd="flock"
  elif [ -n "${BUSYBOX_BIN:-}" ] && "$BUSYBOX_BIN" --list 2>/dev/null | grep -qx flock; then
    lk_cmd="$BUSYBOX_BIN flock"
  else
    return 0
  fi
  { command exec 9>"$lk_dir/.align.lock"; } 2>/dev/null || return 0
  chmod 0644 "$lk_dir/.align.lock" 2>/dev/null
  lk_i=0
  while ! $lk_cmd -n 9 9>&9 2>/dev/null; do
    if [ "$lk_i" -ge "$lk_wait" ]; then
      exec 9>&-
      return 1
    fi
    sleep 1
    lk_i=$((lk_i + 1))
  done
  return 0
}

rkp_lock_release() {
  exec 9>&-
}

strongbox_vintf_candidates() {
  root="/$1/etc/vintf"
  case "$1" in
    vendor) sku=$(/system/bin/getprop ro.boot.product.vendor.sku) ;;
    odm) sku=$(/system/bin/getprop ro.boot.product.hardware.sku) ;;
  esac
  if [ -n "$sku" ] && [ -f "$root/manifest_${sku}.xml" ]; then
    printf '%s\n' "$root/manifest_${sku}.xml"
  elif [ -f "$root/manifest.xml" ]; then
    printf '%s\n' "$root/manifest.xml"
  fi
  for f in "$root"/manifest/*.xml; do
    [ -f "$f" ] && printf '%s\n' "$f"
  done
}

strongbox_perm_xml() {
  final_nl=1
  if [ "${2:-}" = "filter" ]; then
    final_nl="$(tail -c 1 "$1" | wc -l)"
  fi
  case "$1" in
    */etc/sysconfig/*) sysconfig=1 ;;
    *) sysconfig=0 ;;
  esac
  run_awk -v action="${2:-}" -v final_nl="$final_nl" -v sysconfig="$sysconfig" '
    function without_comments(text) {
      gsub(comment, "", text)
      return text
    }
    function openings(text) {
      text = without_comments(text)
      return gsub(/<[a-zA-Z]/, "", text)
    }
    { xml = xml $0 ORS }
    END {
      comment = "<!--([^-]|-[^-])*-->"
      text = without_comments(xml)
      if (text ~ /<feature[[:space:]][^<>]*&[^<>]*>/ ||
          text ~ /<feature([[:space:]][^<>]*)?>[^<]*&[^<]*<\/feature[[:space:]]*>/) exit 2
      value = "(\"[^\"<>]*\"|\047[^\047<>]*\047)"
      element = "[a-zA-Z_][a-zA-Z0-9_.:-]*"
      attr = "[[:space:]]+" element "[[:space:]]*=[[:space:]]*" value
      name = "[[:space:]]+name[[:space:]]*=[[:space:]]*(\"android[.]hardware[.]strongbox_keystore\"|\047android[.]hardware[.]strongbox_keystore\047)"
      target = "<feature(" attr ")*" name
      if (text !~ target) exit 1
      if (!action) exit 0

      if (!final_nl) xml = substr(xml, 1, length(xml) - 1)
      rest = xml
      tags = comment "|<\\?[^?]*\\?>|<" element "(" attr ")*[[:space:]]*/?>|</" element "[[:space:]]*>"
      while (match(rest, tags)) {
        prefix = substr(rest, 1, RSTART - 1)
        if (prefix ~ /</ || (!depth && prefix ~ /[^[:space:]]/)) exit 2
        out = out prefix
        tag = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        elem = tag
        sub(/^<\/?/, "", elem)
        sub(/[[:space:]\/>].*$/, "", elem)
        if (tag ~ ("^" target)) {
          attrs = tag
          gsub(value, "", attrs)
          if (depth != 1 || gsub(/[[:space:]]+name[[:space:]]*=/, "", attrs) != 1) exit 2
          if (tag !~ /\/>$/) {
            if (!match(rest, ("^([[:space:]]|" comment ")*</feature[[:space:]]*>"))) exit 2
            rest = substr(rest, RLENGTH + 1)
          }
          removed++
          continue
        }
        if (tag ~ /^<\//) {
          if (!depth || stack[depth--] != elem) exit 2
        } else if (tag !~ /^<(!--|\?)/) {
          if (!depth) {
            if (root || (elem != "permissions" && elem != "config") || tag ~ /\/>$/) exit 2
            root = elem
          }
          if (depth == 1) mixed = 1
          if (tag !~ /\/>$/) stack[++depth] = elem
        }
        out = out tag
      }
      if (!removed || depth || rest ~ /[^[:space:]]/) exit 2
      out = out rest
      kept = openings(out)
      if (without_comments(out) ~ target || kept != openings(xml) - removed ||
          (mixed && root != "permissions" && !sysconfig)) exit 2
      if (action == "classify") print (mixed ? "filter" : "whiteout")
      else printf "%s", out
    }
  ' "$1"
}

strongbox_perm_paths() {
  vendor_sku=$(/system/bin/getprop ro.boot.product.vendor.sku)
  odm_sku=$(/system/bin/getprop ro.boot.product.hardware.sku)
  set -- /vendor/etc/permissions/*.xml /odm/etc/permissions/*.xml \
    /vendor/etc/sysconfig/*.xml /odm/etc/sysconfig/*.xml
  if [ -n "$vendor_sku" ]; then
    set -- "$@" "/vendor/etc/permissions/sku_$vendor_sku"/*.xml \
      "/vendor/etc/sysconfig/sku_$vendor_sku"/*.xml
  fi
  if [ -n "$odm_sku" ]; then
    set -- "$@" "/odm/etc/permissions/sku_$odm_sku"/*.xml \
      "/odm/etc/sysconfig/sku_$odm_sku"/*.xml
  fi
  for f do
    [ -f "$f" ] || continue
    [ -r "$f" ] || return 1
    if strongbox_perm_xml "$f"; then
      printf '%s\n' "$f"
    elif [ "$?" -ne 1 ]; then
      return 1
    fi
  done
}

strongbox_vintf_xml() {
  run_awk -v kind="$1" -v action="${3:-}" '
    BEGIN {
      comment = "<!--([^-]|-[^-])*-->"
      tags = comment "|<\\?[^?]*\\?>|</?[[:alpha:]_][[:alnum:]_.:-]*([^<>\"\\047]|\"[^\"<]*\"|\\047[^\\047<]*\\047)*>"
      open_hal = "<hal([[:space:]][^>]*)?>"
      close_hal = "</hal[[:space:]]*>"
      instance = "<instance[[:space:]]*>[[:space:]]*strongbox[[:space:]]*</instance[[:space:]]*>"
      fqname = "<fqname[[:space:]]*>[^<]*/strongbox[[:space:]]*</fqname[[:space:]]*>"
      hidl_fqname = "<fqname[[:space:]]*>[^<]*IKeymasterDevice/strongbox[[:space:]]*</fqname[[:space:]]*>"
      strongbox_entry = instance "|" (kind == "hidl" ? hidl_fqname : fqname)
      entries = "<(instance|fqname)[[:space:]]*>"
      close_interface = "</interface[[:space:]]*>"
      package_name = kind == "hidl" ? "android[.]hardware[.]keymaster" : "android[.]hardware[.]security[.](keymint|sharedsecret)"
      package_name = "<name[[:space:]]*>[[:space:]]*" package_name "[[:space:]]*</name[[:space:]]*>"
    }
    function count_entries(xml) {
      gsub(comment, "", xml)
      gsub(instance "|" fqname, "", xml)
      return gsub(entries, "", xml)
    }
    function keymint_device(text, part) {
      if (text ~ /<fqname[[:space:]]*>[[:space:]]*IKeyMintDevice\/strongbox[[:space:]]*<\/fqname[[:space:]]*>/) return 1
      while (match(text, /<interface[[:space:]]*>/)) {
        text = substr(text, RSTART + RLENGTH)
        if (!match(text, close_interface)) return 0
        part = substr(text, 1, RSTART - 1)
        text = substr(text, RSTART + RLENGTH)
        if (part ~ /<name[[:space:]]*>[[:space:]]*IKeyMintDevice[[:space:]]*<\/name[[:space:]]*>/ && part ~ instance) return 1
      }
    }
    function valid_manifest(text, prefix, tag, name, stack, depth, root) {
      while (match(text, tags)) {
        prefix = substr(text, 1, RSTART - 1)
        if (prefix ~ /</ || (!depth && prefix ~ /[^[:space:]]/)) return 0
        tag = substr(text, RSTART, RLENGTH)
        text = substr(text, RSTART + RLENGTH)
        if (tag ~ /^<(!--|\?)/) continue
        name = tag
        sub(/^<\/?/, "", name)
        sub(/[[:space:]\/>].*$/, "", name)
        if (tag ~ /^<\//) {
          if (!depth || stack[depth--] != name) return 0
        } else {
          if (!depth && (++root != 1 || name != "manifest")) return 0
          if (name == "hal" && depth != 1) return 0
          if (tag !~ /\/>$/) stack[++depth] = name
        }
      }
      return root == 1 && !depth && text !~ /[^[:space:]]/
    }
    { xml = xml $0 ORS }
    END {
      if (!valid_manifest(xml)) exit 2
      rest = xml
      while (match(rest, comment "|" open_hal)) {
        tag = substr(rest, RSTART, RLENGTH)
        out = out substr(rest, 1, RSTART - 1)
        rest = substr(rest, RSTART + RLENGTH)
        if (tag ~ /^<!--/ || tag ~ /\/>$/) {
          out = out tag
          continue
        }
        opening = tag
        hal = tag
        do {
          if (!match(rest, comment "|" close_hal)) exit 2
          tag = substr(rest, RSTART, RLENGTH)
          hal = hal substr(rest, 1, RSTART + RLENGTH - 1)
          rest = substr(rest, RSTART + RLENGTH)
        } while (tag ~ /^<!--/)
        text = hal
        gsub(comment, "", text)
        if (text ~ package_name) {
          body = text
          gsub(tags, "", body)
          if (index(body, "&") || text !~ ("^" open_hal "[[:space:]]*" package_name) ||
              text ~ /<(instance|fqname)[[:space:]]+[^[:space:]>]/) exit 2
          if (text ~ strongbox_entry &&
              opening ~ /[[:space:]](format|override)[[:space:]]*=[[:space:]]*["\047][^"\047]*&/) exit 2
        } else if (text ~ ("^" open_hal "[[:space:]]*<name[[:space:]]*>[^<]*&") &&
            (text ~ strongbox_entry || text ~ /<(instance|fqname)[[:space:]]*>[^<]*&/)) exit 2
        if (kind == "hidl") {
          target = text ~ package_name && text ~ strongbox_entry
        } else {
          target = opening ~ /^<hal([[:space:]][^>]*)?[[:space:]]format[[:space:]]*=[[:space:]]*["\047]aidl["\047]/ &&
                   text ~ package_name &&
                   text ~ strongbox_entry
          if (target && action == "device" &&
              (text !~ /<name[[:space:]]*>[[:space:]]*android\.hardware\.security\.keymint[[:space:]]*<\/name[[:space:]]*>/ ||
               !keymint_device(text))) target = 0
        }
        if (target) {
          found = 1
          if (action == "filter") {
            gsub(instance "|" fqname, "", text)
            if (text !~ entries) {
              if (opening ~ /[[:space:]]override[[:space:]]*=[[:space:]]*["\047]true["\047]/) exit 2
              continue
            }
            gsub(/<interface[[:space:]]*>[[:space:]]*<name[[:space:]]*>[^<]*<\/name[[:space:]]*>[[:space:]]*<\/interface[[:space:]]*>/, "", text)
            hal = text
          }
        }
        out = out hal
      }
      out = out rest
      if (!valid_manifest(out)) exit 2
      if (action != "filter") exit !found
      if (count_entries(out) != count_entries(xml)) exit 2
      printf "%s", out
    }
  ' "$2"
}

strongbox_find_vintf() {
  case "${2:-}" in
    legacy) files="$(printf '%s\n' /vendor/manifest.xml /odm/etc/manifest.xml /odm/etc/manifest_*.xml)" ;;
    odm) files="$(strongbox_vintf_candidates odm)" ;;
    *)
      files="$(
        strongbox_vintf_candidates vendor
        if [ "$1" = "keymint" ]; then
          strongbox_vintf_candidates odm
        fi
      )" ;;
  esac
  while IFS= read -r vf; do
    [ -f "$vf" ] || continue
    [ -r "$vf" ] || return 1
    if strongbox_vintf_xml "$1" "$vf" "${2:-}"; then
      printf '%s\n' "$vf"
    elif [ "$?" -ne 1 ]; then
      return 1
    fi
  done <<EOF
$files
EOF
}

strongbox_hal_service() {
  case "$1" in
    hidl) binary=keymaster ;;
    keymint) binary=keymint ;;
  esac
  set --
  for rc in /vendor/etc/init/*.rc /vendor/etc/init/hw/*.rc /odm/etc/init/*.rc /odm/etc/init/hw/*.rc; do
    [ -r "$rc" ] && set -- "$@" "$rc"
  done
  [ "$#" -gt 0 ] || return 1
  candidates=$(run_awk -v binary="$binary" '
    function finish() {
      if (name != "" && index(path, binary)) {
        if (index(path, "strongbox")) {
          strongbox[name] = 1
          if (blocked || !early) unsafe[name] = 1
        } else if (binary == "keymaster") {
          tee[name] = 1
        }
      }
      name = ""
    }
    FNR == 1 {
      if (continued) exit 1
      finish()
    }
    {
      sub(/\r$/, "")
      if (continued) {
        sub(/^[ \t]*/, "")
        $0 = joined $0
      }
      code = $0
      gsub(/"[^"]*"/, "", code)
      continued = code !~ /(^|[ \t])#/ && code !~ /"/ && match($0, /\\+$/) && RLENGTH % 2
      if (continued) {
        joined = substr($0, 1, length($0) - 1)
        next
      }
    }
    $1 == "service" || $1 == "on" || $1 == "import" {
      finish()
      if ($1 == "service") {
        name = $2
        gsub(/^"|"$/, "", name)
        defs[name]++
        path = $3
        sub(/^.*\//, "", path)
        early = blocked = 0
      }
      next
    }
    name != "" && ($1 == "disabled" || $1 == "oneshot" || $1 == "override") { blocked = 1 }
    name != "" && $1 == "class" {
      early = 0
      for (i = 2; i <= NF && $i !~ /^#/; i++) {
        if ($i == "early_hal" || $i == "\"early_hal\"") early = 1
      }
    }
    END {
      if (continued) exit 1
      finish()
      for (name in strongbox) {
        if (unsafe[name] || defs[name] != 1) exit 1
        print "sb:" name
      }
      for (name in tee) print "tee:" name
    }
  ' "$@") || return 1
  svc=""
  tees=""
  for entry in $candidates; do
    name="${entry#*:}"
    state="$(/system/bin/getprop "init.svc.$name")"
    case "$entry" in
      sb:*)
        [ -n "$state" ] || continue
        [ -z "$svc" ] || return 1
        svc="$name" ;;
      tee:*)
        [ "$state" != "running" ] || tees="$tees $name" ;;
    esac
  done
  [ -n "$svc" ] || return 1
  if [ "$binary" = "keymaster" ]; then
    for name in $tees; do
      if [ "$name" != "$svc" ]; then
        printf '%s\n' "$svc"
        return 0
      fi
    done
    return 1
  fi
  printf '%s\n' "$svc"
}

strongbox_detect_hidl() {
  svc="$(strongbox_hal_service hidl)" &&
    odm_files="$(strongbox_find_vintf hidl odm)" &&
    legacy="$(strongbox_find_vintf hidl legacy)" &&
    vendor_files="$(strongbox_find_vintf hidl)" || return 1
  [ -z "$odm_files$legacy" ] && [ -n "$vendor_files" ] || return 1
  printf '%s\n' hidl "$svc"
}

strongbox_detect_arch() {
  if [ -e "/vendor/etc/vintf/manifest/android.hardware.security.keymint-service-v3.citadel.xml" ] &&
     [ -e "/vendor/etc/permissions/android.hardware.strongbox_keystore_v3.xml" ]; then
    printf '%s\n' "aidl"
    return 0
  fi
  if ! detected="$(strongbox_detect_hidl)"; then
    svc="$(strongbox_hal_service keymint)" &&
      legacy="$(strongbox_find_vintf keymint legacy)" &&
      vintf="$(strongbox_find_vintf keymint device)" || return 1
    [ -z "$legacy" ] && [ -n "$vintf" ] || return 1
    sb_pid="$(/system/bin/dumpsys --pid android.hardware.security.keymint.IKeyMintDevice/strongbox 2>/dev/null)" &&
      tee_pid="$(/system/bin/dumpsys --pid android.hardware.security.keymint.IKeyMintDevice/default 2>/dev/null)" || return 1
    case "$sb_pid:$tee_pid" in
      *[!0-9:]*|:*|*:|0:*|*:0) return 1 ;;
    esac
    [ "$sb_pid" = "$(/system/bin/getprop "init.svc_debug_pid.$svc")" ] &&
      [ "$sb_pid" != "$tee_pid" ] || return 1
    detected="$(printf '%s\n' keymint "$svc")"
  fi
  perms="$(strongbox_perm_paths)" && [ -n "$perms" ] || return 1
  printf '%s\n' "$detected"
}
