#!/system/bin/sh
# POSIX shell backend for the RKP Scope WebUI.

MODDIR="${RKP_MODDIR:-${0%/*}}"
STATE_DIR="${RKP_STATE_DIR:-/data/adb/rkp_scope}"
CONF_FILE="$STATE_DIR/user.conf"
STATE_FILE="$STATE_DIR/runtime.state"
RULES_FILE="$STATE_DIR/scope.rules"
FULL_LIST="$STATE_DIR/user_full.list"
STEALTH_LIST="$STATE_DIR/user_stealth.list"
KEEP_LIST="$STATE_DIR/user_keep.list"
GREEN_LIST="$STATE_DIR/user_green.list"
DETECTORS_FILE="$STATE_DIR/detectors.list"
MOD_DETECTORS="$MODDIR/detectors.list"
MOD_GREEN="$MODDIR/user_green.list"
RKPVB_TARGETS="${RKP_RKPVB_TARGETS:-/proc/rkpvb/targets}"
RKPVB_ENABLE="${RKP_RKPVB_ENABLE:-/proc/rkpvb/enable}"
RKPVB_STATUS="${RKP_RKPVB_STATUS:-/proc/rkpvb/status}"
RKPVB_PROC_DIR="${RKP_RKPVB_PROC_DIR:-/proc/rkpvb}"
RKPVB_CONFIG_GZ="${RKP_RKPVB_CONFIG_GZ:-/proc/config.gz}"
RKPVB_MODULES="${RKP_RKPVB_MODULES:-/proc/modules}"
RKPVB_SYS_MODULE="${RKP_RKPVB_SYS_MODULE:-/sys/module/rkpvb}"
RKPVB_BOOT_ID="${RKP_RKPVB_BOOT_ID:-/proc/sys/kernel/random/boot_id}"
RKPVB_UNAME_R="${RKP_RKPVB_UNAME_R:-}"
RKPVB_LKM_DIR="${RKP_RKPVB_LKM_DIR:-$MODDIR/lkm}"
RKPVB_INSMOD="${RKP_RKPVB_INSMOD:-/system/bin/insmod}"
RKPVB_RMMOD="${RKP_RKPVB_RMMOD:-/system/bin/rmmod}"
RKPVB_AUTOLOAD_FLAG="$STATE_DIR/rkpvb_lkm_autoload"
RKPVB_BOOTING_FLAG="$STATE_DIR/.rkpvb_lkm_booting"
RKPVB_SAFE_FLAG="$STATE_DIR/rkpvb_lkm_safe"
COMPANION_LOG="$STATE_DIR/companion.log"
STATUS_LOG="$MODDIR/status.log"
MODPROP="$MODDIR/module.prop"

OMK_DIR="${RKP_OMK_DIR:-/data/misc/keystore/omk}"
OMK_MOD_DIR="${RKP_OMK_MOD_DIR:-/data/adb/modules/oh_my_keymint}"
OMK_CFG="${RKP_OMK_CFG:-$OMK_DIR/config.toml}"
OMK_INJ="${RKP_OMK_INJ:-$OMK_DIR/injector.toml}"
SB_KEYBOX="$OMK_DIR/keybox_strongbox.xml"
SB_BACKUP="$STATE_DIR/keybox_strongbox.xml.bak"
SB_OFF_FLAG="$STATE_DIR/strongbox_off"
SB_OFF_STATUS="$STATE_DIR/strongbox_off.status"
REVOCATION_LAST="$STATE_DIR/revocation.last"
KB_JAR="$MODDIR/kbtool.jar"
TS_TARGET="${RKP_TS_TARGET:-/data/adb/tricky_store/target.txt}"
TEE_TARGET="${RKP_TEE_TARGET:-/data/adb/teesim/target.txt}"

# shellcheck source=asn1_rkp.sh
if [ -f "$MODDIR/asn1_rkp.sh" ]; then
  . "$MODDIR/asn1_rkp.sh"
  BUSYBOX_BIN=$(detect_busybox)
else
  BUSYBOX_BIN=""
  run_awk() { awk "$@"; }
fi

ensure_state_dir() {
  [ -d "$STATE_DIR" ] || mkdir -p "$STATE_DIR" 2>/dev/null || return 1
  chmod 0755 "$STATE_DIR" 2>/dev/null || true
}

write_file_atomic() {
  dest="$1"
  body="$2"
  mode="${3:-0644}"
  [ -d "$dest" ] && return 1
  tmp="${dest}.tmp.$$"
  if printf '%s' "$body" > "$tmp" 2>/dev/null; then
    chmod "$mode" "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$dest" || { rm -f "$tmp"; return 1; }
  else
    rm -f "$tmp"
    return 1
  fi
}

is_valid_pkg() {
  pkg="$1"
  [ -n "$pkg" ] || return 1
  [ "${#pkg}" -le 192 ] || return 1
  case "$pkg" in
    *..*|.*|*.|-*) return 1 ;;
    *[!A-Za-z0-9._-]*) return 1 ;;
    *.*) ;;
    *) return 1 ;;
  esac
  return 0
}

rewrite_green_list() {
  src="$1"
  target="$2"
  mode="$3"
  ensure_state_dir || return 1

  kept=""
  if [ -r "$src" ]; then
    kept=$(run_awk -v t="$target" '
      {
        raw = $0
        gsub(/\r/, "", raw)
        trimmed = raw
        sub(/^[ \t]+/, "", trimmed)
        sub(/[ \t]+$/, "", trimmed)
        if (trimmed == "") next
        if (substr(trimmed, 1, 1) == "#") {
          print raw
          next
        }
        split(trimmed, fields, /[ \t]+/)
        if (fields[1] == t) next
        print raw
      }
    ' "$src") || return 1
  fi

  out=""
  if [ -n "$kept" ]; then
    out="${kept}
"
  fi
  case "$mode" in
    octet) out="${out}${target}
" ;;
    der) out="${out}${target} der
" ;;
  esac

  if [ -z "$out" ]; then
    rm -f "$src"
  else
    write_file_atomic "$src" "$out" 0644
  fi
}

clean_list_file() {
  src="$1"
  [ -r "$src" ] || return 0
  run_awk '
    {
      gsub(/\r/, "")
      sub(/^[ \t]+/, "")
      sub(/[ \t]+$/, "")
      if ($0 != "" && substr($0, 1, 1) != "#" && !seen[$0]++) print
    }
  ' "$src"
}

rewrite_list_without_pkg() {
  src="$1"
  target="$2"
  mode="$3"
  ensure_state_dir || return 1

  kept=""
  if [ -r "$src" ]; then
    kept=$(run_awk -v t="$target" '
      {
        raw = $0
        gsub(/\r/, "", raw)
        trimmed = raw
        sub(/^[ \t]+/, "", trimmed)
        sub(/[ \t]+$/, "", trimmed)
        if (trimmed == t) next
        print raw
      }
    ' "$src") || return 1
  fi

  out=""
  if [ -n "$kept" ]; then
    out="${kept}
"
  fi
  if [ "$mode" = "add" ]; then
    out="${out}${target}
"
  fi

  if [ -z "$out" ]; then
    rm -f "$src"
  else
    write_file_atomic "$src" "$out" 0644
  fi
}

rewrite_list_batch() {
  src="$1"
  op="$2"
  tgt_file="$3"
  [ -s "$tgt_file" ] || return 0
  ensure_state_dir || return 1

  tmp="${src}.tmp.$$"
  if [ -r "$src" ]; then
    if ! run_awk -v op="$op" '
      NR == FNR {
        if ($0 != "" && !tseen[$0]++) {
          tmap[$0] = 1
          torder[++tcnt] = $0
        }
        next
      }
      {
        raw = $0
        gsub(/\r/, "", raw)
        trimmed = raw
        sub(/^[ \t]+/, "", trimmed)
        sub(/[ \t]+$/, "", trimmed)
        if (trimmed in tmap) next
        print raw
      }
      END {
        if (op == "add") {
          for (i = 1; i <= tcnt; i++) print torder[i]
        }
      }
    ' "$tgt_file" "$src" > "$tmp" 2>/dev/null; then
      rm -f "$tmp"
      return 1
    fi
  elif [ "$op" = "add" ]; then
    if ! run_awk '$0 != "" && !seen[$0]++ { print }' "$tgt_file" > "$tmp" 2>/dev/null; then
      rm -f "$tmp"
      return 1
    fi
  else
    rm -f "$tmp"
    return 0
  fi

  if [ ! -s "$tmp" ]; then
    rm -f "$tmp" "$src"
    return 0
  fi
  chmod 0644 "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$src"
}

emit_provider_scope() {
  prov="$1"
  if [ -z "$prov" ]; then
    if [ -f "$OMK_INJ" ]; then prov="omk"
    elif [ -f "$TS_TARGET" ]; then prov="tricky_store"
    elif [ -f "$TEE_TARGET" ]; then prov="teesim"
    fi
  fi

  if [ "$prov" = "omk" ]; then
    replace_mode=0
    omk_mfr=""
    if [ -r "$OMK_CFG" ]; then
      omk_mfr=$(omk_toml_get_mfr "$OMK_CFG" 2>/dev/null || true)
      replace_mode=$(run_awk '
        BEGIN { sec = ""; rep = 0 }
        NR == 1 { sub("^" "\357\273\277", "") }
        {
          ln = $0
          gsub(/\r/, "", ln)
          sub(/^[ \t]+/, "", ln)
          if (ln == "" || substr(ln, 1, 1) == "#") next
          if (substr(ln, 1, 1) == "[") {
            sec = ln
            sub(/\].*$/, "", sec)
            gsub(/[[ \t]/, "", sec)
            next
          }
          if ((sec == "main" && ln ~ /^backend[ \t]*=/) || (sec == "" && ln ~ /^main\.backend[ \t]*=/)) {
            sub(/^[^=]*=[ \t]*/, "", ln)
            sub(/[ \t]*#.*$/, "", ln)
            gsub(/["\047 \t]/, "", ln)
            rep = (ln == "replace") ? 1 : 0
          }
        }
        END { print rep }
      ' "$OMK_CFG")
    fi
    printf 'omk_mfr=%s\n' "$omk_mfr"
    if [ "$replace_mode" = "1" ]; then
      printf 'scope_mode=all\n'
      return 0
    fi
    if [ -r "$OMK_INJ" ]; then
      run_awk '
        BEGIN { sec = ""; in_arr = ""; main_en = 1; filt_en = 1 }
        NR == 1 { sub("^" "\357\273\277", "") }
        {
          ln = $0
          gsub(/\r/, "", ln)
          # Strip non-quoted # comments simply
          out = ""
          q = ""
          for (i = 1; i <= length(ln); i++) {
            ch = substr(ln, i, 1)
            if (q == "") {
              if (ch == "#") break
              if (ch == "\"" || ch == "\047") q = ch
            } else if (ch == q && substr(ln, i - 1, 1) != "\\") {
              q = ""
            }
            out = out ch
          }
          ln = out
          sub(/^[ \t]+/, "", ln)
          sub(/[ \t]+$/, "", ln)
          if (ln == "") next

          if (in_arr == "" && substr(ln, 1, 1) == "[") {
            sec = ln
            sub(/\].*$/, "", sec)
            gsub(/[[ \t]/, "", sec)
            next
          }

          if (in_arr == "") {
            bidx = index(ln, "[")
            if (sec == "" && ln ~ /^scoop[ \t]*=/ && bidx > 0) {
              in_arr = "scoop"
              ln = substr(ln, bidx + 1)
            } else if (((sec == "filter" && ln ~ /^deny_packages[ \t]*=/) || (sec == "" && ln ~ /^filter\.deny_packages[ \t]*=/)) && bidx > 0) {
              in_arr = "deny"
              ln = substr(ln, bidx + 1)
            } else if ((sec == "main" && ln ~ /^enabled[ \t]*=/) || (sec == "" && ln ~ /^main\.enabled[ \t]*=/)) {
              v = ln; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]/, "", v)
              main_en = (v == "false") ? 0 : 1
              next
            } else if ((sec == "filter" && ln ~ /^enabled[ \t]*=/) || (sec == "" && ln ~ /^filter\.enabled[ \t]*=/)) {
              v = ln; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]/, "", v)
              filt_en = (v == "false") ? 0 : 1
              next
            } else {
              next
            }
          }

          if (in_arr != "") {
            rest = ln
            while (match(rest, /"[^"]+"|\047[^\047]+\047/)) {
              tok = substr(rest, RSTART + 1, RLENGTH - 2)
              if (in_arr == "scoop") scoop[tok] = 1
              else deny[tok] = 1
              rest = substr(rest, RSTART + RLENGTH)
            }
            if (ln ~ /\]/) in_arr = ""
          }
        }
        END {
          if (!main_en) { print "scope_mode=none"; exit }
          for (d in deny) printf "deny=%s\n", d
          if (!filt_en) { print "scope_mode=all_except_deny"; exit }
          print "scope_mode=list"
          for (s in scoop) {
            if (!(s in deny)) printf "scope=%s\n", s
          }
        }
      ' "$OMK_INJ"
    else
      printf 'scope_mode=none\n'
    fi
    return 0
  fi

  if [ "$prov" = "tricky_store" ] && [ -r "$TS_TARGET" ]; then
    printf 'scope_mode=list\n'
    run_awk '
      {
        ln = $0
        gsub(/\r/, "", ln)
        sub(/#.*$/, "", ln)
        sub(/^[ \t]+/, "", ln)
        sub(/[ \t]+$/, "", ln)
        if (ln == "" || substr(ln, 1, 1) == "[") next
        sub(/[!?]+$/, "", ln)
        sub(/[ \t]+$/, "", ln)
        if (ln != "" && !seen[ln]++) printf "scope=%s\n", ln
      }
    ' "$TS_TARGET"
    return 0
  fi

  if [ "$prov" = "teesim" ] && [ -r "$TEE_TARGET" ]; then
    printf 'scope_mode=list\n'
    run_awk '
      {
        ln = $0
        gsub(/\r/, "", ln)
        sub(/#.*$/, "", ln)
        sub(/^[ \t]+/, "", ln)
        sub(/[ \t]+$/, "", ln)
        if (ln == "" || substr(ln, 1, 1) == "[") next
        sub(/[!?]+$/, "", ln)
        sub(/[ \t]+$/, "", ln)
        if (ln != "" && !seen[ln]++) printf "scope=%s\n", ln
      }
    ' "$TEE_TARGET"
    return 0
  fi

  printf 'scope_mode=none\n'
}

load_conf_vars() {
  sync_omk=1
  spoof_vendor=0
  debug=0
  green_vbstate=1
  if [ -r "$CONF_FILE" ]; then
    while IFS= read -r raw || [ -n "$raw" ]; do
      raw=$(printf '%s' "$raw" | tr -d '\r')
      case "$raw" in
        sync_omk=0|sync_omk=1) sync_omk="${raw#*=}" ;;
        spoof_vendor=0|spoof_vendor=1) spoof_vendor="${raw#*=}" ;;
        debug=0|debug=1) debug="${raw#*=}" ;;
        green_vbstate=0|green_vbstate=1) green_vbstate="${raw#*=}" ;;
      esac
    done < "$CONF_FILE"
  fi
}

read_conf_summary() {
  load_conf_vars
  printf 'sync_omk=%s\nspoof_vendor=%s\ndebug=%s\ngreen_vbstate=%s\n' \
    "$sync_omk" "$spoof_vendor" "$debug" "$green_vbstate"
}

read_state_field() {
  [ -r "$STATE_FILE" ] || return 0
  run_awk -v k="$1" -F'=' '$1 == k { print substr($0, index($0, "=") + 1); exit }' "$STATE_FILE" 2>/dev/null | tr -d '\r'
}

json_escape() {
  printf '%s' "$1" | run_awk '
    BEGIN {
      ORS = ""
      for (i = 1; i < 32; i++) {
        ctrl[sprintf("%c", i)] = sprintf("\\u%04x", i)
      }
      ctrl[sprintf("%c", 8)] = "\\b"
      ctrl[sprintf("%c", 9)] = "\\t"
      ctrl[sprintf("%c", 10)] = "\\n"
      ctrl[sprintf("%c", 12)] = "\\f"
      ctrl[sprintf("%c", 13)] = "\\r"
    }
    {
      if (NR > 1) printf "\\n"
      for (i = 1; i <= length($0); i++) {
        c = substr($0, i, 1)
        if (c == "\\") printf "\\\\"
        else if (c == "\"") printf "\\\""
        else if (c in ctrl) printf "%s", ctrl[c]
        else printf "%s", c
      }
    }
  '
}

file_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" 2>/dev/null | run_awk '{ print $1; exit }'
  elif [ -x /system/bin/sha256sum ]; then
    /system/bin/sha256sum "$1" 2>/dev/null | run_awk '{ print $1; exit }'
  elif [ -n "${BUSYBOX_BIN:-}" ]; then
    "$BUSYBOX_BIN" sha256sum "$1" 2>/dev/null | run_awk '{ print $1; exit }'
  else
    return 1
  fi
}

collect_keybox_targets() {
  kb_t1=$(read_state_field "keybox_path")
  kb_t2=""
  eval_omk_strongbox_gating
  if [ "$sb_omk" = "1" ] && [ -f "$SB_KEYBOX" ] && [ "$SB_KEYBOX" != "$kb_t1" ]; then
    kb_t2="$SB_KEYBOX"
  fi
}

build_hashes_json() {
  out="["
  sep=""
  for f in "$@"; do
    [ -f "$f" ] || return 1
    h=$(file_sha256 "$f") || return 1
    [ -n "$h" ] || return 1
    ep=$(json_escape "$f")
    out="${out}${sep}{\"path\":\"${ep}\",\"sha256\":\"${h}\"}"
    sep=","
  done
  printf '%s]\n' "$out"
}

run_kbtool() {
  if [ -n "${RKP_KBTOOL_CMD:-}" ]; then
    if [ -x "$RKP_KBTOOL_CMD" ]; then
      "$RKP_KBTOOL_CMD" "$@" 9>&-
    else
      $RKP_KBTOOL_CMD "$@" 9>&-
    fi
    return $?
  fi
  [ -r "$KB_JAR" ] || { echo "kbtool.jar not found: $KB_JAR" >&2; return 1; }
  if command -v app_process >/dev/null 2>&1; then
    kb_app="app_process"
  elif [ -x /system/bin/app_process ]; then
    kb_app="/system/bin/app_process"
  else
    echo "app_process unavailable" >&2
    return 1
  fi
  timeout_prefix=""
  if command -v timeout >/dev/null 2>&1; then
    timeout_prefix="timeout 25"
  elif [ -x /system/bin/timeout ]; then
    timeout_prefix="/system/bin/timeout 25"
  elif [ -n "${BUSYBOX_BIN:-}" ] && "$BUSYBOX_BIN" --list 2>/dev/null | grep -qx timeout; then
    timeout_prefix="$BUSYBOX_BIN timeout 25"
  fi
  (
    unset LD_PRELOAD LD_LIBRARY_PATH
    CLASSPATH="$KB_JAR"
    export CLASSPATH
    exec $timeout_prefix "$kb_app" /system/bin com.rkpscope.kbtool.Main "$@"
  ) 9>&-
}

apply_omk_file_attrs() {
  target="$1"
  context=$(stat -c %C "$OMK_DIR/keybox.xml" 2>/dev/null | tr -d '\r') || context=""
  case "$context" in
    ""|\?) context="u:object_r:keystore_data_file:s0" ;;
  esac
  chmod 0600 "$target" 2>/dev/null || return 1
  chown 1017:1017 "$target" 2>/dev/null || return 1
  chcon "$context" "$target" 2>/dev/null || {
    probe_ctx=$(stat -c %C "$target" 2>/dev/null | tr -d '\r') || probe_ctx=""
    case "$probe_ctx" in
      ""|\?) ;;
      *) return 1 ;;
    esac
  }
  mode_owner=$(stat -c '%a %u:%g' "$target" 2>/dev/null | tr -d '\r') || return 1
  [ "$mode_owner" = "600 1017:1017" ] || return 1
  cur_ctx=$(stat -c %C "$target" 2>/dev/null | tr -d '\r') || cur_ctx=""
  case "$cur_ctx" in
    ""|\?) ;;
    *) [ "$cur_ctx" = "$context" ] || return 1 ;;
  esac
  return 0
}

strip_xml_comments() {
  [ -r "$1" ] || return 1
  run_awk '
    BEGIN { in_comment = 0 }
    {
      ln = $0
      gsub(/\r/, "", ln)
      out = ""
      while (length(ln) > 0) {
        if (in_comment) {
          end_idx = index(ln, "-->")
          if (end_idx == 0) {
            ln = ""
          } else {
            ln = substr(ln, end_idx + 3)
            in_comment = 0
          }
        } else {
          start_idx = index(ln, "<!--")
          if (start_idx == 0) {
            out = out ln
            ln = ""
          } else {
            out = out substr(ln, 1, start_idx - 1)
            ln = substr(ln, start_idx + 4)
            in_comment = 1
          }
        }
      }
      if (!in_comment || out != "") print out
    }
  ' "$1"
}

is_strongbox_local_xml() {
  [ -r "$1" ] || return 1
  strip_xml_comments "$1" | run_awk '
    function find_attr(s, target,   rest, tok, eq, name, val) {
      rest = s
      while (match(rest, /[A-Za-z_:][A-Za-z0-9_.:-]*[ \t]*=[ \t]*("[^"]*"|\047[^\047]*\047)/)) {
        tok = substr(rest, RSTART, RLENGTH)
        eq = index(tok, "=")
        name = substr(tok, 1, eq - 1)
        sub(/[ \t]+$/, "", name)
        val = substr(tok, eq + 1)
        sub(/^[ \t]+/, "", val)
        val = substr(val, 2, length(val) - 2)
        if (name == target) return val
        rest = substr(rest, RSTART + RLENGTH)
      }
      return ""
    }
    BEGIN { in_tag = ""; q = ""; tag = ""; kb_open = 0; kb_dev = ""; kb_has_key = 0; n_kb = 0; bad = 0 }
    {
      ln = $0
      n = length(ln)
      for (i = 1; i <= n; i++) {
        c = substr(ln, i, 1)
        if (in_tag == "") {
          if (c == "<") {
            if (substr(ln, i, 7) == "<Keybox") {
              nxt = substr(ln, i + 7, 1)
              if (nxt == "" || nxt ~ /[ \t>\/]/) {
                in_tag = "Keybox"; q = ""; tag = ""; i += 6
              }
            } else if (substr(ln, i, 8) == "</Keybox") {
              nxt = substr(ln, i + 8, 1)
              if (nxt == "" || nxt ~ /[ \t>]/) {
                in_tag = "/Keybox"; q = ""; tag = ""; i += 7
              }
            } else if (kb_open && substr(ln, i, 4) == "<Key") {
              nxt = substr(ln, i + 4, 1)
              if (nxt == "" || nxt ~ /[ \t>\/]/) {
                in_tag = "Key"; q = ""; tag = ""; i += 3
              }
            }
          }
        } else if (q != "") {
          tag = tag c
          if (c == q) q = ""
        } else if (in_tag != "/Keybox" && (c == "\"" || c == "\047")) {
          tag = tag c
          q = c
        } else if (c == ">") {
          if (in_tag == "Keybox") {
            sub(/[ \t\r\n]+$/, "", tag)
            if (substr(tag, length(tag), 1) != "/") {
              if (kb_open) bad = 1
              kb_open = 1
              kb_dev = find_attr(tag, "DeviceID")
              kb_has_key = 0
            }
          } else if (in_tag == "/Keybox") {
            if (kb_open && tag ~ /^[ \t]*$/) {
              if (kb_has_key) {
                n_kb++
                if (kb_dev != "strongbox-local") bad = 1
              }
              kb_open = 0; kb_dev = ""; kb_has_key = 0
            }
          } else if (in_tag == "Key") {
            sub(/[ \t\r\n]+$/, "", tag)
            if (substr(tag, length(tag), 1) != "/") {
              kb_has_key = 1
            }
          }
          in_tag = ""; tag = ""
        } else {
          tag = tag c
        }
      }
      if (in_tag != "") tag = tag " "
    }
    END { exit !(in_tag == "" && !kb_open && n_kb > 0 && !bad) }
  '
}

is_valid_strongbox_xml() {
  [ -f "${1:-}" ] && [ -s "$1" ] && [ -r "$1" ] || return 1
  strip_xml_comments "$1" | run_awk '
    function find_attr(s, target,   rest, tok, eq, name, val) {
      rest = s
      while (match(rest, /[A-Za-z_:][A-Za-z0-9_.:-]*[ \t]*=[ \t]*("[^"]*"|\047[^\047]*\047)/)) {
        tok = substr(rest, RSTART, RLENGTH)
        eq = index(tok, "=")
        name = substr(tok, 1, eq - 1)
        sub(/[ \t]+$/, "", name)
        val = substr(tok, eq + 1)
        sub(/^[ \t]+/, "", val)
        val = substr(val, 2, length(val) - 2)
        if (name == target) return val
        rest = substr(rest, RSTART + RLENGTH)
      }
      return ""
    }
    BEGIN { in_tag = ""; q = ""; tag = ""; pem_kind = ""; pem_b64 = 0; pem_err = 0 }
    {
      ln = $0
      n = length(ln)
      for (i = 1; i <= n; i++) {
        c = substr(ln, i, 1)
        if (in_tag == "") {
          if (c == "<") {
            if (substr(ln, i, 7) == "<Keybox") {
              nxt = substr(ln, i + 7, 1)
              if (nxt == "" || nxt ~ /[ \t>\/]/) {
                in_tag = "Keybox"; q = ""; tag = ""; i += 6
              }
            } else if (substr(ln, i, 4) == "<Key") {
              nxt = substr(ln, i + 4, 1)
              if (nxt == "" || nxt ~ /[ \t>\/]/) {
                in_tag = "Key"; q = ""; tag = ""; i += 3
              }
            }
          }
        } else if (q != "") {
          tag = tag c
          if (c == q) q = ""
        } else if (c == "\"" || c == "\047") {
          tag = tag c
          q = c
        } else if (c == ">") {
          sub(/[ \t\r\n]+$/, "", tag)
          if (substr(tag, length(tag), 1) != "/") {
            if (in_tag == "Keybox") n_kb++
            else if (in_tag == "Key") {
              n_key++
              if (find_attr(tag, "algorithm") != "") n_key_alg++
            }
          }
          in_tag = ""; tag = ""
        } else {
          tag = tag c
        }
      }
      if (in_tag != "") tag = tag " "
      tmp = ln; n_aa += gsub(/<AndroidAttestation([ \t>]|$)/, "&", tmp)
      tmp = ln; n_aa_end += gsub(/<\/AndroidAttestation[ \t]*>/, "&", tmp)
      tmp = ln; n_kb_end += gsub(/<\/Keybox[ \t]*>/, "&", tmp)
      tmp = ln; n_key_end += gsub(/<\/Key[ \t]*>/, "&", tmp)
      rest = ln
      while (!pem_err && match(rest, /-----(BEGIN|END) (CERTIFICATE|(EC |RSA )?PRIVATE KEY)-----/)) {
        pre = substr(rest, 1, RSTART - 1)
        tok = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        if (substr(tok, 1, 11) == "-----BEGIN ") {
          if (pem_kind != "") { pem_err = 1; break }
          pem_kind = substr(tok, 12, length(tok) - 16)
          pem_b64 = 0
          if (pem_kind == "CERTIFICATE") n_cert_b++
          else n_priv_b++
        } else {
          end_kind = substr(tok, 10, length(tok) - 14)
          if (pem_kind != end_kind) { pem_err = 1; break }
          gsub(/[ \t]/, "", pre)
          if (pre != "") {
            if (pre ~ /^[A-Za-z0-9+\/=]+$/) pem_b64 = 1
            else { pem_err = 1; break }
          }
          if (!pem_b64) { pem_err = 1; break }
          if (end_kind == "CERTIFICATE") n_cert_e++
          else n_priv_e++
          pem_kind = ""
          pem_b64 = 0
        }
      }
      if (!pem_err && pem_kind != "") {
        gsub(/[ \t]/, "", rest)
        if (rest != "") {
          if (rest ~ /^[A-Za-z0-9+\/=]+$/) pem_b64 = 1
          else pem_err = 1
        }
      }
    }
    END {
      exit !(in_tag == "" &&
             pem_kind == "" && !pem_err &&
             n_kb >= 1 && n_kb == n_kb_end &&
             n_key >= 1 && n_key == n_key_end && n_key_alg >= 1 &&
             n_cert_b >= 1 && n_cert_b == n_cert_e &&
             n_priv_b >= 1 && n_priv_b == n_priv_e &&
             (n_aa == 0 || n_aa == n_aa_end))
    }
  ' || return 1

  kb_insp=$(run_kbtool inspect "$1" 2>/dev/null) || return 1
  printf '%s\n' "$kb_insp" | (
    RKP_INSPECT_TARGET="$1"
    export RKP_INSPECT_TARGET
    run_awk '
      function skip_ws(   ch) {
        while (pos <= slen) {
          ch = substr(s, pos, 1)
          if (ch == " " || ch == "\t" || ch == "\n" || ch == "\r") pos++
          else break
        }
      }
      function hex_val(c,   idx) {
        idx = index("0123456789abcdef", tolower(c))
        return idx - 1
      }
      function parse_str(   out, c, esc, k, hv, cp) {
        if (pos > slen || substr(s, pos, 1) != "\"") { j_err = 1; return "" }
        pos++
        out = ""
        while (pos <= slen) {
          c = substr(s, pos, 1)
          pos++
          if (c == "\"") return out
          if (c == "\\") {
            if (pos > slen) { j_err = 1; return "" }
            esc = substr(s, pos, 1)
            pos++
            if (esc == "\"" || esc == "\\" || esc == "/") out = out esc
            else if (esc == "b") out = out "\b"
            else if (esc == "f") out = out "\f"
            else if (esc == "n") out = out "\n"
            else if (esc == "r") out = out "\r"
            else if (esc == "t") out = out "\t"
            else if (esc == "u") {
              if (pos + 3 > slen) { j_err = 1; return "" }
              cp = 0
              for (k = 0; k < 4; k++) {
                hv = hex_val(substr(s, pos + k, 1))
                if (hv < 0) { j_err = 1; return "" }
                cp = cp * 16 + hv
              }
              pos += 4
              if (cp > 0) out = out sprintf("%c", cp)
              else { j_err = 1; return "" }
            } else { j_err = 1; return "" }
          } else {
            if (c in ctrl) { j_err = 1; return "" }
            out = out c
          }
        }
        j_err = 1
        return ""
      }
      function parse_lit() {
        if (substr(s, pos, 4) == "true") { pos += 4; return "true" }
        if (substr(s, pos, 5) == "false") { pos += 5; return "false" }
        if (substr(s, pos, 4) == "null") { pos += 4; return "null" }
        j_err = 1
        return ""
      }
      function parse_num(   rest) {
        rest = substr(s, pos)
        if (match(rest, /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/)) {
          pos += RLENGTH
          return
        }
        j_err = 1
      }
      function skip_val(   c) {
        skip_ws()
        if (j_err || pos > slen) { j_err = 1; return }
        c = substr(s, pos, 1)
        if (c == "\"") parse_str()
        else if (c == "{") skip_obj()
        else if (c == "[") count_arr()
        else if (c == "t" || c == "f" || c == "n") parse_lit()
        else if (c == "-" || (c >= "0" && c <= "9")) parse_num()
        else j_err = 1
      }
      function skip_obj(   first, closed) {
        pos++
        skip_ws()
        if (pos <= slen && substr(s, pos, 1) == "}") { pos++; return }
        first = 1
        closed = 0
        while (!j_err && pos <= slen) {
          if (!first) {
            if (substr(s, pos, 1) != ",") { j_err = 1; return }
            pos++
            skip_ws()
          }
          first = 0
          parse_str()
          if (j_err) return
          skip_ws()
          if (pos > slen || substr(s, pos, 1) != ":") { j_err = 1; return }
          pos++
          skip_val()
          if (j_err) return
          skip_ws()
          if (pos <= slen && substr(s, pos, 1) == "}") { pos++; closed = 1; break }
        }
        if (!closed) j_err = 1
      }
      function count_arr(   cnt, first) {
        pos++
        skip_ws()
        if (pos <= slen && substr(s, pos, 1) == "]") { pos++; return 0 }
        cnt = 0
        first = 1
        while (!j_err && pos <= slen) {
          if (!first) {
            if (substr(s, pos, 1) != ",") { j_err = 1; return 0 }
            pos++
            skip_ws()
          }
          first = 0
          skip_val()
          if (j_err) return 0
          cnt++
          skip_ws()
          if (pos <= slen && substr(s, pos, 1) == "]") { pos++; return cnt }
        }
        j_err = 1
        return 0
      }
      function parse_file_obj(   first, closed, k, pval, okval, kcnt, lit) {
        skip_ws()
        if (pos > slen || substr(s, pos, 1) != "{") { j_err = 1; return }
        pos++
        skip_ws()
        if (pos <= slen && substr(s, pos, 1) == "}") { pos++; return }
        first = 1
        closed = 0
        pval = ""; okval = 0; kcnt = 0
        while (!j_err && pos <= slen) {
          if (!first) {
            if (substr(s, pos, 1) != ",") { j_err = 1; return }
            pos++
            skip_ws()
          }
          first = 0
          k = parse_str()
          if (j_err) return
          skip_ws()
          if (pos > slen || substr(s, pos, 1) != ":") { j_err = 1; return }
          pos++
          skip_ws()
          if (k == "path") {
            pval = parse_str()
          } else if (k == "ok") {
            lit = parse_lit()
            if (lit == "true") okval = 1
            else if (lit == "false") okval = 0
            else j_err = 1
          } else if (k == "keys") {
            if (pos > slen || substr(s, pos, 1) != "[") { j_err = 1; return }
            kcnt = count_arr()
          } else {
            skip_val()
          }
          if (j_err) return
          skip_ws()
          if (pos <= slen && substr(s, pos, 1) == "}") { pos++; closed = 1; break }
        }
        if (!closed) { j_err = 1; return }
        if (pval == target && okval == 1 && kcnt >= 1) matched++
      }
      function parse_root(   first, closed, k, ffirst, fclosed) {
        skip_ws()
        if (pos > slen || substr(s, pos, 1) != "{") { j_err = 1; return }
        pos++
        skip_ws()
        if (pos <= slen && substr(s, pos, 1) == "}") { pos++; j_err = 1; return }
        first = 1
        closed = 0
        while (!j_err && pos <= slen) {
          if (!first) {
            if (substr(s, pos, 1) != ",") { j_err = 1; return }
            pos++
            skip_ws()
          }
          first = 0
          k = parse_str()
          if (j_err) return
          skip_ws()
          if (pos > slen || substr(s, pos, 1) != ":") { j_err = 1; return }
          pos++
          skip_ws()
          if (k == "files") {
            if (pos > slen || substr(s, pos, 1) != "[") { j_err = 1; return }
            pos++
            skip_ws()
            if (pos <= slen && substr(s, pos, 1) == "]") {
              pos++
            } else {
              ffirst = 1
              fclosed = 0
              while (!j_err && pos <= slen) {
                if (!ffirst) {
                  if (substr(s, pos, 1) != ",") { j_err = 1; return }
                  pos++
                  skip_ws()
                }
                ffirst = 0
                parse_file_obj()
                if (j_err) return
                file_cnt++
                skip_ws()
                if (pos <= slen && substr(s, pos, 1) == "]") { pos++; fclosed = 1; break }
              }
              if (!fclosed) { j_err = 1; return }
            }
          } else {
            skip_val()
          }
          if (j_err) return
          skip_ws()
          if (pos <= slen && substr(s, pos, 1) == "}") { pos++; closed = 1; break }
        }
        if (!closed) j_err = 1
      }
      BEGIN {
        target = ENVIRON["RKP_INSPECT_TARGET"]
        for (i = 1; i < 32; i++) ctrl[sprintf("%c", i)] = 1
      }
      {
        gsub(/\r/, "")
        s = (NR == 1 ? $0 : s "\n" $0)
      }
      END {
        slen = length(s)
        pos = 1
        j_err = 0
        matched = 0
        file_cnt = 0
        parse_root()
        skip_ws()
        exit !(!j_err && pos == slen + 1 && file_cnt == 1 && matched == 1)
      }
    '
  )
}

backup_strongbox_xml() {
  bak_tmp="${SB_BACKUP}.tmp.$$"
  if ! cp "$SB_KEYBOX" "$bak_tmp" 2>/dev/null; then
    rm -f "$bak_tmp"
    return 1
  fi
  chmod 0600 "$bak_tmp" 2>/dev/null || { rm -f "$bak_tmp"; return 1; }
  mv -f "$bak_tmp" "$SB_BACKUP" 2>/dev/null || { rm -f "$bak_tmp"; return 1; }
  return 0
}

is_system_critical_restart() {
  case "$1" in
    android|com.android.systemui|com.android.phone|com.google.android.gms|com.google.android.gms.*)
      return 0
      ;;
  esac
  return 1
}

is_restart_protected() {
  is_system_critical_restart "$1" && return 0
  case "$1" in
    com.midori.supermanager|me.weishu.kernelsu|com.rifsxd.ksunext|me.bmax.apatch|\
    com.topjohnwu.magisk|io.github.vvb2060.magisk|io.github.huskydg.magisk|\
    com.dergoogler.mmrl|com.dergoogler.mmrl.wx|io.github.a13e300.webui)
      return 0
      ;;
  esac
  return 1
}

read_validated_pkgs_file() {
  mode="$1"
  out_file="$2"
  shift 2
  {
    if [ "$#" -gt 0 ]; then
      printf '%s\n' "$@"
    else
      cat
    fi
  } | run_awk -v mode="$mode" '
    {
      p = $0
      gsub(/\r/, "", p)
      sub(/^[ \t]+/, "", p)
      sub(/[ \t]+$/, "", p)
      if (p == "") next
      if (length(p) > 192 || index(p, ".") == 0 || p ~ /^-/ ||
          substr(p, 1, 1) == "." || substr(p, length(p), 1) == "." ||
          index(p, "..") > 0 || p !~ /^[A-Za-z0-9._-]+$/) {
        printf "invalid package: %s\n", p > "/dev/stderr"
        exit 2
      }
      if (mode != "default" && p == "com.google.android.gms.unstable") next
      if (!seen[p]++) print p
    }
  ' > "$out_file"
}

apply_conf_change() {
  conf_action="$1"
  p_sync="${2:-}"
  p_vend="${3:-}"
  p_dbg="${4:-}"
  p_green="${5:-}"

  ensure_state_dir || exit 1
  rkp_lock_acquire 30 || { echo "Busy: another operation is still running; try again." >&2; exit 1; }
  prev_tmp="$STATE_DIR/.user.conf.prev.$$"
  err_tmp="$STATE_DIR/.hotapply.err.$$"
  out_tmp="$STATE_DIR/.hotapply.out.$$"
  trap '_rc=$?; rm -f "$prev_tmp" "$err_tmp" "$out_tmp"; rkp_lock_release; exit "$_rc"' EXIT
  trap 'exit 143' HUP INT TERM

  had_prev=0
  if [ -e "$CONF_FILE" ] || [ -L "$CONF_FILE" ]; then
    [ -f "$CONF_FILE" ] && [ ! -L "$CONF_FILE" ] || {
      echo "Refusing non-regular $CONF_FILE" >&2
      exit 1
    }
    cp -p "$CONF_FILE" "$prev_tmp" 2>/dev/null || {
      echo "Failed to back up $CONF_FILE" >&2
      exit 1
    }
    had_prev=1
  fi

  conf_body=""
  case "$conf_action" in
    set)
      load_conf_vars
      conf_body="# RKP Scope user configuration
sync_omk=${p_sync}
spoof_vendor=${p_vend}
debug=${p_dbg}
green_vbstate=${green_vbstate}
"
      write_file_atomic "$CONF_FILE" "$conf_body" 0644 || exit 1
      ;;
    patch)
      load_conf_vars
      [ -n "$p_sync" ] && sync_omk="$p_sync"
      [ -n "$p_vend" ] && spoof_vendor="$p_vend"
      [ -n "$p_dbg" ] && debug="$p_dbg"
      [ -n "$p_green" ] && green_vbstate="$p_green"
      conf_body="# RKP Scope user configuration
sync_omk=${sync_omk}
spoof_vendor=${spoof_vendor}
debug=${debug}
green_vbstate=${green_vbstate}
"
      write_file_atomic "$CONF_FILE" "$conf_body" 0644 || exit 1
      ;;
    reset)
      rm -f "$CONF_FILE" 2>/dev/null || { echo "Failed to remove $CONF_FILE" >&2; exit 1; }
      ;;
  esac

  rkp_lock_release
  trap '_rc=$?; rm -f "$prev_tmp" "$err_tmp" "$out_tmp"; exit "$_rc"' EXIT

  if [ -x "$MODDIR/post-fs-data.sh" ]; then
    ha_rc=0
    if [ -n "$BUSYBOX_BIN" ]; then
      "$BUSYBOX_BIN" sh "$MODDIR/post-fs-data.sh" --hot-apply >"$out_tmp" 2>"$err_tmp" || ha_rc=$?
    else
      sh "$MODDIR/post-fs-data.sh" --hot-apply >"$out_tmp" 2>"$err_tmp" || ha_rc=$?
    fi
    if [ "$ha_rc" -eq 0 ]; then
      [ -s "$out_tmp" ] && cat "$out_tmp"
      [ -s "$err_tmp" ] && cat "$err_tmp" >&2
    else
      ha_err=""
      [ -s "$err_tmp" ] && ha_err=$(tr -d '\r' < "$err_tmp" 2>/dev/null || true)
      if [ -z "$ha_err" ] && [ -s "$out_tmp" ]; then
        ha_err=$(tr -d '\r' < "$out_tmp" 2>/dev/null || true)
      fi
      [ -n "$ha_err" ] || ha_err="Hot Apply failed (exit $ha_rc)"

      if ! rkp_lock_acquire 30; then
        printf 'Hot Apply failed (could not re-acquire lock to restore settings): %s\n' "$ha_err" >&2
        exit "$ha_rc"
      fi
      trap '_rc=$?; rm -f "$prev_tmp" "$err_tmp" "$out_tmp"; rkp_lock_release; exit "$_rc"' EXIT

      matches_written=0
      if [ "$conf_action" = "reset" ]; then
        [ ! -e "$CONF_FILE" ] && [ ! -L "$CONF_FILE" ] && matches_written=1
      elif [ -f "$CONF_FILE" ] && [ ! -L "$CONF_FILE" ]; then
        cur_conf=$(cat "$CONF_FILE" 2>/dev/null; printf 'x') || cur_conf=""
        [ "$cur_conf" = "${conf_body}x" ] && matches_written=1
      fi

      restored=0
      if [ "$matches_written" = "1" ]; then
        if [ "$had_prev" = "1" ]; then
          if mv -f "$prev_tmp" "$CONF_FILE" 2>/dev/null; then
            restored=1
          fi
        else
          if rm -f "$CONF_FILE" 2>/dev/null && [ ! -e "$CONF_FILE" ] && [ ! -L "$CONF_FILE" ]; then
            restored=1
          fi
        fi
      fi
      rkp_lock_release
      trap '_rc=$?; rm -f "$prev_tmp" "$err_tmp" "$out_tmp"; exit "$_rc"' EXIT

      if [ "$restored" = "1" ]; then
        printf 'Settings were not changed: %s\n' "$ha_err" >&2
      else
        printf 'Hot Apply failed (settings were modified concurrently or could not be restored): %s\n' "$ha_err" >&2
      fi
      exit "$ha_rc"
    fi
  fi

  rm -f "$prev_tmp" "$err_tmp" "$out_tmp"
  trap - EXIT HUP INT TERM
  rkpvb_sync 2>/dev/null || true
}

# Push the green-vb_state target set to the rkpvb kernel feature from the
# user_green.list whitelist, resolved to "uid package" lines and capped at the
# kernel limit of 32 entries / 4096 bytes. No-op when the feature node is absent.
# The kernel accepts the whole list in one write at offset 0.
rkpvb_json_escape() {
  printf '%s' "$1" | run_awk '
    BEGIN { ORS = "" }
    {
      if (NR > 1) printf "\\n"
      s = $0
      gsub(/\r/, "", s)
      gsub(/\\/, "\\\\", s)
      gsub(/"/, "\\\"", s)
      gsub(/\t/, "\\t", s)
      printf "%s", s
    }
  '
}

rkpvb_read_config_state() {
  # Returns: y | m | n | unreadable | missing | absent_key
  if [ -r "$RKPVB_CONFIG_GZ" ]; then
    cfg_cmd=""
    if command -v gzip >/dev/null 2>&1; then
      cfg_cmd="gzip -dc"
    elif command -v zcat >/dev/null 2>&1; then
      cfg_cmd="zcat"
    elif [ -n "${BUSYBOX_BIN:-}" ]; then
      cfg_cmd="$BUSYBOX_BIN zcat"
    else
      printf 'unreadable'
      return 0
    fi
    cfg_res=$($cfg_cmd "$RKPVB_CONFIG_GZ" 2>/dev/null | run_awk '
      /^CONFIG_/ || /^# CONFIG_/ { has_cfg = 1 }
      $0 == "CONFIG_RKPVB=y" { val = "y"; exit }
      $0 == "CONFIG_RKPVB=m" { val = "m"; exit }
      $0 == "CONFIG_RKPVB=n" || $0 == "# CONFIG_RKPVB is not set" { val = "n"; exit }
      END {
        if (val != "") print val
        else if (has_cfg) print "absent_key"
        else print "unreadable"
      }
    ')
    printf '%s' "${cfg_res:-unreadable}"
  elif [ -e "$RKPVB_CONFIG_GZ" ]; then
    printf 'unreadable'
  else
    printf 'missing'
  fi
}

rkpvb_read_lkm_state() {
  # Returns: loaded | not_listed | unreadable
  if [ -r "$RKPVB_MODULES" ]; then
    if run_awk '$1 == "rkpvb" { found=1 } END { exit found ? 0 : 1 }' "$RKPVB_MODULES" 2>/dev/null; then
      printf 'loaded'
    elif [ -d "$RKPVB_SYS_MODULE" ] && [ -e "$RKPVB_SYS_MODULE/refcnt" ]; then
      printf 'loaded'
    else
      printf 'not_listed'
    fi
  elif [ -d "$RKPVB_SYS_MODULE" ] && [ -e "$RKPVB_SYS_MODULE/refcnt" ]; then
    printf 'loaded'
  else
    printf 'unreadable'
  fi
}

rkpvb_kmi_tag() {
  k_rel="${1:-$RKPVB_UNAME_R}"
  [ -n "$k_rel" ] || k_rel=$(uname -r 2>/dev/null | tr -d '\r\n')
  k_kv=$(printf '%s' "$k_rel" | cut -d. -f1,2)
  k_av=$(printf '%s' "$k_rel" | grep -oE 'android[0-9]+' | head -n 1)
  printf '%s' "${k_av:+$k_av-}$k_kv"
}

rkpvb_lkm_candidates() {
  k_tag=$(rkpvb_kmi_tag "${1:-}")
  k_kv="${k_tag##*-}"
  [ -d "$RKPVB_LKM_DIR" ] || return 0
  # Exact KMI match first (including generation-split kg5/kg6 variants)
  for k_exact in "$RKPVB_LKM_DIR/rkpvb-$k_tag.ko" "$RKPVB_LKM_DIR"/rkpvb-"$k_tag"-kg*.ko; do
    [ -f "$k_exact" ] && printf '%s\n' "$k_exact"
  done
  # Fallback to same kernel major.minor if exact android generation isn't present
  for k_cand in "$RKPVB_LKM_DIR"/rkpvb-*-"$k_kv".ko "$RKPVB_LKM_DIR"/rkpvb-*-"$k_kv"-kg*.ko; do
    [ -f "$k_cand" ] || continue
    case "$k_cand" in
      "$RKPVB_LKM_DIR/rkpvb-$k_tag.ko"|"$RKPVB_LKM_DIR"/rkpvb-"$k_tag"-kg*.ko) continue ;;
    esac
    printf '%s\n' "$k_cand"
  done
}

rkpvb_has_lkm_candidate() {
  rkpvb_first_ko=$(rkpvb_lkm_candidates "${1:-}" | head -n 1)
  [ -n "$rkpvb_first_ko" ] && [ -f "$rkpvb_first_ko" ]
}

rkpvb_insmod_ko() {
  ko_path="$1"
  if [ -x "$RKPVB_INSMOD" ]; then
    ko_out=$("$RKPVB_INSMOD" "$ko_path" 2>&1) && return 0
    case "$ko_out" in
      *"File exists"*) return 0 ;;
    esac
  else
    ko_out="insmod not found at $RKPVB_INSMOD"
  fi
  if command -v ksud >/dev/null 2>&1 && ksud -h 2>&1 | grep -qE '^[[:space:]]+insmod([[:space:]]|$)'; then
    ko_out=$(ksud insmod "$ko_path" 2>&1) && return 0
    case "$ko_out" in
      *"File exists"*) return 0 ;;
    esac
  fi
  printf '%s\n' "$ko_out" >&2
  return 1
}

rkpvb_load_lkm() {
  ensure_state_dir || true
  rm -f "$RKPVB_SAFE_FLAG" 2>/dev/null || true
  if [ "$(rkpvb_read_config_state)" = "y" ]; then
    rkpvb_sync >/dev/null 2>&1 || true
    printf 'already_builtin\n'
    return 0
  fi
  if [ -r "$RKPVB_STATUS" ]; then
    if [ "$(rkpvb_read_lkm_state)" = "loaded" ]; then
      write_file_atomic "$RKPVB_AUTOLOAD_FLAG" "1
" 0644 || true
    fi
    rkpvb_sync >/dev/null 2>&1 || true
    printf 'already_available\n'
    return 0
  fi
  ko_tried=0
  ko_last_err=""
  for ko_file in $(rkpvb_lkm_candidates); do
    ko_tried=1
    if ko_last_err=$(rkpvb_insmod_ko "$ko_file" 2>&1); then
      if [ -r "$RKPVB_STATUS" ] || [ "$(rkpvb_read_lkm_state)" = "loaded" ]; then
        write_file_atomic "$RKPVB_AUTOLOAD_FLAG" "1
" 0644 || true
        rkpvb_sync >/dev/null 2>&1 || true
        printf 'loaded %s\n' "$(basename "$ko_file")"
        return 0
      fi
    fi
  done
  if [ "$ko_tried" -eq 0 ]; then
    printf 'No matching rkpvb LKM bundled for %s\n' "$(rkpvb_kmi_tag)" >&2
    return 1
  fi
  [ -n "$ko_last_err" ] && printf '%s\n' "$ko_last_err" >&2
  return 1
}

rkpvb_unload_lkm() {
  rm -f "$RKPVB_AUTOLOAD_FLAG" "$RKPVB_BOOTING_FLAG" "$RKPVB_SAFE_FLAG" 2>/dev/null || true
  # Immediately disarm breakpoints and clear targets so rkpvb is completely inert
  if [ -w "$RKPVB_ENABLE" ]; then
    printf '0\n' > "$RKPVB_ENABLE" 2>/dev/null || true
  fi
  if [ -w "$RKPVB_TARGETS" ]; then
    printf '\n' > "$RKPVB_TARGETS" 2>/dev/null || true
  fi
  if [ "$(rkpvb_read_lkm_state)" != "loaded" ]; then
    printf 'not_loaded\n'
    return 0
  fi
  if [ -x "$RKPVB_RMMOD" ] && "$RKPVB_RMMOD" rkpvb >/dev/null 2>&1; then
    printf 'unloaded\n'
    return 0
  fi
  if command -v rmmod >/dev/null 2>&1 && rmmod rkpvb >/dev/null 2>&1; then
    printf 'unloaded\n'
    return 0
  fi
  # rkpvb LKM is intentionally [permanent] (no module_exit) for task_work safety:
  # breakpoints are disarmed now and auto-load is disabled for the next reboot.
  printf 'disabled_until_reboot\n'
  return 0
}

rkpvb_boot_autoload() {
  ensure_state_dir || true
  b_id=""
  [ -r "$RKPVB_BOOT_ID" ] && b_id=$(tr -d '\r\n ' < "$RKPVB_BOOT_ID" 2>/dev/null)

  if [ -f "$RKPVB_BOOTING_FLAG" ]; then
    prev_bid=$(tr -d '\r\n ' < "$RKPVB_BOOTING_FLAG" 2>/dev/null)
    if [ -n "$b_id" ] && [ -n "$prev_bid" ] && [ "$prev_bid" != "$b_id" ]; then
      write_file_atomic "$RKPVB_SAFE_FLAG" "1
" 0644 || true
      rm -f "$RKPVB_BOOTING_FLAG" 2>/dev/null || true
      printf '[rkpvb] previous boot did not finish after LKM load; entering safe mode\n' >> "$STATUS_LOG" 2>/dev/null || true
    else
      rm -f "$RKPVB_BOOTING_FLAG" 2>/dev/null || true
    fi
  fi

  if [ ! -f "$RKPVB_SAFE_FLAG" ] && [ -f "$RKPVB_AUTOLOAD_FLAG" ] && [ ! -r "$RKPVB_STATUS" ] && [ "$(rkpvb_read_config_state)" != "y" ]; then
    if [ -n "$b_id" ]; then
      write_file_atomic "$RKPVB_BOOTING_FLAG" "$b_id
" 0644 || true
      sync 2>/dev/null || true
    fi
    if msg=$(rkpvb_load_lkm 2>&1); then
      printf '[rkpvb] boot autoload: %s\n' "$msg" >> "$STATUS_LOG" 2>/dev/null || true
    else
      printf '[rkpvb] boot autoload failed: %s\n' "$msg" >> "$STATUS_LOG" 2>/dev/null || true
    fi
    rm -f "$RKPVB_BOOTING_FLAG" 2>/dev/null || true
  fi

  rkpvb_sync >/dev/null 2>&1 || true
}

rkpvb_diag_json() {
  diag_krel="$RKPVB_UNAME_R"
  if [ -z "$diag_krel" ]; then
    diag_krel=$(uname -r 2>/dev/null | tr -d '\r\n')
  fi
  [ -n "$diag_krel" ] || diag_krel="unknown"

  diag_boot_id=""
  if [ -r "$RKPVB_BOOT_ID" ]; then
    diag_boot_id=$(tr -d '\r\n ' < "$RKPVB_BOOT_ID" 2>/dev/null)
  fi

  diag_checked_at=$(date -Iseconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S%z' 2>/dev/null || printf '')
  if [ -z "$diag_checked_at" ]; then
    diag_checked_at="1970-01-01T00:00:00Z"
  fi

  # 1. Inspect kernel config & loaded modules (never touch disk .ko files)
  diag_cfg=$(rkpvb_read_config_state)
  diag_lkm=$(rkpvb_read_lkm_state)

  # 2. Inspect /proc/rkpvb/status (read-only) and targets writability
  diag_iface="unknown"
  diag_iface_reason=""
  diag_status_raw=""
  diag_enabled="null"
  diag_targets="null"
  diag_armed="null"
  diag_patched="null"
  diag_deferred="null"
  diag_miss_argv="null"
  diag_miss_peek="null"
  diag_miss_poke="null"
  diag_miss_arm="null"
  diag_brps="null"

  if [ -r "$RKPVB_STATUS" ]; then
    if diag_status_raw=$(cat "$RKPVB_STATUS" 2>/dev/null); then
      diag_parsed=$(printf '%s\n' "$diag_status_raw" | run_awk '
        {
          gsub(/\r/, "")
          if (NF == 2 && $2 ~ /^[0-9]+$/) {
            vals[$1] = $2
          }
        }
        END {
          if (("enabled" in vals) && ("targets" in vals)) {
            printf "OK|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n",
              vals["enabled"], vals["targets"],
              ("armed" in vals ? vals["armed"] : "null"),
              ("patched" in vals ? vals["patched"] : "null"),
              ("deferred" in vals ? vals["deferred"] : "null"),
              ("miss_argv" in vals ? vals["miss_argv"] : "null"),
              ("miss_peek" in vals ? vals["miss_peek"] : "null"),
              ("miss_poke" in vals ? vals["miss_poke"] : "null"),
              ("miss_arm" in vals ? vals["miss_arm"] : "null"),
              ("brps" in vals ? vals["brps"] : "null")
          } else {
            print "INVALID"
          }
        }
      ')
      case "$diag_parsed" in
        OK\|*)
          diag_iface="available"
          old_ifs="$IFS"
          IFS='|'
          set -- $diag_parsed
          IFS="$old_ifs"
          diag_enabled="$2"
          diag_targets="$3"
          diag_armed="$4"
          diag_patched="$5"
          diag_deferred="$6"
          diag_miss_argv="$7"
          diag_miss_peek="$8"
          diag_miss_poke="$9"
          shift 9
          diag_miss_arm="$1"
          diag_brps="$2"
          ;;
        *)
          diag_iface="invalid"
          diag_iface_reason="status_format_invalid"
          ;;
      esac
    else
      diag_iface="denied"
      diag_iface_reason="status_read_denied"
    fi
  elif [ -e "$RKPVB_STATUS" ]; then
    diag_iface="denied"
    diag_iface_reason="status_read_denied"
  elif [ -d "$RKPVB_PROC_DIR" ]; then
    diag_iface="missing"
    diag_iface_reason="status_node_missing"
  elif [ -e "$RKPVB_PROC_DIR" ]; then
    diag_iface="denied"
    diag_iface_reason="proc_dir_denied"
  else
    diag_iface="missing"
    diag_iface_reason="interface_missing"
  fi

  if [ -w "$RKPVB_TARGETS" ]; then
    diag_writable="true"
  elif [ -e "$RKPVB_TARGETS" ]; then
    diag_writable="false"
  else
    diag_writable="null"
  fi

  # 3. Determine source independently of interface readability
  diag_source="unknown"
  diag_reason="source_unverified"
  if [ "$diag_cfg" = "y" ] && [ "$diag_lkm" = "loaded" ]; then
    diag_source="unknown"
    diag_reason="source_conflict"
  elif [ "$diag_cfg" = "y" ]; then
    diag_source="builtin"
    if [ "$diag_iface" = "available" ]; then
      diag_reason="builtin_config_and_interface"
    elif [ -n "$diag_iface_reason" ]; then
      diag_reason="$diag_iface_reason"
    else
      diag_reason="builtin_config"
    fi
  elif [ "$diag_lkm" = "loaded" ]; then
    diag_source="lkm_loaded"
    if [ "$diag_iface" = "available" ]; then
      diag_reason="lkm_loaded_and_interface"
    elif [ -n "$diag_iface_reason" ]; then
      diag_reason="$diag_iface_reason"
    else
      diag_reason="lkm_loaded"
    fi
  elif [ "$diag_iface" = "available" ] && [ "$diag_lkm" = "not_listed" ]; then
    diag_source="builtin"
    diag_reason="builtin_interface_only"
  elif [ "$diag_cfg" = "n" ] && [ "$diag_lkm" = "not_listed" ] && [ "$diag_iface" = "missing" ]; then
    diag_source="unsupported"
    diag_reason="config_disabled_and_no_module"
  else
    diag_source="unknown"
    if [ "$diag_iface" = "available" ]; then
      diag_reason="source_unverified"
    elif [ "$diag_iface" = "invalid" ]; then
      diag_reason="status_format_invalid"
    elif [ "$diag_iface" = "denied" ]; then
      diag_reason="$diag_iface_reason"
    elif [ "$diag_cfg" = "m" ] && [ "$diag_lkm" = "not_listed" ]; then
      diag_reason="lkm_not_loaded"
    else
      diag_reason="interface_missing"
    fi
  fi

  diag_kmi=$(rkpvb_kmi_tag "$diag_krel")
  if rkpvb_has_lkm_candidate "$diag_krel"; then
    diag_lkm_avail="true"
  else
    diag_lkm_avail="false"
  fi
  if [ -f "$RKPVB_AUTOLOAD_FLAG" ]; then
    diag_autoload="true"
  else
    diag_autoload="false"
  fi
  if [ -f "$RKPVB_SAFE_FLAG" ]; then
    diag_safe="true"
  else
    diag_safe="false"
  fi
  diag_perm="false"
  if [ "$diag_lkm" = "loaded" ] && [ -r "$RKPVB_MODULES" ]; then
    if run_awk '$1 == "rkpvb" && index($0, "[permanent]") > 0 { found=1 } END { exit found ? 0 : 1 }' "$RKPVB_MODULES" 2>/dev/null; then
      diag_perm="true"
    fi
  fi

  printf '{\n'
  printf '  "schema_version": 1,\n'
  printf '  "kernel_release": "%s",\n' "$(rkpvb_json_escape "$diag_krel")"
  printf '  "kmi": "%s",\n' "$(rkpvb_json_escape "$diag_kmi")"
  printf '  "boot_id": %s,\n' "$(if [ -n "$diag_boot_id" ]; then printf '"%s"' "$(rkpvb_json_escape "$diag_boot_id")"; else printf 'null'; fi)"
  printf '  "source": "%s",\n' "$diag_source"
  printf '  "interface": "%s",\n' "$diag_iface"
  printf '  "writable": %s,\n' "$diag_writable"
  printf '  "lkm_available": %s,\n' "$diag_lkm_avail"
  printf '  "autoload": %s,\n' "$diag_autoload"
  printf '  "safe_mode": %s,\n' "$diag_safe"
  printf '  "permanent": %s,\n' "$diag_perm"
  printf '  "reason": "%s",\n' "$diag_reason"
  printf '  "device_boot_state": null,\n'
  printf '  "evidence": {\n'
  printf '    "config_rkpvb": "%s",\n' "$diag_cfg"
  printf '    "proc_modules": "%s"\n' "$diag_lkm"
  printf '  },\n'
  printf '  "counters": {\n'
  printf '    "enabled": %s,\n' "$diag_enabled"
  printf '    "targets": %s,\n' "$diag_targets"
  printf '    "armed": %s,\n' "$diag_armed"
  printf '    "patched": %s,\n' "$diag_patched"
  printf '    "deferred": %s,\n' "$diag_deferred"
  printf '    "miss_argv": %s,\n' "$diag_miss_argv"
  printf '    "miss_peek": %s,\n' "$diag_miss_peek"
  printf '    "miss_poke": %s,\n' "$diag_miss_poke"
  printf '    "miss_arm": %s,\n' "$diag_miss_arm"
  printf '    "brps": %s\n' "$diag_brps"
  printf '  },\n'
  printf '  "checked_at": "%s"\n' "$(rkpvb_json_escape "$diag_checked_at")"
  printf '}\n'
}

rkpvb_sync() {
  [ -w "$RKPVB_TARGETS" ] || return 0
  load_conf_vars
  if [ "$green_vbstate" = "0" ]; then
    printf '0\n' > "$RKPVB_ENABLE" 2>/dev/null
    printf '\n' > "$RKPVB_TARGETS" 2>/dev/null
    return 0
  fi
  ensure_state_dir || return 1
  rkpvb_pkgs_list="${RKP_RKPVB_PACKAGES_LIST:-/data/system/packages.list}"
  rkpvb_de_root="${RKP_RKPVB_DE_ROOT:-/data/user_de/0}"
  rkpvb_data_root="${RKP_RKPVB_DATA_ROOT:-/data/data}"
  rkpvb_tgt_tmp="$STATE_DIR/.rkpvb.tgt.$$"
  rkpvb_out_tmp="$STATE_DIR/.rkpvb.out.$$"
  rkpvb_fb_tmp="$STATE_DIR/.rkpvb.fb.$$"
  clean_list_file "$GREEN_LIST" \
    | run_awk '
      NF {
        pkg = $1
        mode = ($2 == "der") ? "der" : "octet"
        if (!seen[pkg]++) print pkg " " mode
      }
    ' > "$rkpvb_tgt_tmp" 2>/dev/null
  if [ ! -s "$rkpvb_tgt_tmp" ]; then
    rm -f "$rkpvb_tgt_tmp"
    printf '\n' > "$RKPVB_TARGETS" 2>/dev/null
    [ -w "$RKPVB_ENABLE" ] && printf '1\n' > "$RKPVB_ENABLE" 2>/dev/null
    return 0
  fi
  # Resolve each package to its uid without binder IPC (`pm list packages -U`
  # fails with "Failed transaction" in the boot context) and without relying on
  # CE storage (/data/data is still encrypted before first unlock when
  # boot-completed runs). Prefer /data/system/packages.list (DE storage), then
  # /data/user_de/0 (DE data dir), then /data/data (CE data dir).
  : > "$rkpvb_out_tmp"
  rkpvb_cnt=0
  rkpvb_bytes=0
  rkpvb_has_der=0
  if [ -r "$rkpvb_pkgs_list" ] && [ -s "$rkpvb_pkgs_list" ]; then
    run_awk '
      NR == FNR {
        gsub(/\r/, "")
        if ($1 != "" && $2 ~ /^[0-9]+$/ && !($1 in uid)) uid[$1] = $2
        next
      }
      {
        gsub(/\r/, "")
        pkg = $1
        mode = ($2 == "der") ? "der" : "octet"
        if (pkg != "" && (pkg in uid) && !seen[pkg]++) {
          ln = uid[pkg] " " pkg (mode == "der" ? " der" : "")
          if (b + length(ln) + 1 > 4096) exit
          print ln
          b += length(ln) + 1
          c++
          if (c >= 32) exit
        }
      }
    ' "$rkpvb_pkgs_list" "$rkpvb_tgt_tmp" > "$rkpvb_out_tmp" 2>/dev/null
    rkpvb_cnt=$(run_awk 'NF { n++ } END { print n + 0 }' "$rkpvb_out_tmp" 2>/dev/null)
    rkpvb_cnt="${rkpvb_cnt:-0}"
  fi
  if [ "$rkpvb_cnt" -eq 0 ]; then
    : > "$rkpvb_out_tmp"
    while IFS=' ' read -r rkpvb_pkg rkpvb_mode || [ -n "$rkpvb_pkg" ]; do
      [ -n "$rkpvb_pkg" ] || continue
      rkpvb_uid=$(stat -c %u "$rkpvb_de_root/$rkpvb_pkg" 2>/dev/null | tr -d '\r')
      case "$rkpvb_uid" in
        ''|*[!0-9]*)
          rkpvb_uid=$(stat -c %u "$rkpvb_data_root/$rkpvb_pkg" 2>/dev/null | tr -d '\r')
          ;;
      esac
      case "$rkpvb_uid" in ''|*[!0-9]*) continue ;; esac
      if [ "$rkpvb_mode" = "der" ]; then
        rkpvb_line="$rkpvb_uid $rkpvb_pkg der"
      else
        rkpvb_line="$rkpvb_uid $rkpvb_pkg"
      fi
      rkpvb_nb=$(( ${#rkpvb_line} + 1 ))
      [ $(( rkpvb_bytes + rkpvb_nb )) -le 4096 ] || break
      printf '%s\n' "$rkpvb_line" >> "$rkpvb_out_tmp"
      rkpvb_cnt=$(( rkpvb_cnt + 1 ))
      rkpvb_bytes=$(( rkpvb_bytes + rkpvb_nb ))
      [ "$rkpvb_cnt" -ge 32 ] && break
    done < "$rkpvb_tgt_tmp"
  fi
  rm -f "$rkpvb_tgt_tmp"
  if [ "$rkpvb_cnt" -eq 0 ]; then
    # Scoped apps are listed but none resolved to a uid (e.g. data dirs not
    # ready yet during early boot); keep whatever is already programmed.
    rm -f "$rkpvb_out_tmp" "$rkpvb_fb_tmp"
    [ -w "$RKPVB_ENABLE" ] && printf '1\n' > "$RKPVB_ENABLE" 2>/dev/null
    return 0
  fi
  if run_awk '$3 == "der" { found=1 } END { exit found ? 0 : 1 }' "$rkpvb_out_tmp" 2>/dev/null; then
    rkpvb_has_der=1
  fi
  dd if="$rkpvb_out_tmp" of="$RKPVB_TARGETS" bs=4096 count=1 2>/dev/null
  rkpvb_rc=$?
  if [ "$rkpvb_rc" -ne 0 ] && [ "$rkpvb_has_der" -eq 1 ]; then
    # Fallback for older rkpvb kernels that accept only "uid package".
    run_awk 'NF >= 2 { print $1 " " $2 }' "$rkpvb_out_tmp" > "$rkpvb_fb_tmp" 2>/dev/null
    dd if="$rkpvb_fb_tmp" of="$RKPVB_TARGETS" bs=4096 count=1 2>/dev/null
    rkpvb_rc=$?
    if [ "$rkpvb_rc" -eq 0 ]; then
      printf '[rkpvb] kernel rejected der targets; fell back to octet-only\n' >> "$STATUS_LOG" 2>/dev/null || true
    fi
  fi
  rm -f "$rkpvb_out_tmp" "$rkpvb_fb_tmp"
  [ "$rkpvb_rc" -eq 0 ] || return 1
  [ -w "$RKPVB_ENABLE" ] && printf '1\n' > "$RKPVB_ENABLE" 2>/dev/null
  printf '[rkpvb] synced %s target(s)\n' "$rkpvb_cnt" >> "$STATUS_LOG" 2>/dev/null || true
  return 0
}

cmd="${1:-}"
case "$cmd" in
  snapshot)
    prov=$(read_state_field "provider")
    printf '===MODPROP===\n'
    [ -r "$MODPROP" ] && cat "$MODPROP"
    printf '===STATE===\n'
    [ -r "$STATE_FILE" ] && cat "$STATE_FILE"
    printf '===CONF===\n'
    read_conf_summary
    if [ -w "$RKPVB_TARGETS" ]; then printf 'rkpvb_supported=1\n'; else printf 'rkpvb_supported=0\n'; fi
    printf '===STATUS_LOG===\n'
    [ -r "$STATUS_LOG" ] && cat "$STATUS_LOG"
    printf '===PROPS===\n'
    if command -v getprop >/dev/null 2>&1; then
      printf 'ro.product.manufacturer=%s\n' "$(getprop ro.product.manufacturer 2>/dev/null | tr -d '\r')"
      printf 'ro.product.manufacturer_for_attestation=%s\n' "$(getprop ro.product.manufacturer_for_attestation 2>/dev/null | tr -d '\r')"
    fi
    printf '===SCOPE===\n'
    emit_provider_scope "$prov"
    printf '===RULES===\n'
    [ -r "$RULES_FILE" ] && cat "$RULES_FILE"
    printf '===FULL===\n'
    clean_list_file "$FULL_LIST"
    printf '===STEALTH===\n'
    clean_list_file "$STEALTH_LIST"
    printf '===KEEP===\n'
    clean_list_file "$KEEP_LIST"
    printf '===GREEN===\n'
    clean_list_file "$GREEN_LIST"
    printf '===DETECTORS===\n'
    if [ -r "$MOD_DETECTORS" ]; then
      clean_list_file "$MOD_DETECTORS"
    elif [ -r "$DETECTORS_FILE" ]; then
      clean_list_file "$DETECTORS_FILE"
    fi
    kb_path=$(read_state_field "keybox_path")
    kb_rkp_mfr=$(read_state_field "rkp_mfr")
    kb_rkp_status="none"
    kb_live_mfr=""
    kb_probe_status="non_rkp"
    if [ -n "$kb_path" ] && [ -f "$kb_path" ] && [ -r "$kb_path" ]; then
      kb_res=$(extract_keybox_rkp_mfr "$kb_path" 2>/dev/null || true)
      case "$kb_res" in
        RKP:*)
          kb_cand=$(printf '%s' "${kb_res#RKP:}" | tr -d '\r\n')
          if [ -n "$kb_cand" ] && is_valid_mfr "$kb_cand"; then
            kb_probe_status="mfr"
            kb_live_mfr="$kb_cand"
          else
            kb_probe_status="unknown"
          fi
          ;;
      esac
    fi
    if [ -n "$kb_rkp_mfr" ]; then
      kb_rkp_status="mfr"
    elif [ -n "$kb_path" ]; then
      kb_rkp_status="$kb_probe_status"
    fi
    printf '===KEYBOX===\n'
    printf 'rkp_status=%s\n' "$kb_rkp_status"
    printf 'live_rkp_mfr=%s\n' "$kb_live_mfr"

    eval_omk_strongbox_gating
    sb_present=0
    sb_kind="none"
    sb_mfr=""
    if [ -f "$SB_KEYBOX" ]; then
      sb_present=1
      if is_strongbox_local_xml "$SB_KEYBOX"; then
        sb_kind="local"
      else
        sb_res=$(extract_keybox_rkp_mfr "$SB_KEYBOX" 2>/dev/null || true)
        case "$sb_res" in
          RKP:*)
            sb_cand=$(printf '%s' "${sb_res#RKP:}" | tr -d '\r\n')
            if [ -n "$sb_cand" ]; then
              sb_kind="rkp"
              sb_mfr="$sb_cand"
            else
              sb_kind="custom"
            fi
            ;;
          *)
            sb_kind="custom"
            ;;
        esac
      fi
    fi
    sb_backup=0
    [ -f "$SB_BACKUP" ] && sb_backup=1
    printf '===STRONGBOX===\n'
    printf 'omk=%s\nomk_reason=%s\npresent=%s\nkind=%s\nrkp_mfr=%s\nbackup=%s\n' \
      "$sb_omk" "$sb_omk_reason" "$sb_present" "$sb_kind" "$sb_mfr" "$sb_backup"

    sb_off_enabled=0
    [ -f "$SB_OFF_FLAG" ] && sb_off_enabled=1
    sb_boot_id=$(cat /proc/sys/kernel/random/boot_id)
    sb_off_status=$(cat "$SB_OFF_STATUS" 2>/dev/null)
    if ! printf '%s\n' "$sb_off_status" | grep -qxF "boot_id=$sb_boot_id"; then
      sb_off_status=""
    fi
    sb_root_ok=0
    if [ -d /data/adb/ksu ]; then
      sb_root_ok=1
    fi
    sb_device_ok=0
    if [ "$sb_root_ok" = "1" ] && [ "$sb_omk" = "1" ]; then
      if printf '%s\n' "$sb_off_status" | grep -qxE 'state=(pending|active|partial)' ||
         { [ -f "$STATE_DIR/strongbox_off.mode" ] &&
           { [ "$(cat "$STATE_DIR/strongbox_off.pending" 2>/dev/null)" = "$sb_boot_id" ] ||
             [ "$(cat "$STATE_DIR/strongbox_off.applied" 2>/dev/null)" = "$sb_boot_id" ]; }; } ||
         strongbox_detect_arch >/dev/null 2>&1; then
        sb_device_ok=1
      fi
    fi
    sb_conflict=""
    standalone="/data/adb/modules/disable_strongbox"
    wrapper="/data/adb/omk/keymint"
    if [ -d "$standalone" ] && [ ! -f "$standalone/disable" ] && [ ! -f "$standalone/remove" ]; then
      sb_conflict="module"
    elif [ "$(omk_wrapper_owner "$wrapper")" = "foreign" ]; then
      sb_conflict="wrapper"
    fi
    printf '===STRONGBOX_OFF===\n'
    printf 'enabled=%s\nroot_ok=%s\ndevice_ok=%s\nomk_ok=%s\nconflict=%s\n' \
      "$sb_off_enabled" "$sb_root_ok" "$sb_device_ok" "$sb_omk" "$sb_conflict"
    printf '%s\n' "$sb_off_status"
    ;;

  list-pkgs)
    if command -v pm >/dev/null 2>&1; then
      pm_bin=pm
    elif [ -x /system/bin/pm ]; then
      pm_bin=/system/bin/pm
    else
      exit 0
    fi
    emit_pm_group() {
      flag="$1"
      sflag="$2"
      raw=$("$pm_bin" list packages "$flag" -U 2>/dev/null || true)
      if ! printf '%s\n' "$raw" | grep -q '^package:'; then
        raw=$("$pm_bin" list packages "$flag" 2>/dev/null || true)
      fi
      printf '%s\n' "$raw" | run_awk -v sys="$sflag" '
        /^package:/ {
          gsub(/\r/, "")
          ln = substr($0, 9)
          uid = ""
          pkg = ln
          uidx = index(ln, " uid:")
          if (uidx > 0) {
            pkg = substr(ln, 1, uidx - 1)
            uid = substr(ln, uidx + 5)
            gsub(/[^0-9].*$/, "", uid)
          }
          gsub(/[ \t]+$/, "", pkg)
          if (pkg != "") print pkg "\t" sys "\t" uid
        }
      '
    }
    # Emit: <pkg>\t<is_system 1|0>\t<uid>\t<is_green 1|0>
    green_flat=$(clean_list_file "$GREEN_LIST" | run_awk 'NF { print $1 }' | tr '\n' ' ')
    {
      emit_pm_group -s 1
      emit_pm_group -3 0
    } | run_awk -v green_str="$green_flat" '
      BEGIN {
        FS = "\t"
        n = split(green_str, arr, / +/)
        for (i = 1; i <= n; i++) if (arr[i] != "") g[arr[i]] = 1
      }
      !seen[$1]++ { print $0 "\t" (($1 in g) ? 1 : 0) }
    ' | sort
    ;;

  set-app)
    pkg="${2:-}"
    mode="${3:-}"
    is_valid_pkg "$pkg" || { echo "invalid package: $pkg" >&2; exit 2; }
    if [ "$mode" != "default" ] && [ "$pkg" = "com.google.android.gms.unstable" ]; then
      echo "refusing to override locked worker: $pkg" >&2
      exit 3
    fi
    case "$mode" in
      default)
        rewrite_list_without_pkg "$FULL_LIST" "$pkg" "remove" || exit 1
        rewrite_list_without_pkg "$STEALTH_LIST" "$pkg" "remove" || exit 1
        rewrite_list_without_pkg "$KEEP_LIST" "$pkg" "remove" || exit 1
        ;;
      full)
        rewrite_list_without_pkg "$FULL_LIST" "$pkg" "add" || exit 1
        rewrite_list_without_pkg "$STEALTH_LIST" "$pkg" "remove" || exit 1
        rewrite_list_without_pkg "$KEEP_LIST" "$pkg" "remove" || exit 1
        ;;
      stealth)
        rewrite_list_without_pkg "$STEALTH_LIST" "$pkg" "add" || exit 1
        rewrite_list_without_pkg "$FULL_LIST" "$pkg" "remove" || exit 1
        rewrite_list_without_pkg "$KEEP_LIST" "$pkg" "remove" || exit 1
        ;;
      keep)
        rewrite_list_without_pkg "$KEEP_LIST" "$pkg" "add" || exit 1
        rewrite_list_without_pkg "$FULL_LIST" "$pkg" "remove" || exit 1
        rewrite_list_without_pkg "$STEALTH_LIST" "$pkg" "remove" || exit 1
        ;;
      *)
        echo "invalid mode: $mode" >&2
        exit 2
        ;;
    esac
    ;;

  green-set)
    pkg="${2:-}"
    val="${3:-}"
    is_valid_pkg "$pkg" || { echo "invalid package: $pkg" >&2; exit 2; }
    case "$val" in
      1|octet) rewrite_green_list "$GREEN_LIST" "$pkg" "octet" || exit 1 ;;
      der) rewrite_green_list "$GREEN_LIST" "$pkg" "der" || exit 1 ;;
      0|off) rewrite_green_list "$GREEN_LIST" "$pkg" "remove" || exit 1 ;;
      *) echo "invalid flag: $val" >&2; exit 2 ;;
    esac
    echo "ok"
    ;;

  set-apps)
    mode="${2:-}"
    case "$mode" in
      default|full|stealth|keep) ;;
      *) echo "invalid mode: $mode" >&2; exit 2 ;;
    esac
    ensure_state_dir || exit 1
    batch_tmp="$STATE_DIR/.batch.tmp.$$"
    cleanup_batch() { rm -f "$batch_tmp"; }
    trap '_rc=$?; cleanup_batch; exit "$_rc"' EXIT
    trap 'exit 143' HUP INT TERM

    if [ "$#" -ge 3 ]; then
      shift 2
      read_validated_pkgs_file "$mode" "$batch_tmp" "$@"
    else
      read_validated_pkgs_file "$mode" "$batch_tmp"
    fi
    rc=$?
    [ "$rc" -eq 0 ] || exit "$rc"

    if [ -s "$batch_tmp" ]; then
      case "$mode" in
        default)
          rewrite_list_batch "$FULL_LIST" "remove" "$batch_tmp" || exit 1
          rewrite_list_batch "$STEALTH_LIST" "remove" "$batch_tmp" || exit 1
          rewrite_list_batch "$KEEP_LIST" "remove" "$batch_tmp" || exit 1
          ;;
        full)
          rewrite_list_batch "$STEALTH_LIST" "remove" "$batch_tmp" || exit 1
          rewrite_list_batch "$KEEP_LIST" "remove" "$batch_tmp" || exit 1
          rewrite_list_batch "$FULL_LIST" "add" "$batch_tmp" || exit 1
          ;;
        stealth)
          rewrite_list_batch "$FULL_LIST" "remove" "$batch_tmp" || exit 1
          rewrite_list_batch "$KEEP_LIST" "remove" "$batch_tmp" || exit 1
          rewrite_list_batch "$STEALTH_LIST" "add" "$batch_tmp" || exit 1
          ;;
        keep)
          rewrite_list_batch "$FULL_LIST" "remove" "$batch_tmp" || exit 1
          rewrite_list_batch "$STEALTH_LIST" "remove" "$batch_tmp" || exit 1
          rewrite_list_batch "$KEEP_LIST" "add" "$batch_tmp" || exit 1
          ;;
      esac
    fi
    rm -f "$batch_tmp"
    trap - EXIT HUP INT TERM
    ;;

  set-conf)
    [ "$#" -eq 4 ] || { echo "usage: $0 set-conf <sync_omk> <spoof_vendor> <debug>" >&2; exit 2; }
    sync_omk="$2"
    spoof_vendor="$3"
    debug="$4"
    for v in "$sync_omk" "$spoof_vendor" "$debug"; do
      case "$v" in
        0|1) ;;
        *) echo "invalid boolean flag: $v" >&2; exit 2 ;;
      esac
    done
    apply_conf_change set "$sync_omk" "$spoof_vendor" "$debug" || exit $?
    ;;

  patch-conf)
    shift
    [ "$#" -ge 1 ] || { echo "usage: $0 patch-conf key=value [...]" >&2; exit 2; }
    patch_sync_omk=""
    patch_spoof_vendor=""
    patch_debug=""
    patch_green_vbstate=""
    for kv in "$@"; do
      case "$kv" in
        sync_omk=0|sync_omk=1) patch_sync_omk="${kv#*=}" ;;
        spoof_vendor=0|spoof_vendor=1) patch_spoof_vendor="${kv#*=}" ;;
        debug=0|debug=1) patch_debug="${kv#*=}" ;;
        green_vbstate=0|green_vbstate=1) patch_green_vbstate="${kv#*=}" ;;
        *) echo "invalid config arg: $kv" >&2; exit 2 ;;
      esac
    done
    apply_conf_change patch "$patch_sync_omk" "$patch_spoof_vendor" "$patch_debug" "$patch_green_vbstate" || exit $?
    ;;

  reset-conf)
    apply_conf_change reset || exit $?
    ;;

  reset-lists)
    rm -f "$FULL_LIST" "$STEALTH_LIST" "$KEEP_LIST"
    ;;

  hot-apply)
    rkpvb_sync 2>/dev/null || true
    if [ -n "$BUSYBOX_BIN" ]; then
      exec "$BUSYBOX_BIN" sh "$MODDIR/post-fs-data.sh" --hot-apply
    else
      exec sh "$MODDIR/post-fs-data.sh" --hot-apply
    fi
    ;;

  scan-apps)
    rkpvb_sync 2>/dev/null || true
    if [ -n "$BUSYBOX_BIN" ]; then
      exec "$BUSYBOX_BIN" sh "$MODDIR/post-fs-data.sh" --scan-apps
    else
      exec sh "$MODDIR/post-fs-data.sh" --scan-apps
    fi
    ;;

  restart-app)
    pkg="${2:-}"
    is_valid_pkg "$pkg" || { echo "invalid package: $pkg" >&2; exit 2; }
    if is_restart_protected "$pkg"; then
      echo "refusing to force-stop protected package: $pkg" >&2
      exit 3
    fi
    if command -v am >/dev/null 2>&1; then
      am force-stop "$pkg"
    elif [ -x /system/bin/am ]; then
      /system/bin/am force-stop "$pkg"
    else
      echo "am command unavailable" >&2
      exit 1
    fi
    ;;

  restart-apps)
    if command -v am >/dev/null 2>&1; then
      am_bin="am"
    elif [ -x /system/bin/am ]; then
      am_bin="/system/bin/am"
    else
      echo "am command unavailable" >&2
      exit 1
    fi
    ensure_state_dir || exit 1
    batch_tmp="$STATE_DIR/.batch.tmp.$$"
    cleanup_restart() { rm -f "$batch_tmp"; }
    trap '_rc=$?; cleanup_restart; exit "$_rc"' EXIT
    trap 'exit 143' HUP INT TERM

    if [ "$#" -ge 2 ]; then
      shift 1
      read_validated_pkgs_file "default" "$batch_tmp" "$@"
    else
      read_validated_pkgs_file "default" "$batch_tmp"
    fi
    rc=$?
    [ "$rc" -eq 0 ] || exit "$rc"

    stopped=0
    skipped=0
    failed_pkgs=""
    while IFS= read -r pkg || [ -n "$pkg" ]; do
      [ -n "$pkg" ] || continue
      if is_restart_protected "$pkg"; then
        skipped=$((skipped + 1))
        continue
      fi
      if "$am_bin" force-stop "$pkg" >/dev/null 2>&1; then
        stopped=$((stopped + 1))
      else
        failed_pkgs="${failed_pkgs} ${pkg}"
      fi
    done < "$batch_tmp"

    rm -f "$batch_tmp"
    trap - EXIT HUP INT TERM
    printf 'stopped=%d skipped=%d\n' "$stopped" "$skipped"
    for fpkg in $failed_pkgs; do
      printf 'failed=%s\n' "$fpkg"
    done
    ;;

  keybox-info)
    collect_keybox_targets
    t1_before="$kb_t1"
    t2_before="$kb_t2"
    set --
    [ -n "$t1_before" ] && set -- "$t1_before"
    [ -n "$t2_before" ] && set -- "$@" "$t2_before"

    if [ "$#" -eq 0 ]; then
      printf '{"files":[],"inspect_error":null,"revocation":null}\n'
      exit 0
    fi

    hashes_before=$(build_hashes_json "$@" 2>/dev/null) || hashes_before=""

    err_tmp="/dev/null"
    if ensure_state_dir 2>/dev/null; then
      err_tmp="$STATE_DIR/.kb.err.$$"
      trap '_rc=$?; rm -f "$err_tmp"; exit "$_rc"' EXIT
      trap 'exit 143' HUP INT TERM
    fi
    insp_rc=0
    insp_out=$(run_kbtool inspect "$@" 2>"$err_tmp") || insp_rc=$?
    err_msg=""
    [ "$err_tmp" != "/dev/null" ] && [ -s "$err_tmp" ] && err_msg=$(tr -d '\r' < "$err_tmp" 2>/dev/null || true)
    [ "$err_tmp" != "/dev/null" ] && rm -f "$err_tmp"
    trap - EXIT HUP INT TERM

    collect_keybox_targets
    hashes_after=""
    if [ "$kb_t1" = "$t1_before" ] && [ "$kb_t2" = "$t2_before" ]; then
      hashes_after=$(build_hashes_json "$@" 2>/dev/null) || hashes_after=""
    fi

    rev_json="null"
    if [ -n "$hashes_before" ] && [ -n "$hashes_after" ] && [ "$hashes_before" = "$hashes_after" ] && [ -r "$REVOCATION_LAST" ]; then
      cached=$(tr -d '\r\n' < "$REVOCATION_LAST" 2>/dev/null || true)
      prefix="{\"hashes\":${hashes_after},\"result\":"
      case "$cached" in
        "${prefix}"*\})
          rev_json="${cached#"$prefix"}"
          rev_json="${rev_json%\}}"
          ;;
      esac
    fi

    insp_clean=$(printf '%s' "$insp_out" | tr -d '\r')
    if [ "$insp_rc" -eq 0 ] && printf '%s\n' "$insp_clean" | run_awk 'NR == 1 && /^\{.*"files".*\}$/ { ok=1 } NR > 1 { ok=0; exit } END { exit !ok }'; then
      insp_prefix="${insp_clean%\}}"
      printf '%s,"inspect_error":null,"revocation":%s}\n' "$insp_prefix" "$rev_json"
    else
      [ -n "$err_msg" ] || err_msg="${insp_clean:-kbtool inspect failed}"
      printf '{"files":[],"inspect_error":"%s","revocation":%s}\n' "$(json_escape "$err_msg")" "$rev_json"
    fi
    ;;

  revocation-check)
    collect_keybox_targets
    t1_before="$kb_t1"
    t2_before="$kb_t2"
    set --
    [ -n "$t1_before" ] && set -- "$t1_before"
    [ -n "$t2_before" ] && set -- "$@" "$t2_before"

    if [ "$#" -eq 0 ]; then
      printf '{"ok":false,"error":"No keybox files found"}\n'
      exit 1
    fi
    if ! hashes_before=$(build_hashes_json "$@" 2>/dev/null); then
      printf '{"ok":false,"error":"Keybox file unreadable"}\n'
      exit 1
    fi

    err_tmp="/dev/null"
    if ensure_state_dir 2>/dev/null; then
      err_tmp="$STATE_DIR/.kb.err.$$"
      trap '_rc=$?; rm -f "$err_tmp"; exit "$_rc"' EXIT
      trap 'exit 143' HUP INT TERM
    fi
    rev_rc=0
    rev_out=$(run_kbtool revocation "$@" 2>"$err_tmp") || rev_rc=$?
    err_msg=""
    [ "$err_tmp" != "/dev/null" ] && [ -s "$err_tmp" ] && err_msg=$(tr -d '\r' < "$err_tmp" 2>/dev/null || true)
    [ "$err_tmp" != "/dev/null" ] && rm -f "$err_tmp"
    trap - EXIT HUP INT TERM

    collect_keybox_targets
    hashes_after=""
    if [ "$kb_t1" = "$t1_before" ] && [ "$kb_t2" = "$t2_before" ]; then
      hashes_after=$(build_hashes_json "$@" 2>/dev/null) || hashes_after=""
    fi
    if [ -z "$hashes_after" ] || [ "$hashes_after" != "$hashes_before" ]; then
      printf '{"ok":false,"error":"keybox changed during the check; try again"}\n'
      exit 1
    fi

    rev_clean=$(printf '%s' "$rev_out" | tr -d '\r')
    if [ "$rev_rc" -eq 0 ] && printf '%s\n' "$rev_clean" | run_awk 'NR == 1 && /^\{.*"ok"[ \t]*:[ \t]*true.*\}$/ { ok=1 } NR > 1 { ok=0; exit } END { exit !ok }'; then
      if ensure_state_dir 2>/dev/null; then
        write_file_atomic "$REVOCATION_LAST" "{\"hashes\":${hashes_after},\"result\":${rev_clean}}
" 0600 2>/dev/null || true
      fi
      printf '%s\n' "$rev_clean"
      exit 0
    fi
    if printf '%s\n' "$rev_clean" | run_awk 'NR == 1 && /^\{.*\}$/ { ok=1 } NR > 1 { ok=0; exit } END { exit !ok }'; then
      printf '%s\n' "$rev_clean"
    else
      [ -n "$err_msg" ] || err_msg="${rev_clean:-kbtool revocation failed}"
      printf '{"ok":false,"error":"%s"}\n' "$(json_escape "$err_msg")"
    fi
    exit 1
    ;;

  sb-disable)
    case "${2:-}" in
      0|1) ;;
      *) echo "usage: $0 sb-disable <0|1>" >&2; exit 1 ;;
    esac
    ensure_state_dir || exit 1
    rkp_lock_acquire 30 || { echo "Busy: another operation is still running; try again." >&2; exit 1; }
    trap '_rc=$?; rm -f "${SB_OFF_FLAG}.tmp.$$"; rkp_lock_release; exit "$_rc"' EXIT
    trap 'exit 143' HUP INT TERM
    if [ "$2" = "1" ]; then
      write_file_atomic "$SB_OFF_FLAG" "" 0644
    else
      rm -f "$SB_OFF_FLAG"
    fi
    exit $?
    ;;

  sb-generate)
    ensure_state_dir || exit 1
    rkp_lock_acquire 30 || { echo "Busy: another operation is still running; try again." >&2; exit 1; }
    sb_tmp="$OMK_DIR/keybox_strongbox.xml.rkpscope.tmp.$$"
    trap '_rc=$?; rm -f "$sb_tmp" "${sb_tmp}.part" "${SB_BACKUP}.tmp.$$"; rkp_lock_release; exit "$_rc"' EXIT
    trap 'exit 143' HUP INT TERM
    eval_omk_strongbox_gating
    if [ "$sb_omk" != "1" ]; then
      echo "A separate StrongBox keybox is only supported by Oh My Keymint (reason=$sb_omk_reason)" >&2
      exit 1
    fi
    if ! run_kbtool gen-strongbox "$sb_tmp" >/dev/null; then
      echo "StrongBox keybox generation failed" >&2
      exit 1
    fi
    if [ ! -s "$sb_tmp" ] || ! run_awk '
      /<NumberOfKeyboxes>1<\/NumberOfKeyboxes>/ { n_kb++ }
      /<Key algorithm=/ { n_key++ }
      /-----BEGIN CERTIFICATE-----/ { n_cert++ }
      /-----BEGIN EC PRIVATE KEY-----/ { n_ec++ }
      /-----BEGIN RSA PRIVATE KEY-----/ { n_rsa++ }
      END { exit !(n_kb == 1 && n_key == 2 && n_cert == 6 && n_ec == 1 && n_rsa == 1) }
    ' "$sb_tmp"; then
      echo "Generated StrongBox keybox failed validation" >&2
      exit 1
    fi
    if ! apply_omk_file_attrs "$sb_tmp"; then
      echo "could not set owner/mode/SELinux context" >&2
      exit 1
    fi
    if [ -f "$SB_KEYBOX" ]; then
      do_backup=0
      if [ ! -f "$SB_BACKUP" ]; then
        do_backup=1
      elif ! is_strongbox_local_xml "$SB_KEYBOX"; then
        is_valid_strongbox_xml "$SB_KEYBOX" && do_backup=1
      fi
      if [ "$do_backup" = "1" ]; then
        if ! backup_strongbox_xml; then
          echo "Failed to back up existing StrongBox keybox" >&2
          exit 1
        fi
      fi
    fi
    if ! mv -f "$sb_tmp" "$SB_KEYBOX" 2>/dev/null; then
      echo "Failed to install StrongBox keybox" >&2
      exit 1
    fi
    rkp_lock_release
    trap - EXIT HUP INT TERM
    printf 'Generated a local self-signed StrongBox keybox (EC P-256 + RSA 2048). OMK reloads it automatically. Keys previously created in StrongBox are retired, so apps using StrongBox keys may need to sign in or re-enroll.\n'
    ;;

  sb-remove)
    ensure_state_dir || exit 1
    rkp_lock_acquire 30 || { echo "Busy: another operation is still running; try again." >&2; exit 1; }
    trap '_rc=$?; rm -f "${SB_BACKUP}.tmp.$$"; rkp_lock_release; exit "$_rc"' EXIT
    trap 'exit 143' HUP INT TERM
    eval_omk_strongbox_gating
    if [ "$sb_omk" != "1" ]; then
      echo "A separate StrongBox keybox is only supported by Oh My Keymint (reason=$sb_omk_reason)" >&2
      exit 1
    fi
    if [ -f "$SB_KEYBOX" ]; then
      do_backup=0
      if ! is_strongbox_local_xml "$SB_KEYBOX"; then
        if [ ! -f "$SB_BACKUP" ]; then
          do_backup=1
        elif is_valid_strongbox_xml "$SB_KEYBOX"; then
          do_backup=1
        fi
      fi
      if [ "$do_backup" = "1" ]; then
        if ! backup_strongbox_xml; then
          echo "Failed to back up existing StrongBox keybox" >&2
          exit 1
        fi
      fi
      if ! rm -f "$SB_KEYBOX" 2>/dev/null; then
        echo "Failed to remove StrongBox keybox" >&2
        exit 1
      fi
    fi
    rkp_lock_release
    trap - EXIT HUP INT TERM
    printf 'Removed keybox_strongbox.xml; StrongBox now follows the TEE keybox. Keys previously created in StrongBox are retired.\n'
    ;;

  sb-restore)
    ensure_state_dir || exit 1
    rkp_lock_acquire 30 || { echo "Busy: another operation is still running; try again." >&2; exit 1; }
    sb_tmp="$OMK_DIR/keybox_strongbox.xml.rkpscope.tmp.$$"
    bak_tmp="${SB_BACKUP}.tmp.$$"
    keep_bak=0
    trap '_rc=$?; rm -f "$sb_tmp"; [ "$keep_bak" = "1" ] || rm -f "$bak_tmp"; rkp_lock_release; exit "$_rc"' EXIT
    trap 'exit 143' HUP INT TERM
    eval_omk_strongbox_gating
    if [ "$sb_omk" != "1" ]; then
      echo "A separate StrongBox keybox is only supported by Oh My Keymint (reason=$sb_omk_reason)" >&2
      exit 1
    fi
    if [ ! -f "$SB_BACKUP" ]; then
      echo "No StrongBox keybox backup." >&2
      exit 1
    fi
    if ! cp "$SB_BACKUP" "$sb_tmp" 2>/dev/null; then
      echo "Failed to stage StrongBox keybox backup" >&2
      exit 1
    fi
    if ! is_valid_strongbox_xml "$sb_tmp"; then
      echo "Invalid StrongBox keybox backup." >&2
      exit 1
    fi
    if ! apply_omk_file_attrs "$sb_tmp"; then
      echo "could not set owner/mode/SELinux context" >&2
      exit 1
    fi
    do_swap=0
    if [ -f "$SB_KEYBOX" ] && ! is_strongbox_local_xml "$SB_KEYBOX"; then
      if cp "$SB_KEYBOX" "$bak_tmp" 2>/dev/null; then
        if is_valid_strongbox_xml "$bak_tmp"; then
          if ! chmod 0600 "$bak_tmp" 2>/dev/null; then
            echo "Failed to set permissions on StrongBox keybox backup" >&2
            exit 1
          fi
          do_swap=1
        else
          rm -f "$bak_tmp"
        fi
      elif is_valid_strongbox_xml "$SB_KEYBOX"; then
        echo "Failed to stage current StrongBox keybox for backup" >&2
        exit 1
      fi
    fi
    trap '' HUP INT TERM
    [ "$do_swap" = "1" ] && keep_bak=1
    if ! mv -f "$sb_tmp" "$SB_KEYBOX" 2>/dev/null; then
      keep_bak=0
      echo "Failed to restore StrongBox keybox" >&2
      exit 1
    fi
    if [ "$do_swap" = "1" ]; then
      if ! mv -f "$bak_tmp" "$SB_BACKUP" 2>/dev/null; then
        if cp "$bak_tmp" "$sb_tmp" 2>/dev/null && apply_omk_file_attrs "$sb_tmp" 2>/dev/null &&
          mv -f "$sb_tmp" "$SB_KEYBOX" 2>/dev/null; then
          keep_bak=0
          echo "Failed to update StrongBox keybox backup; nothing was changed" >&2
        else
          echo "Failed to update StrongBox keybox backup; the previous keybox_strongbox.xml is saved at $bak_tmp" >&2
        fi
        exit 1
      fi
      keep_bak=0
    fi
    rkp_lock_release
    trap - EXIT HUP INT TERM
    printf 'Restored keybox_strongbox.xml from backup. OMK reloads it automatically. Keys previously created in StrongBox are retired, so apps using StrongBox keys may need to sign in or re-enroll.\n'
    ;;

  read-log)
    if [ -r "$COMPANION_LOG" ]; then
      tail -n 120 "$COMPANION_LOG"
    fi
    ;;

  clear-log)
    rm -f "$COMPANION_LOG"
    ;;

  rkpvb-sync)
    rkpvb_sync || true
    ;;

  rkpvb-status)
    if [ -r "$RKPVB_STATUS" ]; then
      cat "$RKPVB_STATUS"
    else
      echo "unavailable"
    fi
    ;;

  rkpvb-diag)
    rkpvb_diag_json
    ;;

  rkpvb-load-lkm)
    rkpvb_load_lkm
    ;;

  rkpvb-unload-lkm)
    rkpvb_unload_lkm
    ;;

  rkpvb-boot)
    rkpvb_boot_autoload
    ;;

  *)
    echo "usage: $0 {snapshot|list-pkgs|set-app|set-apps|green-set|set-conf|patch-conf|reset-conf|reset-lists|hot-apply|scan-apps|restart-app|restart-apps|keybox-info|revocation-check|sb-disable|sb-generate|sb-remove|sb-restore|read-log|clear-log|rkpvb-sync|rkpvb-status|rkpvb-diag|rkpvb-load-lkm|rkpvb-unload-lkm|rkpvb-boot}" >&2
    exit 2
    ;;
esac

rc=$?
# Re-sync the rkpvb kernel target list after the green whitelist changes
# (no-op if the feature is absent); keep the command's own exit status.
case "$cmd" in
  green-set) [ "$rc" -ne 0 ] || rkpvb_sync 2>/dev/null || true ;;
esac
exit "$rc"
