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
DETECTORS_FILE="$STATE_DIR/detectors.list"
MOD_DETECTORS="$MODDIR/detectors.list"
COMPANION_LOG="$STATE_DIR/companion.log"
STATUS_LOG="$MODDIR/status.log"
MODPROP="$MODDIR/module.prop"

OMK_CFG="${RKP_OMK_CFG:-/data/misc/keystore/omk/config.toml}"
OMK_INJ="${RKP_OMK_INJ:-/data/misc/keystore/omk/injector.toml}"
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
  tmp="${dest}.tmp.$$"
  if printf '%s' "$body" > "$tmp" 2>/dev/null; then
    chmod "$mode" "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$dest"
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
            gsub(/[][ \t]/, "", sec)
            next
          }
          if (sec == "main" && ln ~ /^backend[ \t]*=/) {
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
            gsub(/[][ \t]/, "", sec)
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

read_conf_summary() {
  sync_omk=1
  protect_gms=1
  protect_pixel=1
  spoof_vendor=0
  restore_unscoped=0
  restore_all_apps=1
  debug=0
  if [ -r "$CONF_FILE" ]; then
    while IFS= read -r raw || [ -n "$raw" ]; do
      raw=$(printf '%s' "$raw" | tr -d '\r')
      case "$raw" in
        sync_omk=0|sync_omk=1) sync_omk="${raw#*=}" ;;
        protect_gms=0|protect_gms=1) protect_gms="${raw#*=}" ;;
        protect_pixel=0|protect_pixel=1) protect_pixel="${raw#*=}" ;;
        spoof_vendor=0|spoof_vendor=1) spoof_vendor="${raw#*=}" ;;
        restore_unscoped=0|restore_unscoped=1) restore_unscoped="${raw#*=}" ;;
        restore_all_apps=0|restore_all_apps=1) restore_all_apps="${raw#*=}" ;;
        debug=0|debug=1) debug="${raw#*=}" ;;
      esac
    done < "$CONF_FILE"
  fi
  printf 'sync_omk=%s\nprotect_gms=%s\nprotect_pixel=%s\nspoof_vendor=%s\nrestore_unscoped=%s\nrestore_all_apps=%s\ndebug=%s\n' \
    "$sync_omk" "$protect_gms" "$protect_pixel" "$spoof_vendor" "$restore_unscoped" "$restore_all_apps" "$debug"
}

is_system_critical_restart() {
  case "$1" in
    com.android.systemui|com.android.phone|com.google.android.gms|com.google.android.gms.*)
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

cmd="${1:-}"
case "$cmd" in
  snapshot)
    prov=""
    if [ -r "$STATE_FILE" ]; then
      prov=$(run_awk -F'=' '$1 == "provider" { print substr($0, index($0, "=") + 1); exit }' "$STATE_FILE" | tr -d '\r')
    fi
    printf '===MODPROP===\n'
    [ -r "$MODPROP" ] && cat "$MODPROP"
    printf '===STATE===\n'
    [ -r "$STATE_FILE" ] && cat "$STATE_FILE"
    printf '===CONF===\n'
    read_conf_summary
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
    printf '===DETECTORS===\n'
    if [ -r "$MOD_DETECTORS" ]; then
      clean_list_file "$MOD_DETECTORS"
    elif [ -r "$DETECTORS_FILE" ]; then
      clean_list_file "$DETECTORS_FILE"
    fi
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
    # Emit: <pkg>\t<is_system 1|0>\t<uid>
    {
      emit_pm_group -s 1
      emit_pm_group -3 0
    } | run_awk 'BEGIN { FS = "\t" } !seen[$1]++' | sort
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

  set-apps)
    mode="${2:-}"
    case "$mode" in
      default|full|stealth|keep) ;;
      *) echo "invalid mode: $mode" >&2; exit 2 ;;
    esac
    ensure_state_dir || exit 1
    batch_tmp="$STATE_DIR/.batch.tmp.$$"
    cleanup_batch() { rm -f "$batch_tmp"; }
    trap cleanup_batch EXIT HUP INT TERM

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
    sync_omk="${2:-}"
    protect_gms="${3:-}"
    protect_pixel="${4:-}"
    spoof_vendor="${5:-}"
    debug="${6:-}"
    restore_unscoped="${7:-0}"
    restore_all_apps="${8:-1}"
    for v in "$sync_omk" "$protect_gms" "$protect_pixel" "$spoof_vendor" "$debug" "$restore_unscoped" "$restore_all_apps"; do
      case "$v" in
        0|1) ;;
        *) echo "invalid boolean flag: $v" >&2; exit 2 ;;
      esac
    done
    ensure_state_dir || exit 1
    body="# RKP Scope user configuration
sync_omk=${sync_omk}
protect_gms=${protect_gms}
protect_pixel=${protect_pixel}
spoof_vendor=${spoof_vendor}
restore_unscoped=${restore_unscoped}
restore_all_apps=${restore_all_apps}
debug=${debug}
"
    write_file_atomic "$CONF_FILE" "$body" 0644 || exit 1
    if [ -x "$MODDIR/post-fs-data.sh" ]; then
      if [ -n "$BUSYBOX_BIN" ]; then
        "$BUSYBOX_BIN" sh "$MODDIR/post-fs-data.sh" --hot-apply
      else
        sh "$MODDIR/post-fs-data.sh" --hot-apply
      fi
    fi
    ;;

  reset-conf)
    rm -f "$CONF_FILE"
    if [ -x "$MODDIR/post-fs-data.sh" ]; then
      if [ -n "$BUSYBOX_BIN" ]; then
        "$BUSYBOX_BIN" sh "$MODDIR/post-fs-data.sh" --hot-apply
      else
        sh "$MODDIR/post-fs-data.sh" --hot-apply
      fi
    fi
    ;;

  reset-lists)
    rm -f "$FULL_LIST" "$STEALTH_LIST" "$KEEP_LIST"
    ;;

  hot-apply)
    if [ -n "$BUSYBOX_BIN" ]; then
      exec "$BUSYBOX_BIN" sh "$MODDIR/post-fs-data.sh" --hot-apply
    else
      exec sh "$MODDIR/post-fs-data.sh" --hot-apply
    fi
    ;;

  scan-apps)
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
    trap cleanup_restart EXIT HUP INT TERM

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
    while IFS= read -r pkg || [ -n "$pkg" ]; do
      [ -n "$pkg" ] || continue
      if is_restart_protected "$pkg"; then
        skipped=$((skipped + 1))
        continue
      fi
      if "$am_bin" force-stop "$pkg" >/dev/null 2>&1; then
        stopped=$((stopped + 1))
      fi
    done < "$batch_tmp"

    rm -f "$batch_tmp"
    trap - EXIT HUP INT TERM
    printf 'stopped=%d skipped=%d\n' "$stopped" "$skipped"
    ;;

  read-log)
    if [ -r "$COMPANION_LOG" ]; then
      tail -n 120 "$COMPANION_LOG"
    fi
    ;;

  clear-log)
    rm -f "$COMPANION_LOG"
    ;;

  *)
    echo "usage: $0 {snapshot|list-pkgs|set-app|set-apps|set-conf|reset-conf|reset-lists|hot-apply|scan-apps|restart-app|restart-apps|read-log|clear-log}" >&2
    exit 2
    ;;
esac
