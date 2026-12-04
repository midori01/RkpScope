# POSIX / BusyBox helpers for X.509 DER RKP inspection and OMK TOML edits.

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

decode_base64() {
  if [ -n "${BUSYBOX_BIN:-}" ]; then
    "$BUSYBOX_BIN" base64 -d 2>/dev/null
  else
    base64 -d 2>/dev/null
  fi
}

hex_dump_bytes() {
  if [ -n "${BUSYBOX_BIN:-}" ]; then
    "$BUSYBOX_BIN" od -tx1 -An -v 2>/dev/null
  else
    od -tx1 -An -v 2>/dev/null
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

# Walks PEM X.509 certificates in a keybox XML file, locates the RKP
# ProvisioningInfo extension (OID 1.3.6.1.4.1.11129.2.1.30) via ASN.1 DER
# structural traversal, and reads CBOR map key 3 (manufacturer).
# Outputs:
#   "RKP:<manufacturer>"  RKP extension with non-empty text map[3]
#   "RKP:"                RKP extension present without map[3]
#   ""                    no RKP extension present
extract_keybox_rkp_mfr() {
  kb_path="$1"
  [ -r "$kb_path" ] || return 0

  run_awk '
    {
      gsub(/\r/, "")
      line = $0
      while (length(line) > 0) {
        if (!capturing) {
          idx = index(line, "-----BEGIN CERTIFICATE-----")
          if (idx == 0) break
          line = substr(line, idx + 27)
          capturing = 1
          acc = ""
        } else {
          idx = index(line, "-----END CERTIFICATE-----")
          if (idx > 0) {
            acc = acc substr(line, 1, idx - 1)
            gsub(/[ \t\n]/, "", acc)
            if (length(acc) > 0) print acc
            line = substr(line, idx + 25)
            capturing = 0
            acc = ""
          } else {
            acc = acc line
            break
          }
        }
      }
    }
  ' "$kb_path" | {
    saw_rkp=0
    while IFS= read -r cert_b64; do
      [ -n "$cert_b64" ] || continue
      parsed=$(printf '%s' "$cert_b64" | decode_base64 | hex_dump_bytes | run_awk '
        function parse_hex_byte(tok,   i, d, v) {
          v = 0
          for (i = 1; i <= length(tok); i++) {
            d = index("0123456789abcdef", substr(tok, i, 1)) - 1
            if (d < 0) return -1
            v = v * 16 + d
          }
          return v
        }

        function der_read_tlv(start, limit,   p, t0, l0, nbytes, k, vlen) {
          p = start
          if (p > limit) return 0
          t0 = octets[p++]
          if ((t0 % 32) == 31) {
            while (p <= limit && octets[p] >= 128) p++
            if (p > limit) return 0
            p++
            tlv_tag = -1
          } else {
            tlv_tag = t0
          }
          if (p > limit) return 0
          l0 = octets[p++]
          if (l0 < 128) {
            vlen = l0
          } else if (l0 == 128) {
            return 0
          } else {
            nbytes = l0 - 128
            if (nbytes > 4 || p + nbytes - 1 > limit) return 0
            vlen = 0
            for (k = 0; k < nbytes; k++) {
              vlen = vlen * 256 + octets[p++]
            }
          }
          tlv_vs = p
          tlv_ve = p + vlen - 1
          tlv_next = p + vlen
          if (tlv_ve > limit) return 0
          return 1
        }

        function cbor_uint(ai, limit,   nbytes, k, v) {
          if (ai < 24) return ai
          if (ai == 24) nbytes = 1
          else if (ai == 25) nbytes = 2
          else if (ai == 26) nbytes = 4
          else if (ai == 27) nbytes = 8
          else return -1
          if (cpos + nbytes - 1 > limit) return -1
          v = 0
          for (k = 0; k < nbytes; k++) v = v * 256 + octets[cpos++]
          return v
        }

        function cbor_skip(limit,   hd, mt, ai, cnt, i) {
          if (cpos > limit) return 0
          hd = octets[cpos++]
          mt = int(hd / 32)
          ai = hd % 32
          if (mt == 0 || mt == 1) {
            return (cbor_uint(ai, limit) >= 0)
          }
          if (mt == 2 || mt == 3) {
            cnt = cbor_uint(ai, limit)
            if (cnt < 0 || cpos + cnt - 1 > limit) return 0
            cpos += cnt
            return 1
          }
          if (mt == 4) {
            cnt = cbor_uint(ai, limit)
            if (cnt < 0) return 0
            for (i = 0; i < cnt; i++) if (!cbor_skip(limit)) return 0
            return 1
          }
          if (mt == 5) {
            cnt = cbor_uint(ai, limit)
            if (cnt < 0) return 0
            for (i = 0; i < cnt; i++) {
              if (!cbor_skip(limit)) return 0
              if (!cbor_skip(limit)) return 0
            }
            return 1
          }
          if (mt == 6) {
            if (cbor_uint(ai, limit) < 0) return 0
            return cbor_skip(limit)
          }
          if (mt == 7) {
            if (ai < 24) return 1
            if (ai == 24) cpos += 1
            else if (ai == 25) cpos += 2
            else if (ai == 26) cpos += 4
            else if (ai == 27) cpos += 8
            else return 0
            return (cpos <= limit + 1)
          }
          return 0
        }

        function cbor_decode_map_key3(vs, ve,   hd, pairs, idx, khd, kmt, kai, knum, vhd, vlen, c, txt) {
          cpos = vs
          if (cpos > ve) return "RKP:"
          hd = octets[cpos++]
          if (int(hd / 32) != 5) return "RKP:"
          pairs = cbor_uint(hd % 32, ve)
          if (pairs < 0) return "RKP:"
          for (idx = 0; idx < pairs; idx++) {
            if (cpos > ve) break
            khd = octets[cpos++]
            kmt = int(khd / 32)
            kai = khd % 32
            if (kmt == 0) {
              knum = cbor_uint(kai, ve)
              if (knum < 0) break
              if (knum == 3) {
                if (cpos > ve) break
                vhd = octets[cpos++]
                if (int(vhd / 32) == 3) {
                  vlen = cbor_uint(vhd % 32, ve)
                  if (vlen > 0 && cpos + vlen - 1 <= ve) {
                    txt = ""
                    for (c = 0; c < vlen; c++) txt = txt sprintf("%c", octets[cpos + c])
                    return "RKP:" txt
                  }
                }
                return "RKP:"
              }
              if (!cbor_skip(ve)) break
            } else {
              cpos--
              if (!cbor_skip(ve)) break
              if (!cbor_skip(ve)) break
            }
          }
          return "RKP:"
        }

        function is_rkp_oid(vs, ve,   k) {
          if (ve - vs + 1 != 10) return 0
          for (k = 0; k < 10; k++) {
            if (octets[vs + k] != rkp_oid[k + 1] + 0) return 0
          }
          return 1
        }

        function inspect_extension_seq(es, ee,   cur, cs, ce, res) {
          cur = es
          if (!der_read_tlv(cur, ee) || tlv_tag != 6) return ""
          if (!is_rkp_oid(tlv_vs, tlv_ve)) return ""
          cur = tlv_next
          if (!der_read_tlv(cur, ee)) return "RKP:"
          if (tlv_tag == 1) {
            cur = tlv_next
            if (!der_read_tlv(cur, ee)) return "RKP:"
          }
          if (tlv_tag != 4) return "RKP:"
          cs = tlv_vs
          ce = tlv_ve
          if (cs <= ce && octets[cs] == 4) {
            if (der_read_tlv(cs, ce) && tlv_tag == 4 && tlv_next == ce + 1) {
              cs = tlv_vs
              ce = tlv_ve
            }
          }
          res = cbor_decode_map_key3(cs, ce)
          return res
        }

        function scan_tbs_children(ts, te,   cur, next_tbs, exts_s, exts_e, ecur, next_ext, res) {
          cur = ts
          while (cur <= te) {
            if (!der_read_tlv(cur, te)) break
            next_tbs = tlv_next
            if (tlv_tag == 163) {
              # [3] EXPLICIT Extensions -> SEQUENCE OF Extension
              if (der_read_tlv(tlv_vs, tlv_ve) && tlv_tag == 48) {
                exts_s = tlv_vs
                exts_e = tlv_ve
                ecur = exts_s
                while (ecur <= exts_e) {
                  if (!der_read_tlv(ecur, exts_e)) break
                  next_ext = tlv_next
                  if (tlv_tag == 48) {
                    res = inspect_extension_seq(tlv_vs, tlv_ve)
                    if (res != "") return res
                  }
                  ecur = next_ext
                }
              }
              break
            }
            cur = next_tbs
          }
          return ""
        }

        {
          for (i = 1; i <= NF; i++) {
            v = parse_hex_byte(tolower($i))
            if (v >= 0) octets[++total] = v
          }
        }

        END {
          # Google RKP ProvisioningInformation OID: 1.3.6.1.4.1.11129.2.1.30
          split("43 6 1 4 1 214 121 2 1 30", rkp_oid, " ")
          if (total < 4) exit 0
          if (!der_read_tlv(1, total) || tlv_tag != 48) exit 0
          root_s = tlv_vs
          root_e = tlv_ve
          if (!der_read_tlv(root_s, root_e)) exit 0
          out = ""
          if (tlv_tag == 6) {
            out = inspect_extension_seq(root_s, root_e)
          } else if (tlv_tag == 48) {
            out = scan_tbs_children(tlv_vs, tlv_ve)
          } else if (tlv_tag == 160 || tlv_tag == 2) {
            out = scan_tbs_children(root_s, root_e)
          }
          if (out != "") print out
        }
      ')
      case "$parsed" in
        RKP:*)
          val="${parsed#RKP:}"
          if [ -n "$val" ]; then
            printf 'RKP:%s\n' "$val"
            exit 0
          fi
          saw_rkp=1
          ;;
      esac
    done
    if [ "$saw_rkp" = "1" ]; then
      printf 'RKP:\n'
    fi
  }
}

omk_toml_scan() {
  scan_mode="$1"
  scan_cfg="$2"
  [ -r "$scan_cfg" ] || return 1
  run_awk -v mode="$scan_mode" '
    function is_multiline_array(s,   n, i, c, in_dq, in_sq, op, cl) {
      n = length(s)
      i = 1
      while (i <= n && (substr(s, i, 1) == " " || substr(s, i, 1) == "\t")) i++
      if (i > n) return 0
      c = substr(s, i, 1)
      if (c == "#" || c == "[") return 0
      in_dq = 0; in_sq = 0
      while (i <= n) {
        c = substr(s, i, 1)
        if (in_dq) {
          if (c == "\\") i++
          else if (c == "\"") in_dq = 0
        } else if (in_sq) {
          if (c == "\047") in_sq = 0
        } else {
          if (c == "\"") in_dq = 1
          else if (c == "\047") in_sq = 1
          else if (c == "#") return 0
          else if (c == "=") { i++; break }
        }
        i++
      }
      if (i > n) return 0
      while (i <= n && (substr(s, i, 1) == " " || substr(s, i, 1) == "\t")) i++
      if (i > n || substr(s, i, 1) != "[") return 0
      op = 0; cl = 0; in_dq = 0; in_sq = 0
      for (; i <= n; i++) {
        c = substr(s, i, 1)
        if (in_dq) {
          if (c == "\\") i++
          else if (c == "\"") in_dq = 0
        } else if (in_sq) {
          if (c == "\047") in_sq = 0
        } else {
          if (c == "\"") in_dq = 1
          else if (c == "\047") in_sq = 1
          else if (c == "#") break
          else if (c == "[") op++
          else if (c == "]") cl++
        }
      }
      return (op > cl)
    }
    NR == 1 { sub("^" "\357\273\277", "") }
    { gsub(/\r/, "") }
    /^[ \t]*\[[ \t]*device[ \t]*\][ \t]*(#.*)?$/ { in_dev = 1; next }
    /^[ \t]*\[/ { in_dev = 0 }
    in_dev && (index($0, "\"\"\"") > 0 || index($0, "\047\047\047") > 0 || is_multiline_array($0)) { bad = 1; exit 1 }
    in_dev && /^[ \t]*(manufacturer|"manufacturer"|\047manufacturer\047)[ \t]*=/ {
      cnt++
      if (!found) {
        val = $0
        sub(/^[^=]*=[ \t]*/, "", val)
        q = substr(val, 1, 1)
        if (q == "\"" || q == "\047") {
          val = substr(val, 2)
          qend = index(val, q)
          if (qend > 0) val = substr(val, 1, qend - 1)
        } else {
          sub(/[ \t]*#.*$/, "", val)
          sub(/[ \t]+$/, "", val)
        }
        res = val
        found = 1
      }
    }
    END {
      if (bad) exit 1
      if (mode == "count") print cnt + 0
      else if (found) print res
    }
  ' "$scan_cfg"
}

omk_toml_get_mfr() {
  omk_toml_scan get "$1"
}

omk_toml_mfr_count() {
  omk_toml_scan count "$1"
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
  if ! run_awk -v target="$new_mfr" -v final_nl="$(tail -c 1 "$cfg" | wc -l)" '
    function emit(line) {
      if (last_nr) printf "%s\n", last
      last = line
      last_nr = NR
    }
    BEGIN {
      deleting = target == ""
      replacement = "manufacturer = \"" target "\""
    }
    {
      raw = $0
      cr = /\r$/ ? "\r" : ""
      if (NR == 1) sub("^" "\357\273\277", "")
      gsub(/\r/, "")
    }
    /^[ \t]*\[[ \t]*device[ \t]*\][ \t]*(#.*)?$/ {
      in_dev = 1
      device_cr = cr
      emit(raw)
      next
    }
    /^[ \t]*\[/ {
      if (!deleting && in_dev && !updated) {
        emit(replacement device_cr)
        updated = 1
      }
      in_dev = 0
    }
    in_dev && /^[ \t]*(manufacturer|"manufacturer"|\047manufacturer\047)[ \t]*=/ {
      if (deleting) next
      if (updated) { emit(raw); next }
      match(raw, /^[ \t]*(manufacturer|"manufacturer"|\047manufacturer\047)[ \t]*=[ \t]*/)
      prefix = substr(raw, 1, RLENGTH)
      rest = substr(raw, RLENGTH + 1)
      match(rest, /^("([^"\\]|\\.)*"|\047[^\047]*\047|([^#\r]*[^#\r \t])?)/)
      emit(prefix "\"" target "\"" substr(rest, RLENGTH + 1))
      updated = 1
      next
    }
    { emit(raw) }
    END {
      if (!deleting && in_dev && !updated) {
        if (final_nl) {
          emit(replacement device_cr)
        } else {
          last = last device_cr
          emit(replacement)
        }
        updated = 1
      }
      if (!deleting && !updated) exit 3
      if (deleting && !final_nl && last_nr != NR && device_cr == "\r") sub(/\r$/, "", last)
      printf "%s%s", last, final_nl ? "\n" : ""
    }
  ' "$cfg" > "$tmp"; then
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
