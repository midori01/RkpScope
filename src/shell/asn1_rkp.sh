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

omk_toml_get_mfr() {
  cfg="$1"
  [ -r "$cfg" ] || return 1
  run_awk '
    NR == 1 { sub("^" "\357\273\277", "") }
    { gsub(/\r/, "") }
    /^[ \t]*\[[ \t]*device[ \t]*\][ \t]*(#.*)?$/ { in_dev = 1; next }
    /^[ \t]*\[/ { in_dev = 0 }
    in_dev && /^[ \t]*manufacturer[ \t]*=/ {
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
      print val
      exit 0
    }
  ' "$cfg"
}

# Updates [device].manufacturer in OMK config.toml atomically.
# Returns: 0 = updated, 2 = already matching, 1 = error.
omk_toml_set_mfr() {
  cfg="$1"
  new_mfr="$2"
  preserve_selinux="${3:-1}"
  [ -f "$cfg" ] || return 1
  is_valid_mfr "$new_mfr" || return 1

  cur_mfr=$(omk_toml_get_mfr "$cfg" || true)
  [ "$cur_mfr" = "$new_mfr" ] && return 2

  tmp="${cfg}.rkpscope.tmp.$$"
  if ! run_awk -v target="$new_mfr" -v final_nl="$(tail -c 1 "$cfg" | wc -l)" '
    function emit(line) {
      printf "%s%s", sep, line
      sep = "\n"
    }
    BEGIN { replacement = "manufacturer = \"" target "\"" }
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
      if (in_dev && !updated) {
        emit(replacement device_cr)
        updated = 1
      }
      in_dev = 0
    }
    in_dev && /^[ \t]*manufacturer[ \t]*=/ && !updated {
      match(raw, /^[ \t]*manufacturer[ \t]*=[ \t]*/)
      prefix = substr(raw, 1, RLENGTH)
      rest = substr(raw, RLENGTH + 1)
      match(rest, /^("([^"\\]|\\.)*"|\047[^\047]*\047|([^#\r]*[^#\r \t])?)/)
      emit(prefix "\"" target "\"" substr(rest, RLENGTH + 1))
      updated = 1
      next
    }
    { emit(raw) }
    END {
      if (in_dev && !updated) {
        if (final_nl) {
          emit(replacement device_cr)
        } else {
          printf "%s", device_cr
          emit(replacement)
        }
        updated = 1
      }
      if (!updated) exit 3
      if (final_nl) printf "\n"
    }
  ' "$cfg" > "$tmp"; then
    rm -f "$tmp"
    return 1
  fi

  if [ "$preserve_selinux" = "1" ]; then
    chmod 0660 "$tmp" 2>/dev/null || true
    chown 1017:1017 "$tmp" 2>/dev/null || true
    context=$(stat -c %C "$cfg" 2>/dev/null) || context=""
    case "$context" in
      ""|\?) context="u:object_r:keystore_data_file:s0" ;;
    esac
    chcon "$context" "$tmp" 2>/dev/null || true
  fi
  mv -f "$tmp" "$cfg" || { rm -f "$tmp"; return 1; }
  return 0
}
