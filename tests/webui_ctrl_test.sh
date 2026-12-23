#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
. "$ROOT/tests/rkpctl_env.sh"

mkdir -p "$TMP/mod" "$TMP/state" "$TMP/omk" "$TMP/omk_mod" "$TMP/bin" "$TMP/meta"
cp "$ROOT/src/shell/asn1_rkp.sh" "$TMP/mod/"
cp "$ROOT/src/shell/webui_ctrl.sh" "$TMP/mod/"
cp "$ROOT/src/config/detectors.list" "$TMP/mod/"
cp "$ROOT/module.prop.in" "$TMP/mod/module.prop"

if ! grep -q 'rkp_lock_acquire' "$TMP/mod/asn1_rkp.sh"; then
  cat >> "$TMP/mod/asn1_rkp.sh" <<'EOF'
rkp_lock_acquire() {
  lk_wait="${1:-30}"
  lk_dir="${STATE_DIR:-/data/adb/rkp_scope}"
  [ -d "$lk_dir" ] || return 0
  if command -v flock >/dev/null 2>&1; then
    lk_cmd="flock"
  elif [ -n "${BUSYBOX_BIN:-}" ] && "$BUSYBOX_BIN" --list 2>/dev/null | grep -qx flock; then
    lk_cmd="$BUSYBOX_BIN flock"
  else
    return 0
  fi
  exec 9>"$lk_dir/.align.lock"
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
  exec 9>&- 2>/dev/null || true
}
EOF
fi

SH_BIN="$(command -v sh)"
STAT_BIN="$(command -v stat)"
TR_BIN="$(command -v tr)"
MV_BIN="$(command -v mv)"

cat > "$TMP/bin/chown" <<EOF
#!$SH_BIN
[ -f "$TMP/fail_chown" ] && exit 1
owner="\$1"
target="\$2"
case "\$target" in
  "$TMP/omk/"*)
    printf '%s\n' "\$owner" > "$TMP/meta/\$(basename "\$target").owner"
    ;;
esac
exit 0
EOF
chmod +x "$TMP/bin/chown"

cat > "$TMP/bin/chcon" <<EOF
#!$SH_BIN
[ -f "$TMP/fail_chcon" ] && exit 1
ctx="\$1"
target="\$2"
case "\$target" in
  "$TMP/omk/"*)
    printf '%s\n' "\$ctx" > "$TMP/meta/\$(basename "\$target").ctx"
    ;;
esac
exit 0
EOF
chmod +x "$TMP/bin/chcon"

cat > "$TMP/bin/stat" <<EOF
#!$SH_BIN
if [ "\$1" = "-c" ] && [ "\$#" -eq 3 ]; then
  fmt="\$2"
  path="\$3"
  case "\$path" in
    "$TMP/omk/"*)
      base="\$(basename "\$path")"
      if [ "\$fmt" = "%C" ]; then
        if [ -r "$TMP/meta/\${base}.ctx" ]; then
          cat "$TMP/meta/\${base}.ctx"
        elif [ "\$base" = "keybox.xml" ]; then
          printf 'u:object_r:keystore_data_file:s0\n'
        else
          printf 'u:object_r:app_data_file:s0\n'
        fi
        exit 0
      elif [ "\$fmt" = "%a %u:%g" ]; then
        mode="\$("$STAT_BIN" -c '%a' "\$path")" || exit 1
        if [ -r "$TMP/meta/\${base}.owner" ]; then
          owner="\$(cat "$TMP/meta/\${base}.owner")"
        else
          owner="\$("$STAT_BIN" -c '%u:%g' "\$path")" || exit 1
        fi
        printf '%s %s\n' "\$mode" "\$owner"
        exit 0
      fi
      ;;
  esac
fi
exec "$STAT_BIN" "\$@"
EOF
chmod +x "$TMP/bin/stat"

cat > "$TMP/bin/tr" <<EOF
#!$SH_BIN
if [ -f "$TMP/pause_tr" ]; then
  rm -f "$TMP/pause_tr"
  : > "$TMP/tr_paused"
  sleep 1
fi
exec "$TR_BIN" "\$@"
EOF
chmod +x "$TMP/bin/tr"

cat > "$TMP/bin/mv" <<EOF
#!$SH_BIN
if [ -f "$TMP/fail_mv_target" ]; then
  bad_tgt="\$(cat "$TMP/fail_mv_target")"
  arg=""
  for arg in "\$@"; do :; done
  if [ "\$arg" = "\$bad_tgt" ]; then
    if [ -f "$TMP/fail_mv_next" ]; then
      "$MV_BIN" -f "$TMP/fail_mv_next" "$TMP/fail_mv_target"
    fi
    exit 1
  fi
fi
exec "$MV_BIN" "\$@"
EOF
chmod +x "$TMP/bin/mv"

cat > "$TMP/mod/post-fs-data.sh" <<EOF
#!$SH_BIN
. "$TMP/mod/asn1_rkp.sh"
STATE_DIR="$TMP/state"
BUSYBOX_BIN=""
printf '%s\n' "\$*" > "$TMP/hot_apply_args.log"
if ! rkp_lock_acquire 1; then
  echo "lock_held_in_child" >&2
  exit 1
fi
if [ -f "$TMP/hot_apply_concurrent_write" ]; then
  cat "$TMP/hot_apply_concurrent_write" > "$TMP/state/user.conf"
fi
rkp_lock_release
if [ -f "$TMP/fail_hot_apply" ]; then
  ha_rc=\$(head -n 1 "$TMP/fail_hot_apply")
  sed '1d' "$TMP/fail_hot_apply" >&2
  exit "\$ha_rc"
fi
EOF
chmod +x "$TMP/mod/post-fs-data.sh"

ctrl() {
  PATH="$TMP/bin:$PATH" \
    RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
    RKP_OMK_DIR="$TMP/omk" RKP_OMK_MOD_DIR="$TMP/omk_mod" \
    RKP_OMK_CFG="$TMP/omk/config.toml" RKP_OMK_INJ="$TMP/omk/injector.toml" \
    sh "$TMP/mod/webui_ctrl.sh" "$@"
}

# 1. patch-conf merges only given keys, releases lock before hot-apply, rejects bad input
ctrl patch-conf debug=1
[ "$(cat "$TMP/hot_apply_args.log")" = "--hot-apply" ] || { echo "FAIL: patch-conf did not invoke --hot-apply" >&2; exit 1; }
grep -qxF "sync_omk=1" "$TMP/state/user.conf" || { echo "FAIL: patch-conf default sync_omk" >&2; exit 1; }
grep -qxF "spoof_vendor=0" "$TMP/state/user.conf" || { echo "FAIL: patch-conf default spoof_vendor" >&2; exit 1; }
grep -qxF "debug=1" "$TMP/state/user.conf" || { echo "FAIL: patch-conf set debug" >&2; exit 1; }
[ "$(wc -l < "$TMP/state/user.conf")" -eq 5 ] || { echo "FAIL: patch-conf 5-line format" >&2; exit 1; }

ctrl patch-conf spoof_vendor=1
grep -qxF "sync_omk=1" "$TMP/state/user.conf" || { echo "FAIL: patch-conf lost sync_omk" >&2; exit 1; }
grep -qxF "spoof_vendor=1" "$TMP/state/user.conf" || { echo "FAIL: patch-conf set spoof_vendor" >&2; exit 1; }
grep -qxF "debug=1" "$TMP/state/user.conf" || { echo "FAIL: patch-conf lost debug" >&2; exit 1; }

ctrl patch-conf sync_omk=0
grep -qxF "sync_omk=0" "$TMP/state/user.conf" || { echo "FAIL: patch-conf set sync_omk" >&2; exit 1; }
grep -qxF "spoof_vendor=1" "$TMP/state/user.conf" || { echo "FAIL: patch-conf lost spoof_vendor" >&2; exit 1; }
grep -qxF "debug=1" "$TMP/state/user.conf" || { echo "FAIL: patch-conf lost debug" >&2; exit 1; }

ctrl patch-conf sync_omk=1 debug=0
grep -qxF "sync_omk=1" "$TMP/state/user.conf" || { echo "FAIL: patch-conf multi sync_omk" >&2; exit 1; }
grep -qxF "spoof_vendor=1" "$TMP/state/user.conf" || { echo "FAIL: patch-conf multi preserved spoof_vendor" >&2; exit 1; }
grep -qxF "debug=0" "$TMP/state/user.conf" || { echo "FAIL: patch-conf multi debug" >&2; exit 1; }

for bad_args in "" "foo=1" "debug=2" "sync_omk=true" "debug"; do
  set +e
  if [ -z "$bad_args" ]; then
    ctrl patch-conf 2>/dev/null
  else
    ctrl patch-conf "$bad_args" 2>/dev/null
  fi
  rc=$?
  set -e
  [ "$rc" -eq 2 ] || { echo "FAIL: bad patch-conf '$bad_args' expected rc=2, got $rc" >&2; exit 1; }
done
grep -qxF "sync_omk=1" "$TMP/state/user.conf" || { echo "FAIL: bad patch-conf mutated sync_omk" >&2; exit 1; }
grep -qxF "spoof_vendor=1" "$TMP/state/user.conf" || { echo "FAIL: bad patch-conf mutated spoof_vendor" >&2; exit 1; }
grep -qxF "debug=0" "$TMP/state/user.conf" || { echo "FAIL: bad patch-conf mutated debug" >&2; exit 1; }

if command -v flock >/dev/null 2>&1; then
  (exec 9>"$TMP/state/.align.lock"; flock -x 9; sleep 1) &
  holder_pid=$!
  sleep 0.1
  ctrl patch-conf debug=1
  wait "$holder_pid"
  grep -qxF "debug=1" "$TMP/state/user.conf" || { echo "FAIL: patch-conf after lock wait" >&2; exit 1; }

  # B-2: set-conf and reset-conf serialize on .align.lock and release before --hot-apply
  (exec 9>"$TMP/state/.align.lock"; flock -x 9; sleep 1) &
  holder_pid=$!
  sleep 0.1
  ctrl set-conf 0 1 1
  wait "$holder_pid"
  [ "$(cat "$TMP/hot_apply_args.log")" = "--hot-apply" ] || { echo "FAIL: set-conf did not invoke --hot-apply" >&2; exit 1; }
  grep -qxF "sync_omk=0" "$TMP/state/user.conf" || { echo "FAIL: set-conf sync_omk" >&2; exit 1; }
  grep -qxF "spoof_vendor=1" "$TMP/state/user.conf" || { echo "FAIL: set-conf spoof_vendor" >&2; exit 1; }
  grep -qxF "debug=1" "$TMP/state/user.conf" || { echo "FAIL: set-conf debug" >&2; exit 1; }

  (exec 9>"$TMP/state/.align.lock"; flock -x 9; sleep 1) &
  holder_pid=$!
  sleep 0.1
  ctrl reset-conf
  wait "$holder_pid"
  [ ! -e "$TMP/state/user.conf" ] || { echo "FAIL: reset-conf did not remove user.conf" >&2; exit 1; }
fi

# B-1: sending TERM to a paused patch-conf exits non-zero, leaves user.conf unchanged, releases lock
ctrl set-conf 1 1 0
for sh_under_test in sh /system/bin/sh; do
  command -v "$sh_under_test" >/dev/null 2>&1 || [ -x "$sh_under_test" ] || continue
  rm -f "$TMP/tr_paused"
  : > "$TMP/pause_tr"
  PATH="$TMP/bin:$PATH" \
    RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
    RKP_OMK_DIR="$TMP/omk" RKP_OMK_MOD_DIR="$TMP/omk_mod" \
    RKP_OMK_CFG="$TMP/omk/config.toml" RKP_OMK_INJ="$TMP/omk/injector.toml" \
    "$sh_under_test" "$TMP/mod/webui_ctrl.sh" patch-conf debug=1 &
  term_pid=$!
  waited=0
  while [ ! -f "$TMP/tr_paused" ] && [ "$waited" -lt 60 ]; do
    sleep 0.05
    waited=$((waited + 1))
  done
  [ -f "$TMP/tr_paused" ] || { echo "FAIL: B-1 patch-conf did not pause under $sh_under_test" >&2; exit 1; }
  kill -TERM "$term_pid" 2>/dev/null || true
  set +e
  wait "$term_pid"
  term_rc=$?
  set -e
  [ "$term_rc" -ne 0 ] || { echo "FAIL: B-1 TERM expected non-zero exit under $sh_under_test, got 0" >&2; exit 1; }
  grep -qxF "debug=0" "$TMP/state/user.conf" || { echo "FAIL: B-1 TERM mutated user.conf under $sh_under_test" >&2; exit 1; }
  if command -v flock >/dev/null 2>&1; then
    (exec 9>"$TMP/state/.align.lock"; flock -n 9) || { echo "FAIL: B-1 lock still held after TERM under $sh_under_test" >&2; exit 1; }
  fi
done

# 2. restart-apps reports stopped=N skipped=M on first line and failed=<pkg> on failures
cat > "$TMP/bin/am" <<EOF
#!$SH_BIN
if [ "\$1" = "force-stop" ]; then
  if [ "\$2" = "com.example.fail" ]; then
    exit 1
  fi
  printf '%s\n' "\$2" >> "$TMP/am_stopped.log"
  exit 0
fi
exit 1
EOF
chmod +x "$TMP/bin/am"

restart_out="$(printf 'com.example.a\ncom.midori.supermanager\ncom.example.fail\ncom.google.android.gms\ncom.example.c\n' | ctrl restart-apps)"
first_line="$(printf '%s\n' "$restart_out" | sed -n '1p')"
second_line="$(printf '%s\n' "$restart_out" | sed -n '2p')"
[ "$first_line" = "stopped=2 skipped=2" ] || { echo "FAIL: restart-apps first line '$first_line'" >&2; exit 1; }
[ "$second_line" = "failed=com.example.fail" ] || { echo "FAIL: restart-apps failed line '$second_line'" >&2; exit 1; }
[ "$(printf '%s\n' "$restart_out" | wc -l)" -eq 2 ] || { echo "FAIL: restart-apps extra lines" >&2; exit 1; }

ok_out="$(printf 'com.example.a\ncom.midori.supermanager\n' | ctrl restart-apps)"
[ "$ok_out" = "stopped=1 skipped=1" ] || { echo "FAIL: restart-apps ok output '$ok_out'" >&2; exit 1; }

# 3. StrongBox 3-condition gating, ===KEYBOX===, and ===STRONGBOX=== snapshot
snap_section() {
  awk -v hdr="===$1===" '$0==hdr{on=1;next} /^===/{on=0} on{print}'
}

cat > "$TMP/bin/fake_kbtool" <<EOF
#!$SH_BIN
cmd="\$1"
shift
mode_file="$TMP/kbtool_mode"
mode=""
[ -r "\$mode_file" ] && mode="\$(cat "\$mode_file")"
case "\$cmd" in
  gen-strongbox)
    if { true >&9; } 2>/dev/null; then
      echo "fd 9 leaked into kbtool" >&2
      exit 1
    fi
    out="\$1"
    if [ "\$mode" = "bad_gen" ]; then
      printf '<bad/>\n' > "\$out"
      exit 0
    fi
    if [ "\$mode" = "fail_part_gen" ]; then
      printf 'partial' > "\${out}.part"
      exit 1
    fi
    if [ "\$mode" = "pause_part_gen" ]; then
      printf 'partial' > "\${out}.part"
      : > "$TMP/gen_part_ready"
      sleep 2
      exit 0
    fi
    cat > "\$out" <<'XML'
<?xml version="1.0"?>
<AndroidAttestation>
  <NumberOfKeyboxes>1</NumberOfKeyboxes>
  <Keybox DeviceID="strongbox-local">
    <Key algorithm="ecdsa">
      <PrivateKey format="pem">
-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----
      </PrivateKey>
      <CertificateChain>
        <NumberOfCertificates>3</NumberOfCertificates>
        <Certificate format="pem">
-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
        </Certificate>
        <Certificate format="pem">
-----BEGIN CERTIFICATE-----
BBBB
-----END CERTIFICATE-----
        </Certificate>
        <Certificate format="pem">
-----BEGIN CERTIFICATE-----
CCCC
-----END CERTIFICATE-----
        </Certificate>
      </CertificateChain>
    </Key>
    <Key algorithm="rsa">
      <PrivateKey format="pem">
-----BEGIN RSA PRIVATE KEY-----
AAAA
-----END RSA PRIVATE KEY-----
      </PrivateKey>
      <CertificateChain>
        <NumberOfCertificates>3</NumberOfCertificates>
        <Certificate format="pem">
-----BEGIN CERTIFICATE-----
DDDD
-----END CERTIFICATE-----
        </Certificate>
        <Certificate format="pem">
-----BEGIN CERTIFICATE-----
EEEE
-----END CERTIFICATE-----
        </Certificate>
        <Certificate format="pem">
-----BEGIN CERTIFICATE-----
FFFF
-----END CERTIFICATE-----
        </Certificate>
      </CertificateChain>
    </Key>
  </Keybox>
</AndroidAttestation>
XML
    ;;
  inspect)
    printf '%s\n' "\$*" > "$TMP/inspect_args.log"
    if [ "\$mode" = "fail_inspect" ]; then
      echo "inspect exploded" >&2
      exit 1
    fi
    if [ "\$mode" = "ctrl_err" ]; then
      printf 'bad\001\010\011\014\033"slash\\line1\nline2\n' >&2
      exit 1
    fi
    if [ "\$mode" = "mutate_insp" ]; then
      printf '\n' >> "$TMP/omk/keybox_strongbox.xml"
    fi
    if [ "\$mode" = "empty_keys_insp" ]; then
      printf '{"files":[{"path":"%s","ok":true,"error":null,"device_id":"oem","keys":[]}]}\n' "\$1"
      exit 0
    fi
    if [ "\$mode" = "wrong_path_insp" ]; then
      printf '{"files":[{"path":"/wrong/path.xml","ok":true,"error":null,"device_id":"oem","keys":[{"alg":"ecdsa"}]}]}\n'
      exit 0
    fi
    if [ "\$mode" = "spoof_err_insp" ]; then
      printf '{"files":[{"path":"%s","ok":false,"error":"\\"ok\\":true,\\"keys\\":[{}]","device_id":null,"keys":[],"keyboxes":[]}]}\n' "\$1"
      exit 0
    fi
    if [ "\$mode" = "reject_aaaa_insp" ] && grep -q '^AAAA$' "\$1" 2>/dev/null; then
      printf '{"files":[{"path":"%s","ok":false,"error":"invalid certificate DER","device_id":null,"keys":[],"keyboxes":[]}]}\n' "\$1"
      exit 0
    fi
    printf '{"files":[{"path":"%s","ok":true,"error":null,"device_id":"oem","keys":[{"alg":"ecdsa","certs":[{"subject":"CN=test","issuer":"CN=test","serial":"1","not_before":0,"not_after":4102444800}],"chain_not_after":4102444800,"chain_not_before":0}]}]}\n' "\$1"
    ;;
  revocation)
    printf '%s\n' "\$*" > "$TMP/rev_args.log"
    if [ "\$mode" = "fail_rev" ]; then
      printf '{"ok":false,"error":"network error"}\n'
      exit 1
    fi
    if [ "\$mode" = "multiline_rev" ]; then
      printf '{"ok":true,"fetched":1700000000,"checked":3,"skipped_local":1,"matches":[]}\nextra line\n'
      exit 0
    fi
    if [ "\$mode" = "junk_rev" ]; then
      printf '{"ok":true,"fetched":1700000000,"checked":3,"skipped_local":1,"matches":[]}trailing\n'
      exit 0
    fi
    if [ "\$mode" = "mutate_rev" ]; then
      printf '\n' >> "$TMP/omk/keybox_strongbox.xml"
      printf '{"ok":true,"fetched":1700000000,"checked":3,"skipped_local":1,"matches":[]}\n'
      exit 0
    fi
    if [ "\$mode" = "unlink_rev" ]; then
      rm -f "$TMP/omk/keybox_strongbox.xml"
      printf '{"ok":true,"fetched":1700000000,"checked":3,"skipped_local":1,"matches":[]}\n'
      exit 0
    fi
    if [ "\$mode" = "add_target_rev" ]; then
      printf '<AndroidAttestation><Keybox DeviceID="sb-added"/></AndroidAttestation>\n' > "$TMP/omk/keybox_strongbox.xml"
      printf '{"ok":true,"fetched":1700000000,"checked":3,"skipped_local":0,"matches":[]}\n'
      exit 0
    fi
    if [ "\$mode" = "swap_path_rev" ]; then
      cp "$TMP/omk/keybox.xml" "$TMP/omk/keybox_alt.xml"
      sed "s|keybox_path=.*|keybox_path=$TMP/omk/keybox_alt.xml|" "$TMP/state/runtime.state" > "$TMP/state/runtime.state.tmp"
      mv -f "$TMP/state/runtime.state.tmp" "$TMP/state/runtime.state"
      printf '{"ok":true,"fetched":1700000000,"checked":3,"skipped_local":0,"matches":[]}\n'
      exit 0
    fi
    printf '{"ok":true,"fetched":1700000000,"checked":3,"skipped_local":1,"matches":[]}\n'
    ;;
  *)
    echo "unknown fake_kbtool cmd: \$cmd" >&2
    exit 2
    ;;
esac
EOF
chmod +x "$TMP/bin/fake_kbtool"
export RKP_KBTOOL_CMD="$TMP/bin/fake_kbtool"

# 3a. Gating reason=provider
cat > "$TMP/state/runtime.state" <<EOF
version=1
active=1
provider=tricky_store
rkp_mfr=Xiaomi
keybox_path=$TMP/omk/keybox.xml
EOF
sb_prov="$(ctrl snapshot | snap_section STRONGBOX)"
printf '%s\n' "$sb_prov" | grep -qxF "omk=0" || { echo "FAIL: gating provider omk=0" >&2; exit 1; }
printf '%s\n' "$sb_prov" | grep -qxF "omk_reason=provider" || { echo "FAIL: gating provider reason" >&2; exit 1; }
for sb_cmd in sb-generate sb-remove sb-restore; do
  if ctrl "$sb_cmd" 2>/dev/null; then
    echo "FAIL: $sb_cmd succeeded with provider=tricky_store" >&2
    exit 1
  fi
done

# 3b. Gating reason=module (disabled / removed)
cat > "$TMP/state/runtime.state" <<EOF
version=1
active=1
provider=omk
rkp_mfr=Xiaomi
keybox_path=$TMP/omk/keybox.xml
EOF
touch "$TMP/omk_mod/disable"
sb_mod="$(ctrl snapshot | snap_section STRONGBOX)"
printf '%s\n' "$sb_mod" | grep -qxF "omk=0" || { echo "FAIL: gating disabled module omk=0" >&2; exit 1; }
printf '%s\n' "$sb_mod" | grep -qxF "omk_reason=module" || { echo "FAIL: gating disabled module reason" >&2; exit 1; }
if ctrl sb-generate 2>/dev/null; then
  echo "FAIL: sb-generate succeeded with disabled OMK module" >&2
  exit 1
fi
rm -f "$TMP/omk_mod/disable"
touch "$TMP/omk_mod/remove"
sb_rem="$(ctrl snapshot | snap_section STRONGBOX)"
printf '%s\n' "$sb_rem" | grep -qxF "omk=0" || { echo "FAIL: gating removed module omk=0" >&2; exit 1; }
printf '%s\n' "$sb_rem" | grep -qxF "omk_reason=module" || { echo "FAIL: gating removed module reason" >&2; exit 1; }
rm -f "$TMP/omk_mod/remove"

# 3c. Gating reason=dir
sb_dir="$(RKP_OMK_DIR="$TMP/no_such_omk" RKP_OMK_MOD_DIR="$TMP/omk_mod" RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" sh "$TMP/mod/webui_ctrl.sh" snapshot | snap_section STRONGBOX)"
printf '%s\n' "$sb_dir" | grep -qxF "omk=0" || { echo "FAIL: gating dir omk=0" >&2; exit 1; }
printf '%s\n' "$sb_dir" | grep -qxF "omk_reason=dir" || { echo "FAIL: gating dir reason" >&2; exit 1; }
if RKP_OMK_DIR="$TMP/no_such_omk" RKP_OMK_MOD_DIR="$TMP/omk_mod" RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" sh "$TMP/mod/webui_ctrl.sh" sb-generate 2>/dev/null; then
  echo "FAIL: sb-generate succeeded with missing OMK dir" >&2
  exit 1
fi

# 3d. All 3 gating conditions hold -> omk=1, omk_reason=none
empty_sb="$(ctrl snapshot | snap_section STRONGBOX)"
printf '%s\n' "$empty_sb" | grep -qxF "omk=1" || { echo "FAIL: snapshot omk=1" >&2; exit 1; }
printf '%s\n' "$empty_sb" | grep -qxF "omk_reason=none" || { echo "FAIL: snapshot omk_reason=none" >&2; exit 1; }
printf '%s\n' "$empty_sb" | grep -qxF "present=0" || { echo "FAIL: snapshot empty present=0" >&2; exit 1; }
printf '%s\n' "$empty_sb" | grep -qxF "kind=none" || { echo "FAIL: snapshot empty kind=none" >&2; exit 1; }
printf '%s\n' "$empty_sb" | grep -qxF "backup=0" || { echo "FAIL: snapshot empty backup=0" >&2; exit 1; }

# 3e. ===KEYBOX=== RKP unknown vs non-RKP status
cat > "$TMP/omk/keybox.xml" <<'EOF'
<AndroidAttestation><Keybox DeviceID="oem"><Key algorithm="ecdsa"><CertificateChain><Certificate format="pem">
-----BEGIN CERTIFICATE-----
MA4wDAIBAgIBATAMAKEDAgEE
-----END CERTIFICATE-----
</Certificate></CertificateChain></Key></Keybox></AndroidAttestation>
EOF
cat > "$TMP/state/runtime.state" <<EOF
version=1
active=0
provider=omk
rkp_mfr=
keybox_path=$TMP/omk/keybox.xml
EOF
kb_non_rkp="$(ctrl snapshot | snap_section KEYBOX)"
printf '%s\n' "$kb_non_rkp" | grep -qxF "rkp_status=non_rkp" || { echo "FAIL: keybox rkp_status=non_rkp" >&2; exit 1; }

cat > "$TMP/omk/keybox.xml" <<'EOF'
<AndroidAttestation><Keybox DeviceID="oem"><Key algorithm="ecdsa"><CertificateChain><Certificate format="pem">
-----BEGIN CERTIFICATE-----
MBIGCisGAQQB1nkCAR4EBKEBGCA=
-----END CERTIFICATE-----
</Certificate></CertificateChain></Key></Keybox></AndroidAttestation>
EOF
kb_unk="$(ctrl snapshot | snap_section KEYBOX)"
printf '%s\n' "$kb_unk" | grep -qxF "rkp_status=unknown" || { echo "FAIL: keybox rkp_status=unknown" >&2; exit 1; }

# Restore active state with RKP keybox
cat > "$TMP/omk/keybox.xml" <<'EOF'
<AndroidAttestation><Keybox DeviceID="oem"><Key algorithm="ecdsa"><CertificateChain><Certificate format="pem">
-----BEGIN CERTIFICATE-----
MDgwMaADAgECAgEBMAAwADAAMAAwAKMdMBswGQYKKwYBBAHWeQIBHgQLBAmhA2ZHb29nbGUwAAMBAA==
-----END CERTIFICATE-----
</Certificate></CertificateChain></Key></Keybox></AndroidAttestation>
EOF
cat > "$TMP/state/runtime.state" <<EOF
version=1
active=1
provider=omk
rkp_mfr=Google
keybox_path=$TMP/omk/keybox.xml
EOF

# 4. sb-generate / sb-remove / sb-restore, B9 backup rule, B-3 metadata, B-4 atomic/validation
write_custom_keybox() {
  cat > "$1" <<EOF
<AndroidAttestation>
  <NumberOfKeyboxes>1</NumberOfKeyboxes>
  <Keybox DeviceID="$2">
    <Key algorithm="ecdsa">
      <PrivateKey format="pem">
-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----
      </PrivateKey>
      <CertificateChain>
        <NumberOfCertificates>1</NumberOfCertificates>
        <Certificate format="pem">
-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
        </Certificate>
      </CertificateChain>
    </Key>
  </Keybox>
</AndroidAttestation>
EOF
}

write_custom_keybox "$TMP/omk/keybox_strongbox.xml" "custom-prior"
gen_out="$(ctrl sb-generate)"
printf '%s\n' "$gen_out" | grep -q "Generated a local self-signed StrongBox keybox" || { echo "FAIL: sb-generate message" >&2; exit 1; }
grep -q 'DeviceID="custom-prior"' "$TMP/state/keybox_strongbox.xml.bak" || { echo "FAIL: sb-generate did not back up non-local keybox" >&2; exit 1; }
[ "$(stat -c %a "$TMP/state/keybox_strongbox.xml.bak")" = "600" ] || { echo "FAIL: backup mode is not 0600" >&2; exit 1; }
[ -z "$(find "$TMP/state" -maxdepth 1 -name 'keybox_strongbox.xml.bak.tmp.*')" ] || { echo "FAIL: leftover backup tmp" >&2; exit 1; }
local_sb="$(ctrl snapshot | snap_section STRONGBOX)"
printf '%s\n' "$local_sb" | grep -qxF "kind=local" || { echo "FAIL: snapshot kind=local" >&2; exit 1; }
printf '%s\n' "$local_sb" | grep -qxF "backup=1" || { echo "FAIL: snapshot backup=1" >&2; exit 1; }

# B9 backup rule: when current is kind=local and backup already exists, keep existing backup
ctrl sb-generate >/dev/null
grep -q 'DeviceID="custom-prior"' "$TMP/state/keybox_strongbox.xml.bak" || { echo "FAIL: sb-generate overwrote existing backup when current=local" >&2; exit 1; }

# Invalid gen-strongbox leaves existing file intact and removes tmp
printf 'bad_gen' > "$TMP/kbtool_mode"
if ctrl sb-generate 2>/dev/null; then
  echo "FAIL: invalid sb-generate output accepted" >&2
  exit 1
fi
rm -f "$TMP/kbtool_mode"
[ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: leftover tmp" >&2; exit 1; }
grep -q 'DeviceID="strongbox-local"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: failed sb-generate clobbered existing file" >&2; exit 1; }

# B-3: failing chown refuses sb-generate and sb-restore, leaves active file untouched and removes tmp
touch "$TMP/fail_chown"
set +e
b3_gen_err="$(ctrl sb-generate 2>&1)"
b3_gen_rc=$?
b3_res_err="$(ctrl sb-restore 2>&1)"
b3_res_rc=$?
set -e
rm -f "$TMP/fail_chown"
[ "$b3_gen_rc" -eq 1 ] || { echo "FAIL: B-3 sb-generate expected rc=1, got $b3_gen_rc" >&2; exit 1; }
printf '%s\n' "$b3_gen_err" | grep -q "could not set owner/mode/SELinux context" || { echo "FAIL: B-3 sb-generate stderr '$b3_gen_err'" >&2; exit 1; }
[ "$b3_res_rc" -eq 1 ] || { echo "FAIL: B-3 sb-restore expected rc=1, got $b3_res_rc" >&2; exit 1; }
printf '%s\n' "$b3_res_err" | grep -q "could not set owner/mode/SELinux context" || { echo "FAIL: B-3 sb-restore stderr '$b3_res_err'" >&2; exit 1; }
grep -q 'DeviceID="strongbox-local"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: B-3 active strongbox modified on chown failure" >&2; exit 1; }
[ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: B-3 leftover tmp after chown failure" >&2; exit 1; }

# B-3: failing chcon when stat -c %C works also refuses and leaves active file untouched
touch "$TMP/fail_chcon"
set +e
b3_ctx_err="$(ctrl sb-generate 2>&1)"
b3_ctx_rc=$?
set -e
rm -f "$TMP/fail_chcon"
[ "$b3_ctx_rc" -eq 1 ] || { echo "FAIL: B-3 chcon failure expected rc=1, got $b3_ctx_rc" >&2; exit 1; }
printf '%s\n' "$b3_ctx_err" | grep -q "could not set owner/mode/SELinux context" || { echo "FAIL: B-3 chcon stderr '$b3_ctx_err'" >&2; exit 1; }
[ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: B-3 leftover tmp after chcon failure" >&2; exit 1; }

# B9 backup rule on sb-remove: when current is kind=local and backup exists, keep existing backup
rem_out="$(ctrl sb-remove)"
printf '%s\n' "$rem_out" | grep -q "Removed keybox_strongbox.xml" || { echo "FAIL: sb-remove message" >&2; exit 1; }
[ ! -f "$TMP/omk/keybox_strongbox.xml" ] || { echo "FAIL: sb-remove did not remove xml" >&2; exit 1; }
grep -q 'DeviceID="custom-prior"' "$TMP/state/keybox_strongbox.xml.bak" || { echo "FAIL: sb-remove overwrote existing backup when current=local" >&2; exit 1; }

# Restore backup -> installs custom-prior, keeps backup
res_out="$(ctrl sb-restore)"
printf '%s\n' "$res_out" | grep -q "Restored keybox_strongbox.xml" || { echo "FAIL: sb-restore message" >&2; exit 1; }
grep -q 'DeviceID="custom-prior"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: sb-restore missing xml" >&2; exit 1; }
[ -f "$TMP/state/keybox_strongbox.xml.bak" ] || { echo "FAIL: sb-restore deleted backup" >&2; exit 1; }

# B-4: truncated/invalid backup is rejected by sb-restore, active file untouched
cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation>
  <NumberOfKeyboxes>1</NumberOfKeyboxes>
  <Keybox DeviceID="truncated">
    <Key algorithm="ecdsa">
      <PrivateKey format="pem">
-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----
      </PrivateKey>
      <CertificateChain>
        <Certificate format="pem">
-----BEGIN CERTIFICATE-----
TRUNCATED
EOF
set +e
ctrl sb-restore 2>/dev/null
b4_rc=$?
set -e
[ "$b4_rc" -eq 1 ] || { echo "FAIL: B-4 truncated backup expected rc=1, got $b4_rc" >&2; exit 1; }
grep -q 'DeviceID="custom-prior"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: B-4 truncated restore modified active file" >&2; exit 1; }
[ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: B-4 leftover tmp" >&2; exit 1; }

# When current is NOT local (custom), sb-remove overwrites backup atomically
write_custom_keybox "$TMP/omk/keybox_strongbox.xml" "custom-two"
ctrl sb-remove >/dev/null
grep -q 'DeviceID="custom-two"' "$TMP/state/keybox_strongbox.xml.bak" || { echo "FAIL: sb-remove did not overwrite backup for non-local" >&2; exit 1; }
[ "$(stat -c %a "$TMP/state/keybox_strongbox.xml.bak")" = "600" ] || { echo "FAIL: sb-remove backup mode is not 0600" >&2; exit 1; }
[ -z "$(find "$TMP/state" -maxdepth 1 -name 'keybox_strongbox.xml.bak.tmp.*')" ] || { echo "FAIL: sb-remove leftover backup tmp" >&2; exit 1; }

rm -f "$TMP/state/keybox_strongbox.xml.bak"
if ctrl sb-restore 2>/dev/null; then
  echo "FAIL: sb-restore succeeded without backup" >&2
  exit 1
fi

# 5. keybox-info & revocation-check (writes revocation.last only on ok:true, hides stale)
ctrl sb-generate >/dev/null
info_no_rev="$(ctrl keybox-info)"
python3 - <<'PY' "$info_no_rev" "$TMP/omk/keybox.xml"
import json, sys
d = json.loads(sys.argv[1])
assert d["inspect_error"] is None
assert d["revocation"] is None
assert len(d["files"]) == 1 and d["files"][0]["path"] == sys.argv[2]
PY
grep -qF "$TMP/omk/keybox.xml" "$TMP/inspect_args.log" || { echo "FAIL: keybox-info did not pass keybox_path" >&2; exit 1; }
grep -qF "$TMP/omk/keybox_strongbox.xml" "$TMP/inspect_args.log" || { echo "FAIL: keybox-info did not pass strongbox xml" >&2; exit 1; }

# revocation-check failure does NOT write revocation.last
printf 'fail_rev' > "$TMP/kbtool_mode"
set +e
rev_fail_out="$(ctrl revocation-check)"
rev_fail_rc=$?
set -e
rm -f "$TMP/kbtool_mode"
[ "$rev_fail_rc" -ne 0 ] || { echo "FAIL: revocation-check should exit non-zero on ok:false" >&2; exit 1; }
[ ! -e "$TMP/state/revocation.last" ] || { echo "FAIL: revocation-check wrote revocation.last on failure" >&2; exit 1; }

# revocation-check ok:true writes revocation.last (0600) and keybox-info returns it
rev_ok_out="$(ctrl revocation-check)"
[ -f "$TMP/state/revocation.last" ] || { echo "FAIL: revocation-check did not write revocation.last" >&2; exit 1; }
[ "$(stat -c %a "$TMP/state/revocation.last")" = "600" ] || { echo "FAIL: revocation.last mode is not 0600" >&2; exit 1; }
info_with_rev="$(ctrl keybox-info)"
python3 - <<'PY' "$info_with_rev"
import json, sys
d = json.loads(sys.argv[1])
assert d["revocation"] is not None
assert d["revocation"]["ok"] is True and d["revocation"]["checked"] == 3
PY

# Failing revocation-check leaves existing revocation.last intact
printf 'fail_rev' > "$TMP/kbtool_mode"
set +e
ctrl revocation-check >/dev/null
set -e
rm -f "$TMP/kbtool_mode"
info_still_ok="$(ctrl keybox-info)"
python3 - <<'PY' "$info_still_ok"
import json, sys
d = json.loads(sys.argv[1])
assert d["revocation"] is not None and d["revocation"]["ok"] is True
PY

# Modifying keybox file invalidates cached revocation.last (hidden in keybox-info)
printf '\n' >> "$TMP/omk/keybox_strongbox.xml"
info_stale="$(ctrl keybox-info)"
python3 - <<'PY' "$info_stale"
import json, sys
d = json.loads(sys.argv[1])
assert d["revocation"] is None, f"expected stale revocation hidden, got {d['revocation']}"
PY

# keybox-info still returns valid JSON with inspect_error when kbtool fails
printf 'fail_inspect' > "$TMP/kbtool_mode"
info_err="$(ctrl keybox-info)"
rm -f "$TMP/kbtool_mode"
python3 - <<'PY' "$info_err"
import json, sys
d = json.loads(sys.argv[1])
assert "inspect exploded" in d["inspect_error"]
PY

# B-5: json_escape escapes all control chars < 0x20 and revocation-check rejects multi-line / trailing junk
printf 'ctrl_err' > "$TMP/kbtool_mode"
info_ctrl_err="$(ctrl keybox-info)"
rm -f "$TMP/kbtool_mode"
python3 - <<'PY' "$info_ctrl_err"
import json, sys
raw = sys.argv[1]
for ch in raw:
    assert ord(ch) >= 0x20, f"unescaped control char {ord(ch):#x}"
d = json.loads(raw)
assert d["inspect_error"] == 'bad\x01\b\t\f\x1b"slash\\line1\nline2', repr(d["inspect_error"])
PY

rm -f "$TMP/state/revocation.last"
for bad_rev_mode in multiline_rev junk_rev; do
  printf '%s' "$bad_rev_mode" > "$TMP/kbtool_mode"
  set +e
  bad_rev_out="$(ctrl revocation-check)"
  bad_rev_rc=$?
  set -e
  rm -f "$TMP/kbtool_mode"
  [ "$bad_rev_rc" -ne 0 ] || { echo "FAIL: B-5 $bad_rev_mode expected non-zero rc" >&2; exit 1; }
  [ ! -e "$TMP/state/revocation.last" ] || { echo "FAIL: B-5 $bad_rev_mode wrote revocation.last" >&2; exit 1; }
  python3 - <<'PY' "$bad_rev_out"
import json, sys
d = json.loads(sys.argv[1])
assert d["ok"] is False and d["error"]
PY
done

# B-8: TOCTOU — file changing or vanishing during kbtool revocation refuses to cache
rm -f "$TMP/state/revocation.last"
printf 'mutate_rev' > "$TMP/kbtool_mode"
set +e
toctou_out="$(ctrl revocation-check)"
toctou_rc=$?
set -e
rm -f "$TMP/kbtool_mode"
[ "$toctou_rc" -ne 0 ] || { echo "FAIL: B-8 mutate_rev expected non-zero rc" >&2; exit 1; }
[ ! -e "$TMP/state/revocation.last" ] || { echo "FAIL: B-8 mutate_rev wrote revocation.last" >&2; exit 1; }
python3 - <<'PY' "$toctou_out"
import json, sys
d = json.loads(sys.argv[1])
assert d == {"ok": False, "error": "keybox changed during the check; try again"}, d
PY

printf 'unlink_rev' > "$TMP/kbtool_mode"
set +e
unlink_out="$(ctrl revocation-check)"
unlink_rc=$?
set -e
rm -f "$TMP/kbtool_mode"
[ "$unlink_rc" -ne 0 ] || { echo "FAIL: B-8 unlink_rev expected non-zero rc" >&2; exit 1; }
[ ! -e "$TMP/state/revocation.last" ] || { echo "FAIL: B-8 unlink_rev wrote revocation.last" >&2; exit 1; }
python3 - <<'PY' "$unlink_out"
import json, sys
d = json.loads(sys.argv[1])
assert d == {"ok": False, "error": "keybox changed during the check; try again"}, d
PY

# B-7: collect_keybox_targets excludes StrongBox XML when OMK 3-condition gating fails
ctrl sb-generate >/dev/null
cat > "$TMP/state/runtime.state" <<EOF
version=1
active=1
provider=tricky_store
rkp_mfr=Google
keybox_path=$TMP/omk/keybox.xml
EOF
ctrl keybox-info >/dev/null
grep -qF "$TMP/omk/keybox.xml" "$TMP/inspect_args.log" || { echo "FAIL: B-7 keybox-info missing keybox.xml" >&2; exit 1; }
if grep -qF "$TMP/omk/keybox_strongbox.xml" "$TMP/inspect_args.log"; then
  echo "FAIL: B-7 keybox-info included strongbox xml when provider=tricky_store" >&2
  exit 1
fi
ctrl revocation-check >/dev/null
grep -qF "$TMP/omk/keybox.xml" "$TMP/rev_args.log" || { echo "FAIL: B-7 revocation-check missing keybox.xml" >&2; exit 1; }
if grep -qF "$TMP/omk/keybox_strongbox.xml" "$TMP/rev_args.log"; then
  echo "FAIL: B-7 revocation-check included strongbox xml when provider=tricky_store" >&2
  exit 1
fi

# Round-2 Part B tests (B-1..B-5) under both sh and /system/bin/sh
for sh_under_test in sh /system/bin/sh; do
  command -v "$sh_under_test" >/dev/null 2>&1 || [ -x "$sh_under_test" ] || continue
  ctrl_sh() {
    PATH="$TMP/bin:$PATH" \
      RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
      RKP_OMK_DIR="$TMP/omk" RKP_OMK_MOD_DIR="$TMP/omk_mod" \
      RKP_OMK_CFG="$TMP/omk/config.toml" RKP_OMK_INJ="$TMP/omk/injector.toml" \
      "$sh_under_test" "$TMP/mod/webui_ctrl.sh" "$@"
  }

  cat > "$TMP/state/runtime.state" <<EOF
version=1
active=1
provider=omk
rkp_mfr=Google
keybox_path=$TMP/omk/keybox.xml
EOF

  # B-1: comment-only backup refused, self-closing <Key/> refused, decoy algorithm refused, valid single-quote PKCS#8 accepted
  write_custom_keybox "$TMP/omk/keybox_strongbox.xml" "custom-keep"
  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<!--
<AndroidAttestation>
  <NumberOfKeyboxes>1</NumberOfKeyboxes>
  <Keybox DeviceID="commented">
    <Key algorithm="ecdsa">
      <PrivateKey>-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----</PrivateKey>
      <CertificateChain><Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate></CertificateChain>
    </Key>
  </Keybox>
</AndroidAttestation>
-->
EOF
  set +e
  b1_c_err="$(ctrl_sh sb-restore 2>&1)"
  b1_c_rc=$?
  set -e
  [ "$b1_c_rc" -eq 1 ] || { echo "FAIL: B-1 comment-only restore rc=$b1_c_rc under $sh_under_test" >&2; exit 1; }
  grep -q 'DeviceID="custom-keep"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: B-1 comment-only restore modified target under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: B-1 leftover tmp after comment-only restore under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation>
  <Keybox DeviceID="selfclose">
    <Key algorithm="ecdsa" />
    <Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate>
    <PrivateKey>-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----</PrivateKey>
  </Keybox>
</AndroidAttestation>
EOF
  set +e
  ctrl_sh sb-restore 2>/dev/null
  b1_sc_rc=$?
  set -e
  [ "$b1_sc_rc" -eq 1 ] || { echo "FAIL: B-1 self-closing <Key/> restore rc=$b1_sc_rc under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: B-1 leftover tmp after self-closing under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation>
  <Keybox DeviceID='decoy'>
    <Key note='algorithm="ecdsa"'>
      <PrivateKey>-----BEGIN PRIVATE KEY-----
AAAA
-----END PRIVATE KEY-----</PrivateKey>
      <CertificateChain><Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate></CertificateChain>
    </Key>
  </Keybox>
</AndroidAttestation>
EOF
  set +e
  ctrl_sh sb-restore 2>/dev/null
  b1_dc_rc=$?
  set -e
  [ "$b1_dc_rc" -eq 1 ] || { echo "FAIL: B-1 decoy algorithm restore rc=$b1_dc_rc under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<!-- leading comment -->
<AndroidAttestation>
  <Keybox DeviceID='single-valid'>
    <Key algorithm='ecdsa'>
      <PrivateKey>-----BEGIN PRIVATE KEY-----
AAAA
-----END PRIVATE KEY-----</PrivateKey>
      <CertificateChain><Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate></CertificateChain>
    </Key>
  </Keybox>
</AndroidAttestation>
EOF
  ctrl_sh sb-restore >/dev/null
  grep -q "DeviceID='single-valid'" "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: B-1 valid single-quote restore failed under $sh_under_test" >&2; exit 1; }

  # B-1: strongbox-local in single quotes detected; commented-out strongbox-local ignored
  cat > "$TMP/omk/keybox_strongbox.xml" <<'EOF'
<AndroidAttestation>
  <Keybox DeviceID='strongbox-local'>
    <Key algorithm='ecdsa'><Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate></Key>
  </Keybox>
</AndroidAttestation>
EOF
  write_custom_keybox "$TMP/state/keybox_strongbox.xml.bak" "prior-backup"
  b1_sq_sb="$(ctrl_sh snapshot | snap_section STRONGBOX)"
  printf '%s\n' "$b1_sq_sb" | grep -qxF "kind=local" || { echo "FAIL: B-1 single-quote strongbox-local not kind=local under $sh_under_test" >&2; exit 1; }
  ctrl_sh sb-remove >/dev/null
  grep -q 'DeviceID="prior-backup"' "$TMP/state/keybox_strongbox.xml.bak" || { echo "FAIL: B-1 sb-remove clobbered backup for single-quoted strongbox-local under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/omk/keybox_strongbox.xml" <<'EOF'
<AndroidAttestation>
  <!-- <Keybox DeviceID="strongbox-local"></Keybox> -->
  <Keybox DeviceID='real-custom'>
    <Key algorithm='ecdsa'><PrivateKey>-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----</PrivateKey><Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate></Key>
  </Keybox>
</AndroidAttestation>
EOF
  b1_cm_sb="$(ctrl_sh snapshot | snap_section STRONGBOX)"
  printf '%s\n' "$b1_cm_sb" | grep -qxF "kind=custom" || { echo "FAIL: B-1 commented strongbox-local misclassified under $sh_under_test" >&2; exit 1; }
  ctrl_sh sb-remove >/dev/null
  grep -q "DeviceID='real-custom'" "$TMP/state/keybox_strongbox.xml.bak" || { echo "FAIL: B-1 commented strongbox-local skipped backup on sb-remove under $sh_under_test" >&2; exit 1; }

  # B-2: target list changes during kbtool revocation -> error, no cache; cache write fail -> result still printed, exit 0
  rm -rf "$TMP/state/revocation.last" "$TMP/omk/keybox_strongbox.xml"
  printf 'add_target_rev' > "$TMP/kbtool_mode"
  set +e
  b2_add_out="$(ctrl_sh revocation-check)"
  b2_add_rc=$?
  set -e
  rm -f "$TMP/kbtool_mode"
  [ "$b2_add_rc" -ne 0 ] || { echo "FAIL: B-2 add_target_rev expected non-zero rc under $sh_under_test" >&2; exit 1; }
  [ ! -e "$TMP/state/revocation.last" ] || { echo "FAIL: B-2 add_target_rev wrote cache under $sh_under_test" >&2; exit 1; }
  python3 - <<'PY' "$b2_add_out"
import json, sys
assert json.loads(sys.argv[1]) == {"ok": False, "error": "keybox changed during the check; try again"}
PY

  rm -f "$TMP/omk/keybox_strongbox.xml"
  printf 'swap_path_rev' > "$TMP/kbtool_mode"
  set +e
  b2_swap_out="$(ctrl_sh revocation-check)"
  b2_swap_rc=$?
  set -e
  rm -f "$TMP/kbtool_mode" "$TMP/omk/keybox_alt.xml"
  [ "$b2_swap_rc" -ne 0 ] || { echo "FAIL: B-2 swap_path_rev expected non-zero rc under $sh_under_test" >&2; exit 1; }
  [ ! -e "$TMP/state/revocation.last" ] || { echo "FAIL: B-2 swap_path_rev wrote cache under $sh_under_test" >&2; exit 1; }
  python3 - <<'PY' "$b2_swap_out"
import json, sys
assert json.loads(sys.argv[1]) == {"ok": False, "error": "keybox changed during the check; try again"}
PY
  cat > "$TMP/state/runtime.state" <<EOF
version=1
active=1
provider=omk
rkp_mfr=Google
keybox_path=$TMP/omk/keybox.xml
EOF

  mkdir -p "$TMP/state/revocation.last"
  b2_uncached_out="$(ctrl_sh revocation-check)"
  rmdir "$TMP/state/revocation.last"
  [ -z "$(find "$TMP/state" -maxdepth 1 -name 'revocation.last.tmp.*')" ] || { echo "FAIL: B-2/B-4 leftover revocation tmp under $sh_under_test" >&2; exit 1; }
  python3 - <<'PY' "$b2_uncached_out"
import json, sys
d = json.loads(sys.argv[1])
assert d["ok"] is True and d["checked"] == 3
PY

  # B-3: keybox-info hides cached revocation when keybox mutates during inspect
  ctrl_sh sb-generate >/dev/null
  ctrl_sh revocation-check >/dev/null
  printf 'mutate_insp' > "$TMP/kbtool_mode"
  b3_insp_out="$(ctrl_sh keybox-info)"
  rm -f "$TMP/kbtool_mode"
  python3 - <<'PY' "$b3_insp_out"
import json, sys
d = json.loads(sys.argv[1])
assert d["inspect_error"] is None
assert d["revocation"] is None
PY

  # B-4: failing rm of user.conf -> stderr + exit 1; write_file_atomic refuses directory dest
  rm -rf "$TMP/state/user.conf"
  mkdir -p "$TMP/state/user.conf"
  set +e
  b4_rst_err="$(ctrl_sh reset-conf 2>&1)"
  b4_rst_rc=$?
  b4_set_rc=0
  ctrl_sh set-conf 1 0 0 2>/dev/null || b4_set_rc=$?
  set -e
  rmdir "$TMP/state/user.conf"
  [ "$b4_rst_rc" -eq 1 ] || { echo "FAIL: B-4 reset-conf dir expected rc=1, got $b4_rst_rc under $sh_under_test" >&2; exit 1; }
  [ -n "$b4_rst_err" ] || { echo "FAIL: B-4 reset-conf dir expected stderr message under $sh_under_test" >&2; exit 1; }
  [ "$b4_set_rc" -eq 1 ] || { echo "FAIL: B-4 write_file_atomic dir expected rc=1, got $b4_set_rc under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/state" -maxdepth 1 -name 'user.conf.tmp.*')" ] || { echo "FAIL: B-4 leftover user.conf.tmp under $sh_under_test" >&2; exit 1; }

  # B-5: is_system_critical_restart includes android
  sed '/^cmd=/,$d' "$TMP/mod/webui_ctrl.sh" > "$TMP/webui_funcs.sh"
  "$sh_under_test" -c '. "$1" && is_system_critical_restart android && is_restart_protected android' _ "$TMP/webui_funcs.sh" || {
    echo "FAIL: B-5 android not protected under $sh_under_test" >&2
    exit 1
  }
  rm -f "$TMP/webui_funcs.sh"

  # Round-3 B-1: sb-restore refuses empty PEM bodies (cert, privkey, whitespace/comment, single-line), accepts indented base64
  write_custom_keybox "$TMP/omk/keybox_strongbox.xml" "keep-active"
  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation><Keybox DeviceID="empty-cert"><Key algorithm="ecdsa">
<PrivateKey>-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----</PrivateKey>
<CertificateChain><Certificate>-----BEGIN CERTIFICATE-----
-----END CERTIFICATE-----</Certificate></CertificateChain>
</Key></Keybox></AndroidAttestation>
EOF
  set +e
  ctrl_sh sb-restore 2>/dev/null
  r3_b1_rc=$?
  set -e
  [ "$r3_b1_rc" -eq 1 ] || { echo "FAIL: R3 B-1 empty cert body rc=$r3_b1_rc under $sh_under_test" >&2; exit 1; }
  grep -q 'DeviceID="keep-active"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: R3 B-1 empty cert modified target under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: R3 B-1 leftover tmp under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation><Keybox DeviceID="ws-comment-cert"><Key algorithm="ecdsa">
<PrivateKey>-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----</PrivateKey>
<CertificateChain><Certificate>-----BEGIN CERTIFICATE-----
   
<!-- AAAA -->
-----END CERTIFICATE-----</Certificate></CertificateChain>
</Key></Keybox></AndroidAttestation>
EOF
  set +e
  ctrl_sh sb-restore 2>/dev/null
  r3_b1_ws_rc=$?
  set -e
  [ "$r3_b1_ws_rc" -eq 1 ] || { echo "FAIL: R3 B-1 whitespace/comment cert rc=$r3_b1_ws_rc under $sh_under_test" >&2; exit 1; }
  grep -q 'DeviceID="keep-active"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: R3 B-1 whitespace/comment modified target under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation><Keybox DeviceID="oneline-empty"><Key algorithm="ecdsa">
<PrivateKey>-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----</PrivateKey>
<CertificateChain><Certificate>-----BEGIN CERTIFICATE----------END CERTIFICATE-----</Certificate></CertificateChain>
</Key></Keybox></AndroidAttestation>
EOF
  set +e
  ctrl_sh sb-restore 2>/dev/null
  r3_b1_ol_rc=$?
  set -e
  [ "$r3_b1_ol_rc" -eq 1 ] || { echo "FAIL: R3 B-1 single-line empty cert rc=$r3_b1_ol_rc under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation><Keybox DeviceID="empty-priv"><Key algorithm="ecdsa">
<PrivateKey>-----BEGIN EC PRIVATE KEY-----
-----END EC PRIVATE KEY-----</PrivateKey>
<CertificateChain><Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate></CertificateChain>
</Key></Keybox></AndroidAttestation>
EOF
  set +e
  ctrl_sh sb-restore 2>/dev/null
  r3_b1_pk_rc=$?
  set -e
  [ "$r3_b1_pk_rc" -eq 1 ] || { echo "FAIL: R3 B-1 empty privkey rc=$r3_b1_pk_rc under $sh_under_test" >&2; exit 1; }
  grep -q 'DeviceID="keep-active"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: R3 B-1 empty privkey modified target under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation><Keybox DeviceID="second-cert-empty"><Key algorithm="ecdsa">
<PrivateKey>-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----</PrivateKey>
<CertificateChain>
<Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate>
<Certificate>-----BEGIN CERTIFICATE-----
-----END CERTIFICATE-----</Certificate>
</CertificateChain>
</Key></Keybox></AndroidAttestation>
EOF
  set +e
  ctrl_sh sb-restore 2>/dev/null
  r3_b1_2nd_rc=$?
  set -e
  [ "$r3_b1_2nd_rc" -eq 1 ] || { echo "FAIL: R3 B-1 second empty cert rc=$r3_b1_2nd_rc under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation><Keybox DeviceID="indented-valid"><Key algorithm="ecdsa">
<PrivateKey>-----BEGIN EC PRIVATE KEY-----
  AAAA
-----END EC PRIVATE KEY-----</PrivateKey>
<CertificateChain><Certificate>-----BEGIN CERTIFICATE-----
  BBBB
-----END CERTIFICATE-----</Certificate></CertificateChain>
</Key></Keybox></AndroidAttestation>
EOF
  ctrl_sh sb-restore >/dev/null
  grep -q 'DeviceID="indented-valid"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: R3 B-1 indented valid restore failed under $sh_under_test" >&2; exit 1; }

  # Round-3 B-2: is_strongbox_local_xml ignores self-closing <Keybox .../> and Keybox without <Key, requires all remaining blocks strongbox-local
  cat > "$TMP/omk/keybox_strongbox.xml" <<'EOF'
<AndroidAttestation>
  <Keybox DeviceID="strongbox-local" />
  <Keybox DeviceID="remote-after-selfclose">
    <Key algorithm="ecdsa"><Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate></Key>
  </Keybox>
</AndroidAttestation>
EOF
  r3_b2_sc="$(ctrl_sh snapshot | snap_section STRONGBOX)"
  printf '%s\n' "$r3_b2_sc" | grep -qxF "kind=custom" || { echo "FAIL: R3 B-2 self-closing local before remote misclassified under $sh_under_test" >&2; exit 1; }
  rm -f "$TMP/state/keybox_strongbox.xml.bak"
  ctrl_sh sb-remove >/dev/null
  grep -q 'DeviceID="remote-after-selfclose"' "$TMP/state/keybox_strongbox.xml.bak" || { echo "FAIL: R3 B-2 sb-remove skipped backup after self-closing local under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/omk/keybox_strongbox.xml" <<'EOF'
<AndroidAttestation>
  <Keybox DeviceID="strongbox-local"></Keybox>
  <Keybox DeviceID="strongbox-local"><Key algorithm="ecdsa" /></Keybox>
  <Keybox DeviceID="remote-after-empty">
    <Key algorithm="ecdsa"><Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate></Key>
  </Keybox>
</AndroidAttestation>
EOF
  r3_b2_emp="$(ctrl_sh snapshot | snap_section STRONGBOX)"
  printf '%s\n' "$r3_b2_emp" | grep -qxF "kind=custom" || { echo "FAIL: R3 B-2 empty local before remote misclassified under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/omk/keybox_strongbox.xml" <<'EOF'
<AndroidAttestation>
  <Keybox DeviceID="strongbox-local">
    <Key algorithm="ecdsa"><Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate></Key>
  </Keybox>
  <Keybox DeviceID="remote-second">
    <Key algorithm="rsa"><Certificate>-----BEGIN CERTIFICATE-----
BBBB
-----END CERTIFICATE-----</Certificate></Key>
  </Keybox>
</AndroidAttestation>
EOF
  r3_b2_mix="$(ctrl_sh snapshot | snap_section STRONGBOX)"
  printf '%s\n' "$r3_b2_mix" | grep -qxF "kind=custom" || { echo "FAIL: R3 B-2 mixed local+remote misclassified under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/omk/keybox_strongbox.xml" <<'EOF'
<AndroidAttestation>
  <Keybox DeviceID="strongbox-local" />
</AndroidAttestation>
EOF
  r3_b2_only_sc="$(ctrl_sh snapshot | snap_section STRONGBOX)"
  printf '%s\n' "$r3_b2_only_sc" | grep -qxF "kind=custom" || { echo "FAIL: R3 B-2 self-closing-only local misclassified under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/omk/keybox_strongbox.xml" <<'EOF'
<AndroidAttestation>
  <Keybox DeviceID="empty-remote"></Keybox>
  <Keybox DeviceID="strongbox-local">
    <Key algorithm="ecdsa"><Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate></Key>
  </Keybox>
</AndroidAttestation>
EOF
  r3_b2_loc="$(ctrl_sh snapshot | snap_section STRONGBOX)"
  printf '%s\n' "$r3_b2_loc" | grep -qxF "kind=local" || { echo "FAIL: R3 B-2 local after empty remote not kind=local under $sh_under_test" >&2; exit 1; }
  rm -f "$TMP/omk/keybox_strongbox.xml" "$TMP/state/keybox_strongbox.xml.bak"

  # Round-4 B-1: existing valid backup is kept byte-identical when active file is only a self-closing strongbox-local placeholder (or invalid)
  write_custom_keybox "$TMP/state/keybox_strongbox.xml.bak" "r4-b1-orig"
  cp "$TMP/state/keybox_strongbox.xml.bak" "$TMP/r4_b1_bak.ref"
  cat > "$TMP/omk/keybox_strongbox.xml" <<'EOF'
<AndroidAttestation>
  <Keybox DeviceID="strongbox-local" />
</AndroidAttestation>
EOF
  ctrl_sh sb-remove >/dev/null
  [ ! -f "$TMP/omk/keybox_strongbox.xml" ] || { echo "FAIL: R4 B-1 sb-remove did not remove placeholder under $sh_under_test" >&2; exit 1; }
  cmp -s "$TMP/state/keybox_strongbox.xml.bak" "$TMP/r4_b1_bak.ref" || { echo "FAIL: R4 B-1 sb-remove overwrote backup with self-closing placeholder under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/omk/keybox_strongbox.xml" <<'EOF'
<AndroidAttestation>
  <Keybox DeviceID="strongbox-local" />
</AndroidAttestation>
EOF
  ctrl_sh sb-generate >/dev/null
  r4_b1_gen="$(ctrl_sh snapshot | snap_section STRONGBOX)"
  printf '%s\n' "$r4_b1_gen" | grep -qxF "kind=local" || { echo "FAIL: R4 B-1 sb-generate did not install local keybox under $sh_under_test" >&2; exit 1; }
  cmp -s "$TMP/state/keybox_strongbox.xml.bak" "$TMP/r4_b1_bak.ref" || { echo "FAIL: R4 B-1 sb-generate overwrote backup with self-closing placeholder under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/omk/keybox_strongbox.xml" <<'EOF'
<AndroidAttestation>
  <Keybox DeviceID="incomplete-nonlocal">
    <Key algorithm="ecdsa"><Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate></Key>
  </Keybox>
</AndroidAttestation>
EOF
  ctrl_sh sb-generate >/dev/null
  cmp -s "$TMP/state/keybox_strongbox.xml.bak" "$TMP/r4_b1_bak.ref" || { echo "FAIL: R4 B-1 sb-generate overwrote backup with invalid keybox under $sh_under_test" >&2; exit 1; }

  rm -f "$TMP/state/keybox_strongbox.xml.bak" "$TMP/r4_b1_bak.ref"
  cat > "$TMP/omk/keybox_strongbox.xml" <<'EOF'
<AndroidAttestation>
  <Keybox DeviceID="strongbox-local" />
</AndroidAttestation>
EOF
  ctrl_sh sb-remove >/dev/null
  grep -q 'DeviceID="strongbox-local"' "$TMP/state/keybox_strongbox.xml.bak" || { echo "FAIL: R4 B-1 sb-remove did not back up when no backup existed under $sh_under_test" >&2; exit 1; }

  # Round-4 B-2: PEM body strips spaces/tabs (internal space + indented lines accepted; whitespace-only refused)
  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation><Keybox DeviceID="r4-b2-spaces"><Key algorithm="ecdsa">
<PrivateKey>-----BEGIN EC PRIVATE KEY-----
  AA AA
	BB	BB
-----END EC PRIVATE KEY-----</PrivateKey>
<CertificateChain><Certificate>-----BEGIN CERTIFICATE-----
  CC CC DD
EE FF-----END CERTIFICATE-----</Certificate></CertificateChain>
</Key></Keybox></AndroidAttestation>
EOF
  ctrl_sh sb-restore >/dev/null
  grep -q 'DeviceID="r4-b2-spaces"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: R4 B-2 restore with internal space/indent failed under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation><Keybox DeviceID="r4-b2-ws-only"><Key algorithm="ecdsa">
<PrivateKey>-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----</PrivateKey>
<CertificateChain><Certificate>-----BEGIN CERTIFICATE-----
   
	  	
-----END CERTIFICATE-----</Certificate></CertificateChain>
</Key></Keybox></AndroidAttestation>
EOF
  set +e
  ctrl_sh sb-restore 2>/dev/null
  r4_b2_ws_rc=$?
  set -e
  [ "$r4_b2_ws_rc" -eq 1 ] || { echo "FAIL: R4 B-2 whitespace-only cert body rc=$r4_b2_ws_rc under $sh_under_test" >&2; exit 1; }
  grep -q 'DeviceID="r4-b2-spaces"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: R4 B-2 whitespace-only cert modified target under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: R4 B-2 leftover tmp after whitespace-only cert under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation><Keybox DeviceID="r4-b2-ws-inline"><Key algorithm="ecdsa">
<PrivateKey>-----BEGIN EC PRIVATE KEY-----
AAAA
-----END EC PRIVATE KEY-----</PrivateKey>
<CertificateChain><Certificate>-----BEGIN CERTIFICATE-----   	   -----END CERTIFICATE-----</Certificate></CertificateChain>
</Key></Keybox></AndroidAttestation>
EOF
  set +e
  ctrl_sh sb-restore 2>/dev/null
  r4_b2_inl_rc=$?
  set -e
  [ "$r4_b2_inl_rc" -eq 1 ] || { echo "FAIL: R4 B-2 inline whitespace-only cert rc=$r4_b2_inl_rc under $sh_under_test" >&2; exit 1; }
  grep -q 'DeviceID="r4-b2-spaces"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: R4 B-2 inline whitespace-only cert modified target under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/keybox_strongbox.xml.bak" <<'EOF'
<AndroidAttestation><Keybox DeviceID="r4-b2-ws-priv"><Key algorithm="ecdsa">
<PrivateKey>-----BEGIN EC PRIVATE KEY-----
   	   
-----END EC PRIVATE KEY-----</PrivateKey>
<CertificateChain><Certificate>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</Certificate></CertificateChain>
</Key></Keybox></AndroidAttestation>
EOF
  set +e
  ctrl_sh sb-restore 2>/dev/null
  r4_b2_pk_rc=$?
  set -e
  [ "$r4_b2_pk_rc" -eq 1 ] || { echo "FAIL: R4 B-2 whitespace-only privkey rc=$r4_b2_pk_rc under $sh_under_test" >&2; exit 1; }
  grep -q 'DeviceID="r4-b2-spaces"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: R4 B-2 whitespace-only privkey modified target under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: R4 B-2 leftover tmp after whitespace-only privkey under $sh_under_test" >&2; exit 1; }

  rm -f "$TMP/omk/keybox_strongbox.xml" "$TMP/state/keybox_strongbox.xml.bak"

  # Fix5 B-1: sb-restore swaps valid non-local active file with backup; no swap for local/invalid; atomic on failure
  write_custom_keybox "$TMP/omk/keybox_strongbox.xml" "custom-newer"
  write_custom_keybox "$TMP/state/keybox_strongbox.xml.bak" "custom-older"
  ctrl_sh sb-restore >/dev/null
  grep -q 'DeviceID="custom-older"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: Fix5 B-1 active not restored under $sh_under_test" >&2; exit 1; }
  grep -q 'DeviceID="custom-newer"' "$TMP/state/keybox_strongbox.xml.bak" || { echo "FAIL: Fix5 B-1 backup not swapped under $sh_under_test" >&2; exit 1; }
  [ "$(stat -c %a "$TMP/state/keybox_strongbox.xml.bak")" = "600" ] || { echo "FAIL: Fix5 B-1 swapped backup mode != 0600 under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: Fix5 B-1 leftover omk tmp under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/state" -maxdepth 1 -name 'keybox_strongbox.xml.bak.tmp.*')" ] || { echo "FAIL: Fix5 B-1 leftover state tmp under $sh_under_test" >&2; exit 1; }

  touch "$TMP/fail_chown"
  set +e
  ctrl_sh sb-restore 2>/dev/null
  f5_b1_fail_rc=$?
  set -e
  rm -f "$TMP/fail_chown"
  [ "$f5_b1_fail_rc" -eq 1 ] || { echo "FAIL: Fix5 B-1 failure rc=$f5_b1_fail_rc under $sh_under_test" >&2; exit 1; }
  grep -q 'DeviceID="custom-older"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: Fix5 B-1 active changed on failure under $sh_under_test" >&2; exit 1; }
  grep -q 'DeviceID="custom-newer"' "$TMP/state/keybox_strongbox.xml.bak" || { echo "FAIL: Fix5 B-1 backup changed on failure under $sh_under_test" >&2; exit 1; }

  ctrl_sh sb-generate >/dev/null
  ctrl_sh sb-restore >/dev/null
  grep -q 'DeviceID="custom-older"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: Fix5 B-1 local->backup restore failed under $sh_under_test" >&2; exit 1; }
  grep -q 'DeviceID="custom-older"' "$TMP/state/keybox_strongbox.xml.bak" || { echo "FAIL: Fix5 B-1 strongbox-local overwritten into backup under $sh_under_test" >&2; exit 1; }

  printf '<bad/>\n' > "$TMP/omk/keybox_strongbox.xml"
  ctrl_sh sb-restore >/dev/null
  grep -q 'DeviceID="custom-older"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: Fix5 B-1 invalid->backup restore failed under $sh_under_test" >&2; exit 1; }
  grep -q 'DeviceID="custom-older"' "$TMP/state/keybox_strongbox.xml.bak" || { echo "FAIL: Fix5 B-1 invalid active overwritten into backup under $sh_under_test" >&2; exit 1; }

  # R6 B-1: sb-restore swap backup mv failure with recovery success vs recovery mv failure
  write_custom_keybox "$TMP/omk/keybox_strongbox.xml" "swap-active-orig"
  cp "$TMP/omk/keybox_strongbox.xml" "$TMP/swap_active.orig"
  write_custom_keybox "$TMP/state/keybox_strongbox.xml.bak" "swap-bak-orig"
  cp "$TMP/state/keybox_strongbox.xml.bak" "$TMP/swap_bak.orig"

  printf '%s\n' "$TMP/state/keybox_strongbox.xml.bak" > "$TMP/fail_mv_target"
  set +e
  r6_rec_err="$(ctrl_sh sb-restore 2>&1)"
  r6_rec_rc=$?
  set -e
  rm -f "$TMP/fail_mv_target"
  [ "$r6_rec_rc" -eq 1 ] || { echo "FAIL: R6 B-1 recovery-ok rc=$r6_rec_rc under $sh_under_test" >&2; exit 1; }
  printf '%s\n' "$r6_rec_err" | grep -q "nothing was changed" || { echo "FAIL: R6 B-1 recovery-ok stderr '$r6_rec_err' under $sh_under_test" >&2; exit 1; }
  cmp -s "$TMP/omk/keybox_strongbox.xml" "$TMP/swap_active.orig" || { echo "FAIL: R6 B-1 recovery-ok mutated active under $sh_under_test" >&2; exit 1; }
  cmp -s "$TMP/state/keybox_strongbox.xml.bak" "$TMP/swap_bak.orig" || { echo "FAIL: R6 B-1 recovery-ok mutated backup under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: R6 B-1 recovery-ok leftover omk tmp under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/state" -maxdepth 1 -name 'keybox_strongbox.xml.bak.tmp.*')" ] || { echo "FAIL: R6 B-1 recovery-ok leftover bak tmp under $sh_under_test" >&2; exit 1; }

  printf '%s\n' "$TMP/state/keybox_strongbox.xml.bak" > "$TMP/fail_mv_target"
  printf '%s\n' "$TMP/omk/keybox_strongbox.xml" > "$TMP/fail_mv_next"
  set +e
  r6_both_err="$(ctrl_sh sb-restore 2>&1)"
  r6_both_rc=$?
  set -e
  rm -f "$TMP/fail_mv_target" "$TMP/fail_mv_next"
  [ "$r6_both_rc" -eq 1 ] || { echo "FAIL: R6 B-1 both-fail rc=$r6_both_rc under $sh_under_test" >&2; exit 1; }
  r6_saved_path="$(printf '%s\n' "$r6_both_err" | sed -n 's/.*the previous keybox_strongbox\.xml is saved at //p')"
  [ -n "$r6_saved_path" ] || { echo "FAIL: R6 B-1 both-fail missing saved path in '$r6_both_err' under $sh_under_test" >&2; exit 1; }
  [ -f "$r6_saved_path" ] || { echo "FAIL: R6 B-1 both-fail saved path '$r6_saved_path' missing under $sh_under_test" >&2; exit 1; }
  cmp -s "$r6_saved_path" "$TMP/swap_active.orig" || { echo "FAIL: R6 B-1 both-fail saved content mismatch under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: R6 B-1 both-fail leftover omk tmp under $sh_under_test" >&2; exit 1; }
  rm -f "$r6_saved_path" "$TMP/swap_active.orig" "$TMP/swap_bak.orig"

  # Fix5 B-2: is_valid_strongbox_xml validates via run_kbtool inspect (ok:true + >=1 key), cheap checks run first
  cat > "$TMP/omk/keybox_strongbox.xml" <<'EOF'
<AndroidAttestation><Keybox DeviceID="keep-valid"><Key algorithm="ecdsa">
<PrivateKey>-----BEGIN EC PRIVATE KEY-----
BBBB
-----END EC PRIVATE KEY-----</PrivateKey>
<CertificateChain><Certificate>-----BEGIN CERTIFICATE-----
BBBB
-----END CERTIFICATE-----</Certificate></CertificateChain>
</Key></Keybox></AndroidAttestation>
EOF
  write_custom_keybox "$TMP/state/keybox_strongbox.xml.bak" "aaaa-bad-cert"

  for f5_b2_mode in reject_aaaa_insp empty_keys_insp wrong_path_insp spoof_err_insp fail_inspect; do
    printf '%s' "$f5_b2_mode" > "$TMP/kbtool_mode"
    set +e
    ctrl_sh sb-restore 2>/dev/null
    f5_b2_rc=$?
    set -e
    rm -f "$TMP/kbtool_mode"
    [ "$f5_b2_rc" -eq 1 ] || { echo "FAIL: Fix5 B-2 $f5_b2_mode rc=$f5_b2_rc under $sh_under_test" >&2; exit 1; }
    grep -q 'DeviceID="keep-valid"' "$TMP/omk/keybox_strongbox.xml" || { echo "FAIL: Fix5 B-2 $f5_b2_mode modified active under $sh_under_test" >&2; exit 1; }
    [ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: Fix5 B-2 $f5_b2_mode leftover tmp under $sh_under_test" >&2; exit 1; }
  done

  printf '<bad/>\n' > "$TMP/state/keybox_strongbox.xml.bak"
  rm -f "$TMP/inspect_args.log"
  set +e
  ctrl_sh sb-restore 2>/dev/null
  f5_b2_cheap_rc=$?
  set -e
  [ "$f5_b2_cheap_rc" -eq 1 ] || { echo "FAIL: Fix5 B-2 cheap reject rc=$f5_b2_cheap_rc under $sh_under_test" >&2; exit 1; }
  [ ! -e "$TMP/inspect_args.log" ] || { echo "FAIL: Fix5 B-2 called kbtool despite cheap reject failure under $sh_under_test" >&2; exit 1; }

  # Fix5 B-3: sb-remove never backs up strongbox-local even when no backup exists yet
  rm -f "$TMP/state/keybox_strongbox.xml.bak" "$TMP/omk/keybox_strongbox.xml"
  ctrl_sh sb-generate >/dev/null
  ctrl_sh sb-remove >/dev/null
  [ ! -e "$TMP/omk/keybox_strongbox.xml" ] || { echo "FAIL: Fix5 B-3 sb-remove left strongbox xml under $sh_under_test" >&2; exit 1; }
  [ ! -e "$TMP/state/keybox_strongbox.xml.bak" ] || { echo "FAIL: Fix5 B-3 sb-remove backed up strongbox-local without prior backup under $sh_under_test" >&2; exit 1; }

  # Fix5 B-4: sb-generate EXIT trap removes "${sb_tmp}.part" on failure and signal
  printf 'fail_part_gen' > "$TMP/kbtool_mode"
  set +e
  ctrl_sh sb-generate 2>/dev/null
  f5_b4_fail_rc=$?
  set -e
  rm -f "$TMP/kbtool_mode"
  [ "$f5_b4_fail_rc" -eq 1 ] || { echo "FAIL: Fix5 B-4 fail_part_gen rc=$f5_b4_fail_rc under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.part' -o -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: Fix5 B-4 leftover .part after failure under $sh_under_test" >&2; exit 1; }

  rm -f "$TMP/gen_part_ready"
  printf 'pause_part_gen' > "$TMP/kbtool_mode"
  PATH="$TMP/bin:$PATH" \
    RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
    RKP_OMK_DIR="$TMP/omk" RKP_OMK_MOD_DIR="$TMP/omk_mod" \
    RKP_OMK_CFG="$TMP/omk/config.toml" RKP_OMK_INJ="$TMP/omk/injector.toml" \
    "$sh_under_test" "$TMP/mod/webui_ctrl.sh" sb-generate 2>/dev/null &
  f5_b4_pid=$!
  waited=0
  while [ ! -f "$TMP/gen_part_ready" ] && [ "$waited" -lt 60 ]; do
    sleep 0.05
    waited=$((waited + 1))
  done
  [ -f "$TMP/gen_part_ready" ] || { echo "FAIL: Fix5 B-4 pause_part_gen did not start under $sh_under_test" >&2; exit 1; }
  kill -TERM "$f5_b4_pid" 2>/dev/null || true
  set +e
  wait "$f5_b4_pid"
  f5_b4_term_rc=$?
  set -e
  rm -f "$TMP/kbtool_mode" "$TMP/gen_part_ready"
  [ "$f5_b4_term_rc" -ne 0 ] || { echo "FAIL: Fix5 B-4 TERM expected non-zero under $sh_under_test" >&2; exit 1; }
  [ -z "$(find "$TMP/omk" -maxdepth 1 -name '*.part' -o -name '*.rkpscope.tmp.*')" ] || { echo "FAIL: Fix5 B-4 leftover .part after TERM under $sh_under_test" >&2; exit 1; }

  # Fix5 B-5: settings rollback on failing --hot-apply for patch-conf, set-conf, reset-conf
  ctrl_sh set-conf 1 0 0 >/dev/null
  cp "$TMP/state/user.conf" "$TMP/b5_orig.conf"
  printf '7\nFailed: OMK sync failed\n' > "$TMP/fail_hot_apply"

  for f5_b5_case in "patch-conf debug=1" "set-conf 0 1 1" "reset-conf"; do
    set +e
    f5_b5_err="$(ctrl_sh $f5_b5_case 2>&1 >/dev/null)"
    f5_b5_rc=$?
    set -e
    [ "$f5_b5_rc" -eq 7 ] || { echo "FAIL: Fix5 B-5 '$f5_b5_case' rc=$f5_b5_rc != 7 under $sh_under_test" >&2; exit 1; }
    case "$f5_b5_err" in
      "Settings were not changed: Failed: OMK sync failed"*) ;;
      *) echo "FAIL: Fix5 B-5 '$f5_b5_case' bad stderr '$f5_b5_err' under $sh_under_test" >&2; exit 1 ;;
    esac
    cmp -s "$TMP/state/user.conf" "$TMP/b5_orig.conf" || { echo "FAIL: Fix5 B-5 '$f5_b5_case' changed user.conf under $sh_under_test" >&2; exit 1; }
  done

  rm -f "$TMP/state/user.conf"
  for f5_b5_abs in "patch-conf debug=1" "set-conf 1 1 1" "reset-conf"; do
    set +e
    f5_b5_abs_err="$(ctrl_sh $f5_b5_abs 2>&1 >/dev/null)"
    f5_b5_abs_rc=$?
    set -e
    [ "$f5_b5_abs_rc" -eq 7 ] || { echo "FAIL: Fix5 B-5 absent '$f5_b5_abs' rc=$f5_b5_abs_rc under $sh_under_test" >&2; exit 1; }
    case "$f5_b5_abs_err" in
      "Settings were not changed: Failed: OMK sync failed"*) ;;
      *) echo "FAIL: Fix5 B-5 absent '$f5_b5_abs' bad stderr '$f5_b5_abs_err' under $sh_under_test" >&2; exit 1 ;;
    esac
    [ ! -e "$TMP/state/user.conf" ] || { echo "FAIL: Fix5 B-5 absent '$f5_b5_abs' created user.conf under $sh_under_test" >&2; exit 1; }
  done

  cp "$TMP/b5_orig.conf" "$TMP/state/user.conf"
  printf '# concurrent edit\nsync_omk=0\nspoof_vendor=0\ndebug=1\n' > "$TMP/hot_apply_concurrent_write"
  set +e
  ctrl_sh patch-conf debug=1 >/dev/null 2>&1
  f5_b5_conc_rc=$?
  set -e
  [ "$f5_b5_conc_rc" -eq 7 ] || { echo "FAIL: Fix5 B-5 concurrent rc=$f5_b5_conc_rc under $sh_under_test" >&2; exit 1; }
  cmp -s "$TMP/state/user.conf" "$TMP/hot_apply_concurrent_write" || { echo "FAIL: Fix5 B-5 rollback overwrote concurrent edit under $sh_under_test" >&2; exit 1; }

  rm -f "$TMP/fail_hot_apply" "$TMP/hot_apply_concurrent_write" "$TMP/b5_orig.conf" "$TMP/state/user.conf"
  [ -z "$(find "$TMP/state" -maxdepth 1 \( -name '.user.conf.prev.*' -o -name '.hotapply.*' \))" ] || { echo "FAIL: Fix5 B-5 leftover temp files under $sh_under_test" >&2; exit 1; }
  if command -v flock >/dev/null 2>&1; then
    (exec 9>"$TMP/state/.align.lock"; flock -n 9) || { echo "FAIL: Fix5 B-5 lock still held under $sh_under_test" >&2; exit 1; }
  fi

  # Fix5 B-6: snapshot ===KEYBOX=== emits live_rkp_mfr=
  cat > "$TMP/omk/keybox.xml" <<'EOF'
<AndroidAttestation><Keybox DeviceID="oem"><Key algorithm="ecdsa"><CertificateChain><Certificate format="pem">
-----BEGIN CERTIFICATE-----
MDgwMaADAgECAgEBMAAwADAAMAAwAKMdMBswGQYKKwYBBAHWeQIBHgQLBAmhA2ZHb29nbGUwAAMBAA==
-----END CERTIFICATE-----
</Certificate></CertificateChain></Key></Keybox></AndroidAttestation>
EOF
  cat > "$TMP/state/runtime.state" <<EOF
version=1
active=1
provider=omk
rkp_mfr=Xiaomi
keybox_path=$TMP/omk/keybox.xml
EOF
  f5_b6_diff="$(ctrl_sh snapshot | snap_section KEYBOX)"
  printf '%s\n' "$f5_b6_diff" | grep -qxF "rkp_status=mfr" || { echo "FAIL: Fix5 B-6 diff rkp_status under $sh_under_test" >&2; exit 1; }
  printf '%s\n' "$f5_b6_diff" | grep -qxF "live_rkp_mfr=Google" || { echo "FAIL: Fix5 B-6 diff live_rkp_mfr under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/runtime.state" <<EOF
version=1
active=0
provider=omk
rkp_mfr=
keybox_path=$TMP/omk/keybox.xml
EOF
  f5_b6_empty_mfr="$(ctrl_sh snapshot | snap_section KEYBOX)"
  printf '%s\n' "$f5_b6_empty_mfr" | grep -qxF "rkp_status=mfr" || { echo "FAIL: Fix5 B-6 empty rkp_mfr status under $sh_under_test" >&2; exit 1; }
  printf '%s\n' "$f5_b6_empty_mfr" | grep -qxF "live_rkp_mfr=Google" || { echo "FAIL: Fix5 B-6 empty rkp_mfr live_rkp_mfr under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/omk/keybox.xml" <<'EOF'
<AndroidAttestation><Keybox DeviceID="oem"><Key algorithm="ecdsa"><CertificateChain><Certificate format="pem">
-----BEGIN CERTIFICATE-----
MA4wDAIBAgIBATAMAKEDAgEE
-----END CERTIFICATE-----
</Certificate></CertificateChain></Key></Keybox></AndroidAttestation>
EOF
  f5_b6_nonrkp="$(ctrl_sh snapshot | snap_section KEYBOX)"
  printf '%s\n' "$f5_b6_nonrkp" | grep -qxF "rkp_status=non_rkp" || { echo "FAIL: Fix5 B-6 non_rkp status under $sh_under_test" >&2; exit 1; }
  printf '%s\n' "$f5_b6_nonrkp" | grep -qxF "live_rkp_mfr=" || { echo "FAIL: Fix5 B-6 non_rkp live_rkp_mfr under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/omk/keybox.xml" <<'EOF'
<AndroidAttestation><Keybox DeviceID="oem"><Key algorithm="ecdsa"><CertificateChain><Certificate format="pem">
-----BEGIN CERTIFICATE-----
MBIGCisGAQQB1nkCAR4EBKEBGCA=
-----END CERTIFICATE-----
</Certificate></CertificateChain></Key></Keybox></AndroidAttestation>
EOF
  f5_b6_unk="$(ctrl_sh snapshot | snap_section KEYBOX)"
  printf '%s\n' "$f5_b6_unk" | grep -qxF "rkp_status=unknown" || { echo "FAIL: Fix5 B-6 unknown status under $sh_under_test" >&2; exit 1; }
  printf '%s\n' "$f5_b6_unk" | grep -qxF "live_rkp_mfr=" || { echo "FAIL: Fix5 B-6 unknown live_rkp_mfr under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/state/runtime.state" <<EOF
version=1
active=1
provider=omk
rkp_mfr=Google
keybox_path=
EOF
  f5_b6_missing="$(ctrl_sh snapshot | snap_section KEYBOX)"
  printf '%s\n' "$f5_b6_missing" | grep -qxF "live_rkp_mfr=" || { echo "FAIL: Fix5 B-6 missing keybox live_rkp_mfr under $sh_under_test" >&2; exit 1; }

  cat > "$TMP/omk/keybox.xml" <<'EOF'
<AndroidAttestation><Keybox DeviceID="oem"><Key algorithm="ecdsa"><CertificateChain><Certificate format="pem">
-----BEGIN CERTIFICATE-----
MDgwMaADAgECAgEBMAAwADAAMAAwAKMdMBswGQYKKwYBBAHWeQIBHgQLBAmhA2ZHb29nbGUwAAMBAA==
-----END CERTIFICATE-----
</Certificate></CertificateChain></Key></Keybox></AndroidAttestation>
EOF
  rm -f "$TMP/omk/keybox_strongbox.xml" "$TMP/state/keybox_strongbox.xml.bak"
done

# --- rkpvb-sync: push user_green.list whitelist to /proc/rkpvb/targets ---
# uids come from the owner of each app's private data dir. Mock `stat -c %u`
# with a pkg->uid map; pass every other stat invocation through to the real one.
cat > "$TMP/bin/stat" <<STATEOF
#!$SH_BIN
if [ "\$1" = "-c" ] && [ "\$2" = "%u" ]; then
  _pkg=\${3##*/}
  if [ -f "$TMP/rkpvb_uidmap" ]; then
    while IFS=' ' read -r _p _u; do
      [ "\$_p" = "\$_pkg" ] && { echo "\$_u"; exit 0; }
    done < "$TMP/rkpvb_uidmap"
  fi
  exit 1
fi
for _s in /usr/bin/stat /bin/stat /system/bin/stat; do
  [ -x "\$_s" ] && exec "\$_s" "\$@"
done
exit 1
STATEOF
chmod +x "$TMP/bin/stat"

cat > "$TMP/rkpvb_uidmap" <<'MAP'
com.eltavine.duckdetector 10101
com.byxiaorun.detector 10102
com.example.userfull 10201
com.example.userstealth 10202
com.example.notarget 10300
MAP

printf 'com.eltavine.duckdetector\n' > "$TMP/state/user_green.list"
printf 'com.example.userfull\n' > "$TMP/state/user_full.list"
printf 'com.example.userstealth\n' > "$TMP/state/user_stealth.list"
: > "$TMP/rkpvb_targets"
: > "$TMP/rkpvb_enable"

PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/rkpvb_pkgs_absent" \
  RKP_RKPVB_TARGETS="$TMP/rkpvb_targets" RKP_RKPVB_ENABLE="$TMP/rkpvb_enable" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-sync

grep -qxF "10101 com.eltavine.duckdetector" "$TMP/rkpvb_targets" || { echo "FAIL: rkpvb missing Duck" >&2; exit 1; }
if grep -qF "com.byxiaorun.detector" "$TMP/rkpvb_targets"; then echo "FAIL: rkpvb included preset detector" >&2; exit 1; fi
if grep -qF "com.example.userfull" "$TMP/rkpvb_targets"; then echo "FAIL: rkpvb included full-scoped app" >&2; exit 1; fi
if grep -qF "com.example.userstealth" "$TMP/rkpvb_targets"; then echo "FAIL: rkpvb included stealth-scoped app" >&2; exit 1; fi
if grep -qF "com.example.notarget" "$TMP/rkpvb_targets"; then echo "FAIL: rkpvb included a non-target app" >&2; exit 1; fi
grep -qxF "1" "$TMP/rkpvb_enable" || { echo "FAIL: rkpvb enable not set" >&2; exit 1; }

# green-set adds/removes packages from user_green.list and re-syncs
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/rkpvb_pkgs_absent" \
  RKP_RKPVB_TARGETS="$TMP/rkpvb_targets" RKP_RKPVB_ENABLE="$TMP/rkpvb_enable" \
  sh "$TMP/mod/webui_ctrl.sh" green-set com.example.userfull 1 >/dev/null
grep -qxF "com.example.userfull" "$TMP/state/user_green.list" || { echo "FAIL: green-set 1 did not add" >&2; exit 1; }
grep -qxF "10201 com.example.userfull" "$TMP/rkpvb_targets" || { echo "FAIL: green-set 1 did not sync" >&2; exit 1; }
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/rkpvb_pkgs_absent" \
  RKP_RKPVB_TARGETS="$TMP/rkpvb_targets" RKP_RKPVB_ENABLE="$TMP/rkpvb_enable" \
  sh "$TMP/mod/webui_ctrl.sh" green-set com.example.userfull 0 >/dev/null
if grep -qF "com.example.userfull" "$TMP/state/user_green.list"; then echo "FAIL: green-set 0 did not remove" >&2; exit 1; fi
if grep -qF "com.example.userfull" "$TMP/rkpvb_targets"; then echo "FAIL: green-set 0 did not sync" >&2; exit 1; fi

# packages.list resolution (DE storage, available before FBE unlock even when stat fails)
cat > "$TMP/rkpvb_pkgs.list" <<'PKGS'
com.example.notarget 10300 0 /data/user/0/com.example.notarget default:targetSdkVersion=35 none 0 1 1 @system
com.eltavine.duckdetector 10439 0 /data/user/0/com.eltavine.duckdetector default:targetSdkVersion=37 3003 0 1197 1 com.google.android.packageinstaller
com.example.userfull 10501 0 /data/user/0/com.example.userfull default:targetSdkVersion=35 3003 0 1 1 com.android.vending
PKGS
mv "$TMP/rkpvb_uidmap" "$TMP/rkpvb_uidmap.bak"
: > "$TMP/rkpvb_uidmap"
: > "$TMP/rkpvb_targets"
: > "$TMP/rkpvb_enable"
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/rkpvb_pkgs.list" \
  RKP_RKPVB_TARGETS="$TMP/rkpvb_targets" RKP_RKPVB_ENABLE="$TMP/rkpvb_enable" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-sync
grep -qxF "10439 com.eltavine.duckdetector" "$TMP/rkpvb_targets" || { echo "FAIL: rkpvb packages.list missing Duck" >&2; exit 1; }
if grep -qF "com.example.userfull" "$TMP/rkpvb_targets"; then echo "FAIL: rkpvb packages.list included non-whitelisted userfull" >&2; exit 1; fi
if grep -qF "com.example.notarget" "$TMP/rkpvb_targets"; then echo "FAIL: rkpvb packages.list included non-target" >&2; exit 1; fi
grep -qxF "1" "$TMP/rkpvb_enable" || { echo "FAIL: rkpvb packages.list enable not set" >&2; exit 1; }
rm -f "$TMP/rkpvb_pkgs.list"
mv "$TMP/rkpvb_uidmap.bak" "$TMP/rkpvb_uidmap"

# DE data dir fallback (/data/user_de/0) when packages.list is absent and CE (/data/data) is locked
cat > "$TMP/bin/stat" <<DESTATEOF
#!$SH_BIN
if [ "\$1" = "-c" ] && [ "\$2" = "%u" ]; then
  case "\$3" in
    */de_only/com.eltavine.duckdetector) echo "10666"; exit 0 ;;
    *) exit 1 ;;
  esac
fi
for _s in /usr/bin/stat /bin/stat /system/bin/stat; do
  [ -x "\$_s" ] && exec "\$_s" "\$@"
done
exit 1
DESTATEOF
chmod +x "$TMP/bin/stat"
: > "$TMP/rkpvb_targets"
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/rkpvb_pkgs_absent" \
  RKP_RKPVB_DE_ROOT="$TMP/de_only" RKP_RKPVB_DATA_ROOT="$TMP/ce_locked" \
  RKP_RKPVB_TARGETS="$TMP/rkpvb_targets" RKP_RKPVB_ENABLE="$TMP/rkpvb_enable" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-sync
grep -qxF "10666 com.eltavine.duckdetector" "$TMP/rkpvb_targets" || { echo "FAIL: rkpvb DE root fallback failed" >&2; exit 1; }

# restore stat mock for remaining tests
cat > "$TMP/bin/stat" <<STATEOF
#!$SH_BIN
if [ "\$1" = "-c" ] && [ "\$2" = "%u" ]; then
  _pkg=\${3##*/}
  if [ -f "$TMP/rkpvb_uidmap" ]; then
    while IFS=' ' read -r _p _u; do
      [ "\$_p" = "\$_pkg" ] && { echo "\$_u"; exit 0; }
    done < "$TMP/rkpvb_uidmap"
  fi
  exit 1
fi
for _s in /usr/bin/stat /bin/stat /system/bin/stat; do
  [ -x "\$_s" ] && exec "\$_s" "\$@"
done
exit 1
STATEOF
chmod +x "$TMP/bin/stat"

# feature absent (node missing) -> no-op success, must not create the node
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/rkpvb_pkgs_absent" \
  RKP_RKPVB_TARGETS="$TMP/rkpvb_absent" RKP_RKPVB_ENABLE="$TMP/rkpvb_enable_absent" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-sync || { echo "FAIL: rkpvb-sync not a no-op when node absent" >&2; exit 1; }
if [ -e "$TMP/rkpvb_absent" ]; then echo "FAIL: rkpvb-sync created an absent node" >&2; exit 1; fi

snap_sup=$(PATH="$TMP/bin:$PATH" RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_TARGETS="$TMP/rkpvb_targets" RKP_RKPVB_ENABLE="$TMP/rkpvb_enable" \
  sh "$TMP/mod/webui_ctrl.sh" snapshot)
printf '%s\n' "$snap_sup" | grep -qxF "rkpvb_supported=1" || { echo "FAIL: snapshot rkpvb_supported=1 missing" >&2; exit 1; }
snap_unsup=$(PATH="$TMP/bin:$PATH" RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_TARGETS="$TMP/rkpvb_absent2" RKP_RKPVB_ENABLE="$TMP/rkpvb_enable" \
  sh "$TMP/mod/webui_ctrl.sh" snapshot)
printf '%s\n' "$snap_unsup" | grep -qxF "rkpvb_supported=0" || { echo "FAIL: snapshot rkpvb_supported=0 missing" >&2; exit 1; }
echo "PASS: rkpvb-sync"

# toggle off (green_vbstate=0) must disable the kernel feature: enable=0, targets cleared
printf '# RKP Scope user configuration\nsync_omk=1\nspoof_vendor=0\ndebug=0\ngreen_vbstate=0\n' > "$TMP/state/user.conf"
printf 'stale 10101\n' > "$TMP/rkpvb_targets"
printf '1\n' > "$TMP/rkpvb_enable"
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/rkpvb_pkgs_absent" \
  RKP_RKPVB_TARGETS="$TMP/rkpvb_targets" RKP_RKPVB_ENABLE="$TMP/rkpvb_enable" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-sync
grep -qxF "0" "$TMP/rkpvb_enable" || { echo "FAIL: rkpvb toggle-off did not disable" >&2; exit 1; }
if grep -qF "10101" "$TMP/rkpvb_targets"; then echo "FAIL: rkpvb toggle-off left stale targets" >&2; exit 1; fi
rm -f "$TMP/state/user.conf"
echo "PASS: rkpvb-toggle-off"

# scoped apps listed but none resolve to a uid must keep the previous list untouched
: > "$TMP/rkpvb_uidmap"
printf 'com.example.userfull\n' > "$TMP/state/user_full.list"
: > "$TMP/state/user_stealth.list"
printf '10101 com.eltavine.duckdetector\n' > "$TMP/rkpvb_targets"
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/rkpvb_pkgs_absent" \
  RKP_RKPVB_TARGETS="$TMP/rkpvb_targets" RKP_RKPVB_ENABLE="$TMP/rkpvb_enable" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-sync
grep -qxF "10101 com.eltavine.duckdetector" "$TMP/rkpvb_targets" || { echo "FAIL: rkpvb unresolved sync clobbered targets" >&2; exit 1; }

# over the kernel limit: capped at 32 entries, whitelist order preserved
printf 'com.eltavine.duckdetector 10101\n' > "$TMP/rkpvb_uidmap"
printf 'com.eltavine.duckdetector\n' > "$TMP/state/user_green.list"
: > "$TMP/state/user_full.list"
i=1
while [ "$i" -le 40 ]; do
  printf 'com.example.cap%02d\n' "$i" >> "$TMP/state/user_green.list"
  printf 'com.example.cap%02d %d\n' "$i" "$((11000 + i))" >> "$TMP/rkpvb_uidmap"
  i=$((i + 1))
done
: > "$TMP/state/user_stealth.list"
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/rkpvb_pkgs_absent" \
  RKP_RKPVB_TARGETS="$TMP/rkpvb_targets" RKP_RKPVB_ENABLE="$TMP/rkpvb_enable" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-sync
[ "$(wc -l < "$TMP/rkpvb_targets")" -eq 32 ] || { echo "FAIL: rkpvb cap expected 32 lines" >&2; exit 1; }
[ "$(head -n 1 "$TMP/rkpvb_targets")" = "10101 com.eltavine.duckdetector" ] || { echo "FAIL: rkpvb whitelist order not preserved" >&2; exit 1; }
rm -f "$TMP/state/user_green.list" "$TMP/state/user_full.list" "$TMP/state/user_stealth.list" "$TMP/rkpvb_uidmap"
echo "PASS: rkpvb-limits"

# --- rkpvb-diag read-only diagnostics ---
mkdir -p "$TMP/diag_proc" "$TMP/diag_sys_absent"
printf 'CONFIG_RKPVB=y\n' | gzip -c > "$TMP/diag_cfg_y.gz"
printf 'CONFIG_RKPVB=m\n' | gzip -c > "$TMP/diag_cfg_m.gz"
printf '# CONFIG_RKPVB is not set\n' | gzip -c > "$TMP/diag_cfg_n.gz"
printf 'ext4 12345 1 - Live 0x0\n' > "$TMP/diag_mods_none"
printf 'rkpvb 16384 0 - Live 0x0\n' > "$TMP/diag_mods_loaded"
printf 'boot-id-1234\n' > "$TMP/diag_boot_id"
cat > "$TMP/diag_proc/status" <<'EOF'
enabled 1
targets 5
va 0x0
armed 0
patched 2
deferred 1
miss_argv 0
miss_peek 0
miss_poke 0
miss_arm 0
brps 6
EOF
printf '10101 com.eltavine.duckdetector\n' > "$TMP/diag_proc/targets"
printf '1\n' > "$TMP/diag_proc/enable"
printf 'sync_omk=1\ngreen_vbstate=1\n' > "$TMP/state/user.conf"
before_conf="$(cat "$TMP/state/user.conf")"
before_targets="$(cat "$TMP/diag_proc/targets")"
before_enable="$(cat "$TMP/diag_proc/enable")"

# 1) Built-in + readable interface + read-only invariant
diag_out=$(PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PROC_DIR="$TMP/diag_proc" \
  RKP_RKPVB_STATUS="$TMP/diag_proc/status" \
  RKP_RKPVB_TARGETS="$TMP/diag_proc/targets" \
  RKP_RKPVB_CONFIG_GZ="$TMP/diag_cfg_y.gz" \
  RKP_RKPVB_MODULES="$TMP/diag_mods_none" \
  RKP_RKPVB_SYS_MODULE="$TMP/diag_sys_absent" \
  RKP_RKPVB_BOOT_ID="$TMP/diag_boot_id" \
  RKP_RKPVB_UNAME_R="6.12.92-test" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-diag)
printf '%s\n' "$diag_out" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["schema_version"] == 1
assert d["kernel_release"] == "6.12.92-test"
assert d["source"] == "builtin", d
assert d["interface"] == "available", d
assert d["writable"] is True, d
assert d["device_boot_state"] is None, d
assert d["counters"]["enabled"] == 1 and d["counters"]["targets"] == 5 and d["counters"]["patched"] == 2, d
'
[ "$(cat "$TMP/state/user.conf")" = "$before_conf" ] || { echo "FAIL: rkpvb-diag mutated user.conf" >&2; exit 1; }
[ "$(cat "$TMP/diag_proc/targets")" = "$before_targets" ] || { echo "FAIL: rkpvb-diag mutated targets" >&2; exit 1; }
[ "$(cat "$TMP/diag_proc/enable")" = "$before_enable" ] || { echo "FAIL: rkpvb-diag mutated enable" >&2; exit 1; }

# 2) Built-in + denied interface (0000 mode)
printf 'enabled 1\ntargets 0\n' > "$TMP/diag_proc/status_denied"
chmod 0000 "$TMP/diag_proc/status_denied"
diag_denied=$(PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PROC_DIR="$TMP/diag_proc" \
  RKP_RKPVB_STATUS="$TMP/diag_proc/status_denied" \
  RKP_RKPVB_TARGETS="$TMP/diag_proc/targets" \
  RKP_RKPVB_CONFIG_GZ="$TMP/diag_cfg_y.gz" \
  RKP_RKPVB_MODULES="$TMP/diag_mods_none" \
  RKP_RKPVB_SYS_MODULE="$TMP/diag_sys_absent" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-diag)
chmod 0644 "$TMP/diag_proc/status_denied"
printf '%s\n' "$diag_denied" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["source"] == "builtin", d
assert d["interface"] == "denied", d
'

# 3) LKM loaded + invalid format
printf 'garbage line\n' > "$TMP/diag_proc/status_invalid"
diag_inv=$(PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PROC_DIR="$TMP/diag_proc" \
  RKP_RKPVB_STATUS="$TMP/diag_proc/status_invalid" \
  RKP_RKPVB_TARGETS="$TMP/diag_proc/targets" \
  RKP_RKPVB_CONFIG_GZ="$TMP/diag_cfg_m.gz" \
  RKP_RKPVB_MODULES="$TMP/diag_mods_loaded" \
  RKP_RKPVB_SYS_MODULE="$TMP/diag_sys_absent" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-diag)
printf '%s\n' "$diag_inv" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["source"] == "lkm_loaded", d
assert d["interface"] == "invalid", d
'

# 4) Interface readable, config/modules unreadable -> source unknown, interface available
diag_unk=$(PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PROC_DIR="$TMP/diag_proc" \
  RKP_RKPVB_STATUS="$TMP/diag_proc/status" \
  RKP_RKPVB_TARGETS="$TMP/diag_proc/targets" \
  RKP_RKPVB_CONFIG_GZ="$TMP/diag_cfg_absent.gz" \
  RKP_RKPVB_MODULES="$TMP/diag_mods_absent" \
  RKP_RKPVB_SYS_MODULE="$TMP/diag_sys_absent" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-diag)
printf '%s\n' "$diag_unk" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["source"] == "unknown", d
assert d["interface"] == "available", d
assert d["reason"] == "source_unverified", d
'

# 4b) Interface readable, /proc/modules readable without rkpvb, config missing -> builtin
diag_bi_iface=$(PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PROC_DIR="$TMP/diag_proc" \
  RKP_RKPVB_STATUS="$TMP/diag_proc/status" \
  RKP_RKPVB_TARGETS="$TMP/diag_proc/targets" \
  RKP_RKPVB_CONFIG_GZ="$TMP/diag_cfg_absent.gz" \
  RKP_RKPVB_MODULES="$TMP/diag_mods_none" \
  RKP_RKPVB_SYS_MODULE="$TMP/diag_sys_absent" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-diag)
printf '%s\n' "$diag_bi_iface" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["source"] == "builtin", d
assert d["interface"] == "available", d
assert d["reason"] == "builtin_interface_only", d
'

# 5) Conflict: config=y AND lkm loaded -> source unknown + source_conflict
diag_conf=$(PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PROC_DIR="$TMP/diag_proc" \
  RKP_RKPVB_STATUS="$TMP/diag_proc/status" \
  RKP_RKPVB_TARGETS="$TMP/diag_proc/targets" \
  RKP_RKPVB_CONFIG_GZ="$TMP/diag_cfg_y.gz" \
  RKP_RKPVB_MODULES="$TMP/diag_mods_loaded" \
  RKP_RKPVB_SYS_MODULE="$TMP/diag_sys_absent" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-diag)
printf '%s\n' "$diag_conf" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["source"] == "unknown", d
assert d["reason"] == "source_conflict", d
'

# 6) Explicit unsupported: config=n + not in /proc/modules + missing interface
diag_unsup=$(PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PROC_DIR="$TMP/diag_proc_absent" \
  RKP_RKPVB_STATUS="$TMP/diag_proc_absent/status" \
  RKP_RKPVB_TARGETS="$TMP/diag_proc_absent/targets" \
  RKP_RKPVB_CONFIG_GZ="$TMP/diag_cfg_n.gz" \
  RKP_RKPVB_MODULES="$TMP/diag_mods_none" \
  RKP_RKPVB_SYS_MODULE="$TMP/diag_sys_absent" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-diag)
printf '%s\n' "$diag_unsup" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["source"] == "unsupported", d
assert d["interface"] == "missing", d
'

# 7) Missing interface alone without config proof must NOT report unsupported
diag_miss=$(PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PROC_DIR="$TMP/diag_proc_absent" \
  RKP_RKPVB_STATUS="$TMP/diag_proc_absent/status" \
  RKP_RKPVB_TARGETS="$TMP/diag_proc_absent/targets" \
  RKP_RKPVB_CONFIG_GZ="$TMP/diag_cfg_absent.gz" \
  RKP_RKPVB_MODULES="$TMP/diag_mods_none" \
  RKP_RKPVB_SYS_MODULE="$TMP/diag_sys_absent" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-diag)
printf '%s\n' "$diag_miss" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["source"] == "unknown", d
assert d["interface"] == "missing", d
'
rm -f "$TMP/state/user.conf"
echo "PASS: rkpvb-diag"

# --- rkpvb-load-lkm and lkm_available ---
mkdir -p "$TMP/lkm_dir" "$TMP/lkm_proc"
: > "$TMP/lkm_dir/rkpvb-android16-6.12.ko"
# Disk .ko alone must NOT report source=lkm_loaded, only lkm_available=true
diag_lkm_disk=$(PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PROC_DIR="$TMP/diag_proc_absent" \
  RKP_RKPVB_STATUS="$TMP/diag_proc_absent/status" \
  RKP_RKPVB_TARGETS="$TMP/diag_proc_absent/targets" \
  RKP_RKPVB_CONFIG_GZ="$TMP/diag_cfg_n.gz" \
  RKP_RKPVB_MODULES="$TMP/diag_mods_none" \
  RKP_RKPVB_SYS_MODULE="$TMP/diag_sys_absent" \
  RKP_RKPVB_LKM_DIR="$TMP/lkm_dir" \
  RKP_RKPVB_UNAME_R="6.12.92-android16-6-g1234" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-diag)
printf '%s\n' "$diag_lkm_disk" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["source"] == "unsupported", d
assert d["kmi"] == "android16-6.12", d
assert d["lkm_available"] is True, d
'
# Mock insmod creating /proc/rkpvb/status and verify rkpvb-load-lkm succeeds
cat > "$TMP/bin/mock_insmod" <<EOF
#!$SH_BIN
[ -f "\$1" ] || exit 1
printf 'enabled 1\ntargets 0\n' > "$TMP/lkm_proc/status"
printf '%s\n' "\$1" > "$TMP/lkm_loaded_ko"
exit 0
EOF
chmod +x "$TMP/bin/mock_insmod"
load_out=$(PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PROC_DIR="$TMP/lkm_proc" \
  RKP_RKPVB_STATUS="$TMP/lkm_proc/status" \
  RKP_RKPVB_TARGETS="$TMP/lkm_proc/targets" \
  RKP_RKPVB_ENABLE="$TMP/lkm_proc/enable" \
  RKP_RKPVB_LKM_DIR="$TMP/lkm_dir" \
  RKP_RKPVB_INSMOD="$TMP/bin/mock_insmod" \
  RKP_RKPVB_UNAME_R="6.12.92-android16-6-g1234" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-load-lkm)
[ "$load_out" = "loaded rkpvb-android16-6.12.ko" ] || { echo "FAIL: unexpected rkpvb-load-lkm output: $load_out" >&2; exit 1; }
[ "$(cat "$TMP/lkm_loaded_ko")" = "$TMP/lkm_dir/rkpvb-android16-6.12.ko" ] || { echo "FAIL: wrong ko loaded" >&2; exit 1; }
[ -f "$TMP/state/rkpvb_lkm_autoload" ] || { echo "FAIL: rkpvb-load-lkm did not enable autoload" >&2; exit 1; }

# rkpvb-unload-lkm: disables autoload, sets enable=0, clears targets, returns disabled_until_reboot when rmmod fails
printf '1\n' > "$TMP/lkm_proc/enable"
printf '10101 com.eltavine.duckdetector\n' > "$TMP/lkm_proc/targets"
cat > "$TMP/bin/mock_rmmod_fail" <<EOF
#!$SH_BIN
exit 1
EOF
chmod +x "$TMP/bin/mock_rmmod_fail"
unload_out=$(PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PROC_DIR="$TMP/lkm_proc" \
  RKP_RKPVB_STATUS="$TMP/lkm_proc/status" \
  RKP_RKPVB_TARGETS="$TMP/lkm_proc/targets" \
  RKP_RKPVB_ENABLE="$TMP/lkm_proc/enable" \
  RKP_RKPVB_MODULES="$TMP/diag_mods_loaded" \
  RKP_RKPVB_SYS_MODULE="$TMP/diag_sys_absent" \
  RKP_RKPVB_RMMOD="$TMP/bin/mock_rmmod_fail" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-unload-lkm)
[ "$unload_out" = "disabled_until_reboot" ] || { echo "FAIL: unexpected unload output: $unload_out" >&2; exit 1; }
[ ! -f "$TMP/state/rkpvb_lkm_autoload" ] || { echo "FAIL: unload left autoload flag" >&2; exit 1; }
grep -qxF "0" "$TMP/lkm_proc/enable" || { echo "FAIL: unload did not set enable=0" >&2; exit 1; }

# rkpvb-boot safe mode: stale boot_id in .rkpvb_lkm_booting triggers safe_mode and skips loading
printf '1\n' > "$TMP/state/rkpvb_lkm_autoload"
printf 'old-boot-id\n' > "$TMP/state/.rkpvb_lkm_booting"
printf 'new-boot-id\n' > "$TMP/diag_boot_id"
rm -f "$TMP/lkm_proc/status" "$TMP/lkm_loaded_ko"
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_PROC_DIR="$TMP/lkm_proc" \
  RKP_RKPVB_STATUS="$TMP/lkm_proc/status" \
  RKP_RKPVB_TARGETS="$TMP/lkm_proc/targets" \
  RKP_RKPVB_ENABLE="$TMP/lkm_proc/enable" \
  RKP_RKPVB_LKM_DIR="$TMP/lkm_dir" \
  RKP_RKPVB_INSMOD="$TMP/bin/mock_insmod" \
  RKP_RKPVB_BOOT_ID="$TMP/diag_boot_id" \
  RKP_RKPVB_UNAME_R="6.12.92-android16-6-g1234" \
  sh "$TMP/mod/webui_ctrl.sh" rkpvb-boot
[ -f "$TMP/state/rkpvb_lkm_safe" ] || { echo "FAIL: rkpvb-boot did not enter safe mode" >&2; exit 1; }
[ ! -f "$TMP/lkm_loaded_ko" ] || { echo "FAIL: rkpvb-boot loaded LKM in safe mode" >&2; exit 1; }
rm -f "$TMP/state/rkpvb_lkm_safe" "$TMP/state/rkpvb_lkm_autoload" "$TMP/state/.rkpvb_lkm_booting"
echo "PASS: rkpvb-load-lkm"

# Per-app Green RKP mode (octet / der / 0) and mixed rkpvb-sync output
rm -f "$TMP/state/user_green.list"
cat > "$TMP/green_mode_pkgs.list" <<'EOF'
com.eltavine.duckdetector 10439 0 /data/user/0/com.eltavine.duckdetector default:targetSdkVersion=35 none 0 1
com.chunqiunativecheck 10566 0 /data/user/0/com.chunqiunativecheck default:targetSdkVersion=35 none 0 1
EOF
: > "$TMP/lkm_proc/targets"
printf '1\n' > "$TMP/lkm_proc/enable"
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_TARGETS="$TMP/lkm_proc/targets" \
  RKP_RKPVB_ENABLE="$TMP/lkm_proc/enable" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/green_mode_pkgs.list" \
  sh "$TMP/mod/webui_ctrl.sh" green-set com.eltavine.duckdetector octet >/dev/null
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_TARGETS="$TMP/lkm_proc/targets" \
  RKP_RKPVB_ENABLE="$TMP/lkm_proc/enable" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/green_mode_pkgs.list" \
  sh "$TMP/mod/webui_ctrl.sh" green-set com.chunqiunativecheck der >/dev/null
grep -qxF "com.eltavine.duckdetector" "$TMP/state/user_green.list" || { echo "FAIL: green-set octet missing" >&2; exit 1; }
grep -qxF "com.chunqiunativecheck der" "$TMP/state/user_green.list" || { echo "FAIL: green-set der missing" >&2; exit 1; }
grep -qxF "10439 com.eltavine.duckdetector" "$TMP/lkm_proc/targets" || { echo "FAIL: rkpvb-sync missing octet target" >&2; exit 1; }
grep -qxF "10566 com.chunqiunativecheck der" "$TMP/lkm_proc/targets" || { echo "FAIL: rkpvb-sync missing der target" >&2; exit 1; }
# Switching der -> octet replaces in place without duplicates
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_TARGETS="$TMP/lkm_proc/targets" \
  RKP_RKPVB_ENABLE="$TMP/lkm_proc/enable" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/green_mode_pkgs.list" \
  sh "$TMP/mod/webui_ctrl.sh" green-set com.chunqiunativecheck octet >/dev/null
[ "$(grep -c 'com.chunqiunativecheck' "$TMP/state/user_green.list")" -eq 1 ] || { echo "FAIL: duplicate chunqiu entry" >&2; exit 1; }
grep -qxF "com.chunqiunativecheck" "$TMP/state/user_green.list" || { echo "FAIL: chunqiu not switched to octet" >&2; exit 1; }
grep -qxF "10566 com.chunqiunativecheck" "$TMP/lkm_proc/targets" || { echo "FAIL: rkpvb-sync did not clear der suffix" >&2; exit 1; }
# Switching back to der and removing with 0
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_TARGETS="$TMP/lkm_proc/targets" \
  RKP_RKPVB_ENABLE="$TMP/lkm_proc/enable" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/green_mode_pkgs.list" \
  sh "$TMP/mod/webui_ctrl.sh" green-set com.chunqiunativecheck der >/dev/null
snap_green="$(ctrl snapshot | snap_section GREEN)"
printf '%s\n' "$snap_green" | grep -qxF "com.chunqiunativecheck der" || { echo "FAIL: snapshot GREEN missing der" >&2; exit 1; }
PATH="$TMP/bin:$PATH" \
  RKP_MODDIR="$TMP/mod" RKP_STATE_DIR="$TMP/state" \
  RKP_RKPVB_TARGETS="$TMP/lkm_proc/targets" \
  RKP_RKPVB_ENABLE="$TMP/lkm_proc/enable" \
  RKP_RKPVB_PACKAGES_LIST="$TMP/green_mode_pkgs.list" \
  sh "$TMP/mod/webui_ctrl.sh" green-set com.chunqiunativecheck 0 >/dev/null
! grep -q 'com.chunqiunativecheck' "$TMP/state/user_green.list" || { echo "FAIL: green-set 0 did not remove der entry" >&2; exit 1; }
echo "PASS: per-app green modes"

# Without rkpctl, lists must not look empty and keyboxes must not be judged
for broken_cmd in snapshot list-pkgs sb-generate sb-remove sb-restore; do
  rc=0
  err="$(RKP_RKPCTL="$TMP/none/rkpctl" ctrl "$broken_cmd" 2>&1)" || rc=$?
  [ "$rc" -eq 1 ] && [ "$err" = "could not run $TMP/none/rkpctl" ] || { echo "FAIL: $broken_cmd without rkpctl: rc=$rc $err" >&2; exit 1; }
done

echo "PASS: webui_ctrl_test"
