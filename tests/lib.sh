# Shared by the shell suites: a scratch directory plus commands on PATH that
# can fail or stop at a chosen point.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
. "$ROOT/tests/rkpctl_env.sh"
mkdir -p "$TMP/bin"
export T="$TMP" REAL_PATH="$PATH"
SH_BIN="$(command -v sh)"

SHELLS=("$SH_BIN" "$(command -v bash)")
[ ! -x /system/bin/sh ] || SHELLS+=(/system/bin/sh)

fail() { echo "FAIL: $*" >&2; exit 1; }
has() { grep -qxF -e "$2" "$1" || fail "$3: no line '$2' in ${1##*/}"; }
same() { [ "$2" = "$3" ] || fail "$1: got '$2', expected '$3'"; }

# run <command>...: keeps going on failure, sets rc and out (stdout and stderr)
run() { rc=0; out="$("$@" 2>&1)" || rc=$?; }

# fake <name>: installs stdin as a command
fake() { { printf '#!%s\n' "$SH_BIN"; cat; } > "$TMP/bin/$1"; chmod +x "$TMP/bin/$1"; }

# gate <tool> <argument>: applies fail_at and pause_at
cat > "$TMP/gate.sh" <<'GATE'
gate() {
  [ ! -f "$T/broken" ] || return 1
  while read -r g_tool g_pat; do
    [ "$g_tool" = "$1" ] || continue
    case "$2" in $g_pat)
      [ ! -f "$T/sticky" ] || : > "$T/broken"
      return 1 ;;
    esac
  done < "$T/fail"
  read -r g_tool g_pat < "$T/pause" || return 0
  [ "$g_tool" = "$1" ] || return 0
  case "$2" in $g_pat) ;; *) return 0 ;; esac
  : > "$T/pause"
  : > "$T/paused"
  g_i=0
  while [ ! -f "$T/release" ] && [ "$g_i" -lt 600 ]; do
    sleep 0.1
    g_i=$((g_i + 1))
  done
  [ -f "$T/release" ]
}
GATE
fail_at() { printf '%s %s\n' "$1" "$2" >> "$TMP/fail"; }
pause_at() { printf '%s %s\n' "$1" "$2" > "$TMP/pause"; }
clear_faults() { rm -f "$TMP"/{broken,sticky,paused,release}; : > "$TMP/fail"; : > "$TMP/pause"; }
clear_faults

for tool in mv cp; do
  fake "$tool" <<EOF
. "\$T/gate.sh"
for last; do :; done
if ! gate $tool "\$last"; then
  [ $tool != cp ] || echo partial > "\$last"
  exit 1
fi
PATH="\$REAL_PATH"
exec $tool "\$@"
EOF
done

# term_at <tool> <pattern> <function>...: sends TERM while the tool is running.
# The function starts its script with $RUN, so that the script gets the signal.
term_at() {
  pause_at "$1" "$2"
  RUN=exec "${@:3}" > "$TMP/term.out" 2>&1 &
  term_pid=$!
  for _ in {1..100}; do [ -f "$TMP/paused" ] && break; sleep 0.1; done
  [ -f "$TMP/paused" ] || fail "never reached $1 $2"
  kill -TERM "$term_pid"
  : > "$TMP/release"
  rc=0
  wait "$term_pid" || rc=$?
  clear_faults
}
