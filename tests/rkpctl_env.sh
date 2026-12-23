# Builds the Rust parsers for the host: rkpctl for the shell scripts under test
# and the policy library for the native tests.
if [ -z "${RKP_RKPCTL:-}" ] || [ -z "${RKP_POLICY_LIB:-}" ]; then
  cargo build --quiet --release --locked --manifest-path "$ROOT/rust/Cargo.toml" \
    --target-dir "$ROOT/build/rust" -p rkpctl -p rkp-companion
  export RKP_RKPCTL="$ROOT/build/rust/release/rkpctl"
  export RKP_POLICY_LIB="$ROOT/build/rust/release/librkp_companion.a"
fi
