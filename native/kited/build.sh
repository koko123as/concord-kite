#!/bin/sh
# Build kited-ebpf: eBPF object (nightly + bpf-linker) then the static aarch64 musl binary.
# Needs: rustup with stable + nightly(rust-src), target aarch64-unknown-linux-musl, bpf-linker.
# Output: target/aarch64-unknown-linux-musl/release/kited-ebpf
set -eu
cd "$(dirname "$0")"
TARGET=${TARGET:-aarch64-unknown-linux-musl}
BPF_TARGET_DIR=${BPF_TARGET_DIR:-$PWD/ebpf/target}
# aya-ebpf picks helper/register bindings for the *device* arch
export AYA_BPF_TARGET_ARCH=aarch64
(cd ebpf && CARGO_TARGET_DIR="$BPF_TARGET_DIR" \
  cargo +nightly build --release -Z build-std=core --target bpfel-unknown-none)
export KITED_BPF_OBJ="$BPF_TARGET_DIR/bpfel-unknown-none/release/kited-progs"
llvm-objdump -h "$KITED_BPF_OBJ" >/dev/null 2>&1 || true
cargo +stable build --release --target "$TARGET"
ls -l "${CARGO_TARGET_DIR:-target}/$TARGET/release/kited-ebpf"
