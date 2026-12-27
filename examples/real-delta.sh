#!/usr/bin/env sh
# Run only from a trusted source tree. Uses cached dependencies; no network.
set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
target=x86_64-unknown-linux-gnu
toolchain="$(rustc --version)"
(cd "$root" && cargo build --release --offline --locked && cargo metadata --format-version 1 --offline --locked --filter-platform "$target" > "$tmp/base-meta.json")
bin="$root/target/release/cargo-buildpass"
mkdir "$tmp/variant"
cp "$root/Cargo.toml" "$root/Cargo.lock" "$tmp/variant/"
cp -r "$root/src" "$tmp/variant/"
# A real resolution change: enable serde's rc feature, without modifying the original.
sed 's/features = \["derive"\]/features = ["derive", "rc"]/' "$root/Cargo.toml" > "$tmp/variant/Cargo.toml"
(cd "$tmp/variant" && cargo metadata --format-version 1 --offline --locked --filter-platform "$target" > "$tmp/head-meta.json")
"$bin" snapshot "$tmp/base-meta.json" "$root/Cargo.lock" cargo-buildpass "$target" "$toolchain" default base-local > "$tmp/base.json"
"$bin" snapshot "$tmp/head-meta.json" "$tmp/variant/Cargo.lock" cargo-buildpass "$target" "$toolchain" default variant-local > "$tmp/head.json"
"$bin" diff "$tmp/base.json" "$tmp/head.json"
set +e
"$bin" gate "$tmp/base.json" "$tmp/head.json" >/dev/null
code=$?
set -e
test "$code" = 2
printf '%s\n' 'Gate blocked the real feature change (exit 2).'
