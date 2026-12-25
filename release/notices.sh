#!/bin/sh
# Write the notices a ready-made program needs beside it: sh release/notices.sh TARGET
# THIRD-PARTY-NOTICES.txt names the outside packages in it, COPYRIGHT-library.html Rust's own library.
# Needs cargo-about 0.9.3 and the packages fetched (cargo fetch --locked). Run it just before building that target.
set -eu
target=${1:?name a target, such as aarch64-apple-darwin}
cd "$(dirname "$0")/.."
cargo about generate --frozen --fail --target "$target" -m hosts/trillion/Cargo.toml -c release/about.toml -o THIRD-PARTY-NOTICES.txt release/about.hbs
if grep -nE '<(year|owner|copyright holders)>' THIRD-PARTY-NOTICES.txt; then
    echo "a notice above has no name in it" >&2
    exit 1
fi
cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" .
