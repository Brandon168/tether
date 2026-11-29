#!/usr/bin/env bash
# Builds rust/ (the VPN extension's WireGuard server) into rust/build/TetherWGRust.xcframework, for
# the iPhone and the simulator. xcodegen runs it before generating the project (preGenCommand in
# project.yml), after build-wireguard.sh. It skips the build when rust/ and the toolchain haven't
# changed since the last one. Needs Rust (https://rustup.rs); with rustup it adds the iOS targets.
#
# The headers sit in a folder named after the module (Headers/TetherWGRust/), so Xcode can copy
# them next to the Go server's without the two module maps colliding.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
src=$root/rust
out=$src/build
stamp=$out/sources.sha
targets=(aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios)

command -v cargo >/dev/null || { echo "Rust is needed to build rust/, see https://rustup.rs" >&2; exit 1; }

hash=$({ cd "$src" && cat Cargo.toml Cargo.lock TetherWG.h &&
    find src vendor -type f -print0 | LC_ALL=C sort -z | xargs -0 cat &&
    cat "$root/scripts/build-rust-core.sh" && rustc --version; } | shasum | cut -d' ' -f1)
if [[ -d $out/TetherWGRust.xcframework && -f $stamp && $(cat "$stamp") == "$hash" ]]; then
    exit 0
fi

if command -v rustup >/dev/null; then
    rustup target add "${targets[@]}" >/dev/null
fi

rm -rf "$out"
mkdir -p "$out/iphoneos" "$out/iphonesimulator" "$out/Headers/TetherWGRust"
for t in "${targets[@]}"; do
    IPHONEOS_DEPLOYMENT_TARGET=17.0 cargo build --locked --release --lib --target "$t" \
        --manifest-path "$src/Cargo.toml" --target-dir "$src/target"
done
lib=release/libtether_core.a
cp "$src/target/aarch64-apple-ios/$lib" "$out/iphoneos/libtetherwgrust.a"
lipo -create "$src/target/aarch64-apple-ios-sim/$lib" "$src/target/x86_64-apple-ios/$lib" \
    -output "$out/iphonesimulator/libtetherwgrust.a"

cp "$src/TetherWG.h" "$out/Headers/TetherWGRust/TetherWG.h"
cat > "$out/Headers/TetherWGRust/module.modulemap" <<'EOF'
module TetherWGRust {
    header "TetherWG.h"
    export *
}
EOF

xcodebuild -create-xcframework \
    -library "$out/iphoneos/libtetherwgrust.a" -headers "$out/Headers" \
    -library "$out/iphonesimulator/libtetherwgrust.a" -headers "$out/Headers" \
    -output "$out/TetherWGRust.xcframework" >/dev/null
rm -rf "$out/iphoneos" "$out/iphonesimulator" "$out/Headers"
echo "$hash" > "$stamp"
