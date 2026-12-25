#!/bin/bash

set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

[[ "$(uname -s)" == Darwin ]] ||
    fail "macOS required"

[[ "$(sw_vers -buildVersion)" == 26B118 ]] ||
    fail "Unsupported macOS build"

[[ "$(uname -m)" == arm64 ]] ||
    fail "Unsupported architecture"

[[ "$(id -u)" != 0 ]] ||
    fail "Run as the desktop user"

CLANG="$(xcrun --sdk macosx --find clang)"
SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
SDK_VERSION="$(xcrun --sdk macosx --show-sdk-version)"

[[ -x "$CLANG" ]] ||
    fail "Compiler unavailable"

[[ -d "$SDKROOT" ]] ||
    fail "macOS SDK unavailable"

FOUNDATION="$SDKROOT/System/Library/Frameworks/Foundation.framework/Headers/Foundation.h"

[[ -f "$FOUNDATION" ]] ||
    fail "Foundation development headers unavailable"

echo "=== BUILD ENVIRONMENT ==="
echo "Compiler: $CLANG"
echo "SDK: $SDKROOT"
echo "SDK version: $SDK_VERSION"
echo "Architecture: arm64"
echo "OS build: $(sw_vers -buildVersion)"

mkdir -p "$ROOT/bin"

STAGING="$(mktemp -d "$ROOT/bin/.build.XXXXXX")"

trap 'rm -rf -- "$STAGING"' EXIT

FLAGS=(
    -isysroot "$SDKROOT"
    -arch arm64
    -fobjc-arc
    -Wall
    -Wextra
    -Werror
    -O2
    -framework Foundation
)

echo
echo "=== BUILDING ALIAS RESOLVER ==="

"$CLANG" "${FLAGS[@]}" \
    "$ROOT/native/alias-resolver/main.m" \
    -o "$STAGING/resolve-alias"

echo
echo "=== BUILDING UAFCTL ==="

"$CLANG" "${FLAGS[@]}" \
    "$ROOT/native/uafctl/main.m" \
    -o "$STAGING/uafctl"

echo
"$CLANG" "${FLAGS[@]}" "$ROOT/native/asset-owners/inventory_probe.m" -o "$STAGING/uaf-inventory"
"$CLANG" "${FLAGS[@]}" "$ROOT/native/asset-owners/contract_probe.m" -o "$STAGING/owner-contracts"
"$CLANG" "${FLAGS[@]}" -framework CoreFoundation "$ROOT/native/cachedelete/query_probe.m" -o "$STAGING/cache-query"

echo "=== VERIFYING BINARIES ==="

binaries=(resolve-alias uafctl uaf-inventory owner-contracts cache-query)
for binary in "${binaries[@]}"; do
    [[ -x "$STAGING/$binary" ]] ||
        fail "Missing compiled binary: $binary"

    [[ "$(lipo -archs "$STAGING/$binary")" == arm64 ]] ||
        fail "Unexpected binary architecture: $binary"

    file "$STAGING/$binary"
done

for binary in "${binaries[@]}"; do
    mv -f "$STAGING/$binary" "$ROOT/bin/$binary"
    shasum -a 256 "$ROOT/bin/$binary"
done
echo "Native components built successfully."
