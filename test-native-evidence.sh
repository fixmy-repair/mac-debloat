#!/bin/bash
set -euo pipefail
if [[ "$(uname -s)" != Darwin || "$(id -u)" == 0 ]]; then
    echo "Requires macOS and an unprivileged account" >&2
    exit 1
fi
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
work="$(mktemp -d "${TMPDIR:-/tmp}/md-evidence.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
src="$root/native/evidence-collector"
sanitizers="${MD_SANITIZERS:-undefined}"
case "$sanitizers" in
    undefined|address,undefined) ;;
    *) echo "Unsupported sanitizer selection" >&2; exit 1 ;;
esac
echo "Building native evidence fixtures (sanitizers: $sanitizers)"
compiler="${MD_CLANG:-$(/usr/bin/xcrun --find clang)}"
[[ "$compiler" == /* && -x "$compiler" ]] || exit 1
"$compiler" -isysroot "$(/usr/bin/xcrun --show-sdk-path)" -std=c11 -D_DARWIN_C_SOURCE -Wall -Wextra -Werror \
    -g -fsanitize="$sanitizers" -fno-sanitize-recover=all -fno-omit-frame-pointer \
    "$src/manifest_reader.c" "$src/directory_reader.c" "$src/trust_checks.c" "$src/trusted_child.c" "$src/trusted_root.c" "$src/directory_provision.c" \
    "$src/test_manifest_reader.c" -o "$work/test-manifest"
/usr/bin/python3 -c 'import subprocess, sys; subprocess.run([sys.argv[1]], check=True, timeout=30)' "$work/test-manifest"
echo "Native evidence fixtures passed"
