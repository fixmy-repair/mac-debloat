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
/usr/bin/xcrun clang -std=c11 -D_DARWIN_C_SOURCE -Wall -Wextra -Werror \
    -g -fsanitize=address,undefined -fno-omit-frame-pointer \
    "$src/manifest_reader.c" "$src/directory_reader.c" \
    "$src/test_manifest_reader.c" -o "$work/test-manifest"
/usr/bin/python3 -c 'import subprocess, sys; subprocess.run([sys.argv[1]], check=True, timeout=30)' "$work/test-manifest"
echo "Native evidence fixtures passed"
