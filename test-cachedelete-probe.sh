#!/bin/bash
set -euo pipefail
if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 || "$(id -u)" == 0 ]]; then
    echo "Requires macOS Apple Silicon and an ordinary user" >&2
    exit 1
fi
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
work="$(mktemp -d "${TMPDIR:-/tmp}/md-cachedelete.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
/usr/bin/xcrun clang -std=c11 -D_DARWIN_C_SOURCE -Wall -Wextra -Werror \
    "$root/native/cachedelete/framework_probe.c" -o "$work/probe"
/usr/bin/python3 -c 'import subprocess,sys; sys.exit(subprocess.run([sys.argv[1]],timeout=30).returncode)' "$work/probe"
