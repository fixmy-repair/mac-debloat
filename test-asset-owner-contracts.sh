#!/bin/bash
set -euo pipefail
[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 && "$(id -u)" != 0 ]] || exit 1
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
work="$(mktemp -d "${TMPDIR:-/tmp}/md-owners.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
/usr/bin/xcrun clang -fobjc-arc -Wall -Wextra -Werror -framework Foundation "$root/native/asset-owners/contract_probe.m" -o "$work/probe"
/usr/bin/python3 -c 'import subprocess,sys; sys.exit(subprocess.run([sys.argv[1]],timeout=30).returncode)' "$work/probe"
