#!/bin/bash
set -euo pipefail
[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 && "$(id -u)" != 0 ]] || exit 1
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
work="$(mktemp -d "${TMPDIR:-/tmp}/md-query.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
/usr/bin/xcrun clang -fobjc-arc -Wall -Wextra -Werror -framework Foundation -framework CoreFoundation \
    "$root/native/cachedelete/query_probe.m" -o "$work/query"
/usr/bin/python3 -c 'import subprocess,sys; results=[subprocess.run([sys.argv[1],scope,str(urgency)],timeout=60).returncode for urgency in range(1,5) for scope in ("all","mobileasset")]; sys.exit(0 if all(code==0 for code in results) else 2)' "$work/query"
