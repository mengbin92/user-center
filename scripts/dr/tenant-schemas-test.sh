#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export MYSQL_BIN="$tmp/list" DUMP_BIN="$tmp/dump" PLATFORM_DB=platform
printf '#!/bin/sh\necho org_1\n' > "$MYSQL_BIN"
printf '#!/bin/sh\necho "USE \\`platform\\`;"\n' > "$DUMP_BIN"
chmod +x "$MYSQL_BIN" "$DUMP_BIN"
if MYSQL_BIN=false bash tenant-schemas.sh backup "$tmp"; then exit 1; fi
if DUMP_BIN=false bash tenant-schemas.sh backup "$tmp"; then exit 1; fi
if bash tenant-schemas.sh backup "$tmp"; then exit 1; fi
MYSQL_BIN=true bash tenant-schemas.sh backup "$tmp"
printf 'echo "USE \\`org_1\\`;"\n' >> "$DUMP_BIN"
bash tenant-schemas.sh backup "$tmp"
test "$(find "$tmp" -name SHA256SUMS | wc -l)" -eq 2
