#!/usr/bin/env bash
# Freeze tenant DDL while taking one InnoDB snapshot of the platform and all registered schemas.
# Only published directories contain a verified manifest.
umask 077
set -euo pipefail

MYSQL_HOST="${MYSQL_HOST:-127.0.0.1}"
MYSQL_PORT="${MYSQL_PORT:-3306}"
MYSQL_USER="${MYSQL_USER:-root}"
PLATFORM_DB="${PLATFORM_DB:-usercenter}"
MYSQL_BIN="${MYSQL_BIN:-mysql}"
DUMP_BIN="${DUMP_BIN:-mysqldump}"
mysql_cmd() {
  "$MYSQL_BIN" -h"$MYSQL_HOST" -P"$MYSQL_PORT" -u"$MYSQL_USER" --batch --skip-column-names "$@"
}

schemas() {
  mysql_cmd "$PLATFORM_DB" -e "SELECT schema_name FROM tenant_schemas ORDER BY organization_id"
}

case "${1:-list}" in
  list) schemas ;;
  backup)
    out="${2:?usage: tenant-schemas.sh backup <dir>}"
    names="$(schemas)"
    [[ "$PLATFORM_DB" =~ ^[A-Za-z0-9_]+$ ]] || exit 1
    dbs=("$PLATFORM_DB")
    while IFS= read -r name; do
      [[ -z "$name" ]] && continue
      [[ "$name" =~ ^[A-Za-z0-9_]+$ && "$name" != "$PLATFORM_DB" ]] || exit 1
      dbs+=("$name")
    done <<< "$names"
    mkdir -p "$out"
    staging="$(mktemp -d "$out/.partial.XXXXXXXX")"
    printf '%s\n' "${dbs[@]}" > "$staging/databases"
    "$DUMP_BIN" -h"$MYSQL_HOST" -P"$MYSQL_PORT" -u"$MYSQL_USER" \
      --single-transaction --routines --triggers --events --set-gtid-purged=OFF \
      --no-tablespaces --databases "${dbs[@]}" > "$staging/all.sql"
    test -s "$staging/all.sql"
    for name in "${dbs[@]}"; do
      grep -Fqx "USE \`$name\`;" "$staging/all.sql"
    done
    verified="$(schemas)"
    [[ "$verified" == "$names" ]] || exit 1
    (cd "$staging" && shasum -a 256 all.sql databases > SHA256SUMS && shasum -a 256 -c SHA256SUMS)
    dest="$out/snapshot-${staging##*.}"
    mv "$staging" "$dest"
    printf 'verified snapshot: %s (%d databases)\n' "$dest" "${#dbs[@]}"
    ;;
  *) echo 'usage: tenant-schemas.sh [list|backup <dir>]' >&2; exit 2 ;;
esac
