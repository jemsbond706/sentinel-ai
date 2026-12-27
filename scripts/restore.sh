#!/usr/bin/env bash
# Bring a backup back.
#   bash scripts/restore.sh --check  [file]    drill: restore into a temporary database, count the rows, remove it
#   bash scripts/restore.sh --replace <file>   replace the database (a fresh copy of the present one is made first)
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
compose=(docker compose --env-file "${NAZAR_ENV_FILE:-.env}" -f infra/docker/compose.yaml)
mode=${1:-}; file=${2:-}
[[ $mode == --check || $mode == --replace ]] || { sed -n '2,4p' "$0" >&2; exit 2; }
[[ -n $file || $mode == --check ]] || { echo 'Name the backup:' >&2; "${compose[@]}" exec -T backup sh /usr/local/bin/nazar-backup list >&2; exit 2; }
[[ -n $file ]] || file=$("${compose[@]}" exec -T backup sh /usr/local/bin/nazar-backup list | tail -n 1)
[[ -n $file ]] || { echo 'There is no backup yet.' >&2; exit 1; }

owner() { "${compose[@]}" exec -T postgres sh -c "$1"; }
fill() { # database: only a genuine file gets as far as PostgreSQL
  "${compose[@]}" exec -T backup sh /usr/local/bin/nazar-backup open "$file" |
    owner "pg_restore --exit-on-error --no-owner --no-privileges --single-transaction -U \"\$POSTGRES_USER\" -d '$1'"
}
counts="SELECT format('%s accounts, %s organizations, %s devices, %s incidents', (SELECT count(*) FROM local_accounts), (SELECT count(*) FROM organizations), (SELECT count(*) FROM assets), (SELECT count(*) FROM incidents))"

if [[ $mode == --check ]]; then
  drill=nazar_drill_$$
  trap 'owner "dropdb --if-exists -U \"\$POSTGRES_USER\" $drill"' EXIT
  owner "createdb -U \"\$POSTGRES_USER\" $drill"
  fill "$drill"
  echo "$file can be restored: $(owner "psql -At -U \"\$POSTGRES_USER\" -d $drill -c \"$counts\"")"
  exit 0
fi

echo "This replaces the whole database with $file."
read -r -p 'Type RESTORE to go on: ' answer || true
[[ $answer == RESTORE ]] || { echo 'Nothing was changed.'; exit 1; }
# Everything that can go wrong with the file goes wrong here, while Nazar is still running on the present database.
owner 'dropdb --if-exists -U "$POSTGRES_USER" nazar_restoring && createdb -U "$POSTGRES_USER" nazar_restoring'
fill nazar_restoring
services=$("${compose[@]}" ps --services --status running | grep -vxE 'postgres|redis|backup|web|https' || true)
# shellcheck disable=SC2086
trap '"${compose[@]}" up -d --no-build $services' ERR
# shellcheck disable=SC2086
"${compose[@]}" stop $services
"${compose[@]}" exec -T backup sh /usr/local/bin/nazar-backup now < /dev/null
owner 'dropdb --force -U "$POSTGRES_USER" "$POSTGRES_DB" && psql -q -U "$POSTGRES_USER" -d postgres -c "ALTER DATABASE nazar_restoring RENAME TO \"$POSTGRES_DB\""'
# shellcheck disable=SC2086
"${compose[@]}" up -d --no-build --wait --wait-timeout 300 $services
echo "Restored: $(owner "psql -At -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -c \"$counts\"")"
