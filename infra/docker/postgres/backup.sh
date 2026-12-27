#!/bin/sh
# Encrypted backups of Nazar: `loop` (every night), `now`, `healthy`, `list`, `open <file>` (decrypts to standard output).
# The account may read everything and change nothing. The key is BACKUP_KEY: without it a copy cannot be opened, so keep
# it (with the rest of .env) somewhere else than the copies.
set -eu
set -o pipefail
umask 077
DIR=${BACKUP_DIR_INSIDE:-/backups}
LOGS=${ACTIVITY_LOG_DIR:-/var/log/sentinel}

seal() { openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass env:BACKUP_KEY; }
unseal() { openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:BACKUP_KEY -in "$1"; }
# AES-CBC alone does not notice a changed file, so each has a keyed checksum next to it.
mark() { { printf %s "$BACKUP_KEY" | openssl dgst -sha256 -r | cut -c1-64; openssl dgst -sha256 -r < "$1" | cut -c1-64; printf %s "$BACKUP_KEY"; } | openssl dgst -sha512 -r | cut -c1-128; }
genuine() { [ -f "$1.mac" ] && [ "$(mark "$1")" = "$(cat "$1.mac")" ]; }

now() {
  mkdir -p "$DIR"
  rm -f "$DIR"/.new.*
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  pg_dump --format=custom --no-owner --no-privileges | seal > "$DIR/.new.db"
  # Read it back completely before it counts as a backup.
  unseal "$DIR/.new.db" | pg_restore --file=/dev/null
  if [ -d "$LOGS" ]; then
    tar -C "$LOGS" -cf - . | seal > "$DIR/.new.logs"
    mark "$DIR/.new.logs" > "$DIR/nazar-$stamp.logs.enc.mac"
    mv "$DIR/.new.logs" "$DIR/nazar-$stamp.logs.enc"
  fi
  mark "$DIR/.new.db" > "$DIR/nazar-$stamp.db.enc.mac"
  mv "$DIR/.new.db" "$DIR/nazar-$stamp.db.enc"
  # Old copies go only after a new one is complete.
  ls -1 "$DIR"/nazar-*.db.enc | sort -r | tail -n +$((${BACKUP_KEEP:-14} + 1)) | while read -r old; do
    base=${old%.db.enc}
    rm -f "$base.db.enc" "$base.db.enc.mac" "$base.logs.enc" "$base.logs.enc.mac"
  done
  echo "nazar-$stamp.db.enc"
}

case "${1:-}" in
  now) now ;;
  list) ls -1 "$DIR"/nazar-*.db.enc 2> /dev/null | sort | sed 's|.*/||' ;;
  open)
    file="$DIR/$(basename "$2")"
    genuine "$file" || { echo "Not a genuine backup, or another BACKUP_KEY: $2" >&2; exit 1; }
    unseal "$file" ;;
  healthy)
    # Younger than 26 hours: one missed night turns the service unhealthy.
    [ -n "$(find "$DIR" -name 'nazar-*.db.enc' -mmin -1560 2> /dev/null | head -n 1)" ] ;;
  loop)
    trap 'exit 0' TERM INT
    [ -n "$(find "$DIR" -name 'nazar-*.db.enc' -mmin -1560 2> /dev/null | head -n 1)" ] || now || echo "Backup failed" >&2
    while :; do
      hour=$(date +%H); minute=$(date +%M)
      left=$(( ((${BACKUP_HOUR:-2} - ${hour#0} + 24) % 24) * 3600 - ${minute#0} * 60 ))
      [ "$left" -gt 0 ] || left=$((left + 86400))
      sleep "$left" & wait $!
      now || echo "Backup failed" >&2
    done ;;
  *) echo "Usage: nazar-backup loop|now|list|healthy|open <file>" >&2; exit 2 ;;
esac
