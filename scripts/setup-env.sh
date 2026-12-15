#!/usr/bin/env sh
# Creates .env with random secrets (once). Safe to re-run: existing values are kept.
set -eu
cd "$(dirname "$0")/.."
umask 077
[ -f .env ] || cp .env.example .env
random_hex() { openssl rand -hex 24; }
fernet_key() { openssl rand -base64 32 | tr '+/' '-_'; }
fill() {
  if grep -q "^$1=$" .env; then
    value="$2"
    sed -i "s|^$1=$|$1=$value|" .env
    echo "• $1 yaratildi"
  fi
}
fill POSTGRES_PASSWORD "$(random_hex)"
fill SENTINEL_SECRET_KEY "$(fernet_key)"
echo "✓ .env tayyor. Ishga tushirish:"
echo "  docker compose --env-file .env -f infra/docker/compose.yaml up --build --wait"
