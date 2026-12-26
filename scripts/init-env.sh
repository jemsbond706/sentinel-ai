#!/usr/bin/env bash
# Fill .env with the secrets that are missing. What is already there is never changed, so it is safe to run again.
#   bash scripts/init-env.sh                              this computer only (http://localhost:3000)
#   bash scripts/init-env.sh --https nazar.example.uz     also for the company network, encrypted
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
file=${NAZAR_ENV_FILE:-.env}
command -v openssl > /dev/null || { echo 'openssl is required.' >&2; exit 1; }
[[ -f $file ]] || cp .env.example "$file"
chmod 600 "$file"

value() { sed -n "s/^$1=//p" "$file" | tail -n 1; }
put() { # name value, only when it is missing or empty
  [[ -n $(value "$1") ]] && return 0
  if grep -q "^$1=" "$file"; then sed -i "s|^$1=.*|$1=$2|" "$file"; else printf '%s=%s\n' "$1" "$2" >> "$file"; fi
  added+=("$1")
}
set_to() { if grep -q "^$1=" "$file"; then sed -i "s|^$1=.*|$1=$2|" "$file"; else printf '%s=%s\n' "$1" "$2" >> "$file"; fi; }

added=()
[[ -z $(tail -c 1 "$file") ]] || echo >> "$file"
for name in POSTGRES_PASSWORD NAZAR_{API,WORKER,SYSLOG,INTEL,TELEGRAM,WEBSCAN,MAIL,BACKUP}_PASSWORD \
    REDIS_{API,TELEGRAM,INTEL}_PASSWORD NAZAR_SECRET_KEY WEB_PROXY_KEY BACKUP_KEY ZAP_API_KEY; do
  put "$name" "$(openssl rand -hex 24)"
done

if [[ ${1:-} == --https ]]; then
  host=${2:-}
  [[ $host =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || { echo 'Give the name people will type, for example nazar.example.uz' >&2; exit 1; }
  set_to NAZAR_HOSTNAME "$host"
  set_to NAZAR_PUBLIC_URL "https://$host"
  set_to TRUST_PROXY true
  set_to SESSION_COOKIE_SECURE true
  put HTTPS_BIND 0.0.0.0
  profiles=$(value COMPOSE_PROFILES)
  [[ ,$profiles, == *,https,* ]] || set_to COMPOSE_PROFILES "${profiles:+$profiles,}https"
fi
echo "Secrets added to $file: ${#added[@]} (${added[*]:-none}). Values are not shown."
echo 'Keep a copy of this file away from the server and from the backups: without BACKUP_KEY and NAZAR_SECRET_KEY a backup cannot be used.'
