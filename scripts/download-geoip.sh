#!/usr/bin/env sh
# Downloads the free DB-IP "IP to City Lite" database (CC BY 4.0) for the attack map into data/geoip/geoip.mmdb.
# The API reads it read-only and offline: no address is ever sent to a lookup service.
# MaxMind GeoLite2-City.mmdb works too: save it under the same name.
set -eu
cd "$(dirname "$0")/.."
mkdir -p data/geoip
month="$(date +%Y-%m)"
previous="$(date -d "$(date +%Y-%m-01) -1 day" +%Y-%m 2>/dev/null || date -v-1m +%Y-%m)"
for edition in "$month" "$previous"; do
  url="https://download.db-ip.com/free/dbip-city-lite-${edition}.mmdb.gz"
  echo "Downloading $url"
  if curl -fsSL "$url" -o data/geoip/geoip.mmdb.gz; then
    gunzip -f data/geoip/geoip.mmdb.gz
    echo "data/geoip/geoip.mmdb is ready. Restart the api service: docker compose ... up -d api"
    exit 0
  fi
done
echo "Download failed. Get the .mmdb file from https://db-ip.com/db/download/ip-to-city-lite" >&2
echo "and save it as data/geoip/geoip.mmdb." >&2
exit 1
