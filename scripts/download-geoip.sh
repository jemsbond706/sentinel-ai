#!/usr/bin/env sh
# Downloads the free DB-IP "IP to City Lite" database (CC BY 4.0) for the threat map.
# The file is stored in data/geoip/geoip.mmdb and mounted read-only into the containers.
# Attribution "IP Geolocation by DB-IP (https://db-ip.com)" is shown on the map page.
set -eu
cd "$(dirname "$0")/.."
mkdir -p data/geoip
month="$(date +%Y-%m)"
previous="$(date -d "$(date +%Y-%m-01) -1 day" +%Y-%m 2>/dev/null || date -v-1m +%Y-%m)"
for edition in "$month" "$previous"; do
  url="https://download.db-ip.com/free/dbip-city-lite-${edition}.mmdb.gz"
  echo "Yuklanmoqda: $url"
  if curl -fsSL "$url" -o data/geoip/geoip.mmdb.gz; then
    gunzip -f data/geoip/geoip.mmdb.gz
    echo "✓ data/geoip/geoip.mmdb tayyor. Stekni qayta ishga tushiring."
    exit 0
  fi
done
echo "Yuklab bo‘lmadi. https://db-ip.com/db/download/ip-to-city-lite dan .mmdb faylini qo‘lda yuklab," >&2
echo "data/geoip/geoip.mmdb nomi bilan saqlang (MaxMind GeoLite2-City.mmdb ham mos keladi)." >&2
exit 1
