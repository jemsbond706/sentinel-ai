"""Offline IP geolocation from a MaxMind-format database (.mmdb).

Works with DB-IP "IP to City Lite" (CC BY 4.0, free) and MaxMind GeoLite2-City.
Set GEOIP_DB_PATH to the file; scripts/download-geoip.sh fetches DB-IP Lite.
Nothing is sent over the network.
"""

import os
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import ip_address

import maxminddb


@dataclass(frozen=True)
class Place:
    country: str | None
    country_name: str | None
    city: str | None
    lat: float
    lon: float


_reader = None
_reader_path = None


def _open():
    global _reader, _reader_path
    path = os.getenv("GEOIP_DB_PATH", "/data/geoip/geoip.mmdb")
    if _reader is not None and _reader_path == path:
        return _reader
    if not os.path.isfile(path):
        return None
    try:
        _reader = maxminddb.open_database(path)
    except (OSError, ValueError, maxminddb.InvalidDatabaseError):
        return None
    _reader_path = path
    lookup.cache_clear()
    return _reader


def available() -> bool:
    return _open() is not None


def database_info() -> dict | None:
    reader = _open()
    if reader is None:
        return None
    meta = reader.metadata()
    return {
        "type": meta.database_type,
        "built": meta.build_epoch,
        "description": (meta.description or {}).get("en"),
    }


def is_public(address: str) -> bool:
    try:
        return ip_address(address).is_global
    except ValueError:
        return False


@lru_cache(maxsize=65536)
def lookup(address: str) -> Place | None:
    if not is_public(address):
        return None
    reader = _open()
    if reader is None:
        return None
    try:
        record = reader.get(address)
    except ValueError:
        return None
    if not isinstance(record, dict):
        return None
    location = record.get("location") or {}
    lat, lon = location.get("latitude"), location.get("longitude")
    if lat is None or lon is None:
        return None
    country = record.get("country") or record.get("registered_country") or {}
    city = record.get("city") or {}
    return Place(
        country=country.get("iso_code"),
        country_name=(country.get("names") or {}).get("en"),
        city=(city.get("names") or {}).get("en"),
        lat=float(lat),
        lon=float(lon),
    )
