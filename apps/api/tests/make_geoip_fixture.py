"""Builds tests/fixtures/test-geoip.mmdb: a tiny City database for tests.

Uses documentation-free public ranges with made-up but plausible locations.
Run:  python tests/make_geoip_fixture.py
"""

from pathlib import Path

from mmdb_writer import MMDBWriter
from netaddr import IPSet

PLACES = {
    "1.1.1.0/24": ("AU", "Australia", "Sydney", -33.87, 151.21),
    "8.8.8.0/24": ("US", "United States", "Mountain View", 37.39, -122.08),
    "5.255.255.0/24": ("RU", "Russia", "Moscow", 55.75, 37.62),
    "45.33.0.0/16": ("US", "United States", "Fremont", 37.55, -121.98),
    "185.220.0.0/16": ("DE", "Germany", "Frankfurt", 50.11, 8.68),
    "103.21.244.0/22": ("CN", "China", "Beijing", 39.90, 116.40),
    "196.0.0.0/8": ("ZA", "South Africa", "Johannesburg", -26.2, 28.05),
    "200.0.0.0/8": ("BR", "Brazil", "Sao Paulo", -23.55, -46.63),
    "84.54.64.0/18": ("UZ", "Uzbekistan", "Tashkent", 41.31, 69.28),
}


def build(path: Path) -> Path:
    writer = MMDBWriter(
        4, "GeoIP2-City", languages=["en"], description="Sentinel test fixture"
    )
    for network, (code, country, city, lat, lon) in PLACES.items():
        writer.insert_network(
            IPSet([network]),
            {
                "country": {"iso_code": code, "names": {"en": country}},
                "city": {"names": {"en": city}},
                "location": {"latitude": lat, "longitude": lon},
            },
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    writer.to_db_file(str(path))
    return path


if __name__ == "__main__":
    print(build(Path(__file__).with_name("fixtures") / "test-geoip.mmdb"))
