"""Packages and the offline licence manifest. The key pair is made here, for this test only."""

import base64
import json
import os
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel_api import editions

AT = datetime(2026, 12, 30, 12, tzinfo=UTC)
PACKAGES = editions.catalog(editions.CATALOG)


def pair():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return private, base64.b64encode(public).decode()


def manifest(private, **change) -> bytes:
    body = {
        "format": 1, "licence_id": "SYNTHETIC-0001", "customer": "Synthetic Customer (test)", "edition": "business",
        "not_before": (AT - timedelta(days=1)).isoformat(), "expires_at": (AT + timedelta(days=30)).isoformat(),
        "features": [], "limits": {"users": 25}, **change,
    }  # fmt: skip
    body["signature"] = base64.b64encode(
        private.sign(editions.canonical(body))
    ).decode()
    return json.dumps(body).encode()


class Catalogue(unittest.TestCase):
    def test_four_packages_and_no_price_anywhere(self):
        self.assertEqual(
            sorted(PACKAGES["editions"]),
            ["business", "community", "enterprise", "starter"],
        )
        text = (
            editions.CATALOG.read_text(encoding="utf-8").lower()
            + Path(editions.__file__).read_text(encoding="utf-8").lower()
        )
        for word in ("usd", "uzs", "eur", '"price"', "per_month", "stripe", "invoice"):
            self.assertNotIn(word, text)
        for edition in PACKAGES["editions"].values():
            self.assertLessEqual(set(edition["features"]), set(editions.FEATURES))
            self.assertIn("core", edition["features"])

    def test_a_package_file_with_a_mistake_is_refused(self):
        good = json.loads(editions.CATALOG.read_text(encoding="utf-8"))
        for spoil in (
            lambda d: d["editions"].pop("community"),
            lambda d: d["editions"]["starter"]["features"].append("everything"),
            lambda d: d["editions"]["starter"]["limits"].pop("users"),
            lambda d: d["editions"]["starter"]["limits"].update(users=-1),
            lambda d: d["editions"]["starter"]["limits"].update(users="many"),
        ):
            bad = json.loads(json.dumps(good))
            spoil(bad)
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "editions.json"
                path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises((ValueError, KeyError)):
                    editions.catalog(path)


class Licence(unittest.TestCase):
    def test_no_licence_or_no_key_is_community(self):
        private, public = pair()
        self.assertEqual(
            editions.verify(None, public, AT, PACKAGES)["state"], "NO_LICENCE"
        )
        found = editions.verify(manifest(private), "", AT, PACKAGES)
        self.assertEqual(
            (found["state"], found["edition"], found["customer"]),
            ("NO_TRUSTED_KEY", "community", None),
        )
        self.assertEqual(
            editions.verify(manifest(private), "not-a-key !!", AT, PACKAGES)["state"],
            "NO_TRUSTED_KEY",
        )

    def test_a_signed_manifest_names_the_package_and_its_limits(self):
        private, public = pair()
        _, other = pair()
        found = editions.verify(
            manifest(private, features=["grc"]), f"{other} {public}", AT, PACKAGES
        )
        self.assertEqual(
            (found["state"], found["edition"], found["licence_id"]),
            ("VALID", "business", "SYNTHETIC-0001"),
        )
        self.assertEqual(found["limits"]["users"], 25)
        self.assertIsNone(found["limits"]["devices"])
        self.assertEqual(
            found["features"],
            sorted({*PACKAGES["editions"]["business"]["features"], "grc"}),
        )

    def test_a_changed_or_foreign_manifest_is_not_believed(self):
        private, public = pair()
        stranger, _ = pair()
        self.assertEqual(
            editions.verify(manifest(stranger), public, AT, PACKAGES)["state"],
            "BAD_SIGNATURE",
        )
        body = json.loads(manifest(private))
        body["edition"] = "enterprise"  # edited after signing
        found = editions.verify(json.dumps(body).encode(), public, AT, PACKAGES)
        self.assertEqual(
            (found["state"], found["edition"], found["customer"], found["features"]),
            ("BAD_SIGNATURE", "community", None, ["core"]),
        )
        for raw in (
            b"{",
            b"[]",
            b'{"signature": "%%%"}',
            b'{"no": "signature"}',
            b"x" * (editions.MAX_BYTES + 1),
        ):
            self.assertEqual(
                editions.verify(raw, public, AT, PACKAGES)["state"], "INVALID", raw[:20]
            )

    def test_a_signed_manifest_with_wrong_content_is_invalid(self):
        private, public = pair()
        for change in (
            {"format": 2}, {"edition": "platinum"}, {"features": ["everything"]}, {"limits": {"cpus": 4}}, {"limits": {"users": -5}},
            {"limits": {"users": True}}, {"expires_at": "tomorrow"}, {"not_before": "2026-12-01T00:00:00"}, {"licence_id": 7},
            {"expires_at": (AT - timedelta(days=5)).isoformat()},
        ):  # fmt: skip
            self.assertEqual(
                editions.verify(manifest(private, **change), public, AT, PACKAGES)[
                    "state"
                ],
                "INVALID",
                change,
            )

    def test_time_bounds_fall_back_to_community_and_say_why(self):
        private, public = pair()
        raw = manifest(private)
        late = editions.verify(raw, public, AT + timedelta(days=31), PACKAGES)
        self.assertEqual(
            (late["state"], late["edition"], late["licence_id"], late["features"]),
            ("EXPIRED", "community", "SYNTHETIC-0001", ["core"]),
        )
        self.assertEqual(
            editions.verify(raw, public, AT - timedelta(days=2), PACKAGES)["state"],
            "NOT_YET_VALID",
        )
        # The last instant is outside: a licence does not outlive its own end.
        self.assertEqual(
            editions.verify(raw, public, AT + timedelta(days=30), PACKAGES)["state"],
            "EXPIRED",
        )

    def test_the_installation_reads_its_own_file_and_nothing_else(self):
        private, public = pair()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "licence.json"
            path.write_bytes(manifest(private, edition="enterprise"))
            with mock.patch.dict(
                os.environ,
                {"NAZAR_LICENSE_FILE": str(path), "NAZAR_LICENSE_PUBLIC_KEYS": public},
            ):
                self.assertEqual(editions.current(AT)["edition"], "enterprise")
            with mock.patch.dict(
                os.environ,
                {
                    "NAZAR_LICENSE_FILE": str(Path(folder) / "absent.json"),
                    "NAZAR_LICENSE_PUBLIC_KEYS": public,
                },
            ):
                self.assertEqual(editions.current(AT)["state"], "NO_LICENCE")
            broken = Path(folder) / "editions.json"
            broken.write_text("{", encoding="utf-8")
            with mock.patch.dict(
                os.environ,
                {
                    "NAZAR_LICENSE_FILE": str(path),
                    "NAZAR_LICENSE_PUBLIC_KEYS": public,
                    "NAZAR_EDITIONS_FILE": str(broken),
                },
            ):
                self.assertEqual(editions.current(AT)["edition"], "enterprise")
        source = Path(editions.__file__).read_text(encoding="utf-8")
        for word in ("httpx", "requests", "urllib", "socket"):
            self.assertNotIn(word, source)


if __name__ == "__main__":
    unittest.main()
