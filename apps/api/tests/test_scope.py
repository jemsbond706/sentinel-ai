import unittest
from datetime import UTC, datetime, time, timedelta
from uuid import uuid4

from fastapi.testclient import TestClient

from sentinel_api.inventory import Membership, membership
from sentinel_api.main import app
from sentinel_api.scope_policy import Authorization, TargetError, decide, parse_target

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def auth(include, exclude=(), state="approved", start=-1, end=1, window=None):
    return Authorization(
        id="a1",
        state=state,
        valid_from=NOW + timedelta(days=start),
        valid_to=NOW + timedelta(days=end),
        window_start=window[0] if window else None,
        window_end=window[1] if window else None,
        include=[parse_target(v) for v in include],
        exclude=[parse_target(v) for v in exclude],
    )


class TargetRuleTests(unittest.TestCase):
    def test_private_and_documentation_networks_are_accepted(self):
        for value in (
            "10.1.2.3",
            "192.168.10.0/24",
            "172.20.0.0/16",
            "100.64.1.0/24",
            "192.0.2.0/24",
            "fd00:1::/64",
            "2001:db8::1",
        ):
            self.assertEqual(parse_target(value).kind, "network", value)

    def test_public_loopback_and_special_addresses_are_refused(self):
        for value, code in (
            ("8.8.8.8", "public_address"),
            ("1.1.1.0/24", "public_address"),
            ("127.0.0.1", "public_address"),
            ("169.254.1.1", "public_address"),
            ("0.0.0.0/0", "public_address"),
            ("224.0.0.1", "public_address"),
            ("::1", "public_address"),
            ("2606:4700::1", "public_address"),
            ("::ffff:10.0.0.1", "invalid"),
        ):
            with self.assertRaises(TargetError) as caught:
                parse_target(value)
            self.assertEqual(caught.exception.code, code, value)

    def test_overly_broad_ranges_are_refused(self):
        for value in ("10.0.0.0/8", "172.16.0.0/12", "fd00::/48"):
            with self.assertRaises(TargetError) as caught:
                parse_target(value)
            self.assertEqual(caught.exception.code, "too_broad", value)

    def test_hostnames_must_use_reserved_internal_suffixes(self):
        self.assertEqual(
            parse_target("App01.Lab.Internal.").value, "app01.lab.internal"
        )
        for value, code in (
            ("example.com", "public_hostname"),
            ("bank.uz", "public_hostname"),
            ("localhost", "invalid"),
            ("-bad.lan", "invalid"),
            ("a b.lan", "invalid"),
            ("x" * 64 + ".lan", "invalid"),
            ("", "invalid"),
            ("10.0.0.300", "invalid"),
        ):
            with self.assertRaises(TargetError) as caught:
                parse_target(value)
            self.assertEqual(caught.exception.code, code, value)


class DecisionTests(unittest.TestCase):
    def test_target_inside_active_scope_is_allowed(self):
        d = decide("192.168.10.7", [auth(["192.168.10.0/24"])], NOW)
        self.assertEqual(
            (d.allowed, d.reason, d.authorization_id), (True, "authorized", "a1")
        )

    def test_subnet_must_be_fully_inside(self):
        self.assertTrue(
            decide("192.168.10.128/25", [auth(["192.168.10.0/24"])], NOW).allowed
        )
        self.assertEqual(
            decide("192.168.0.0/16", [auth(["192.168.10.0/24"])], NOW).reason,
            "not_in_scope",
        )

    def test_exclusions_win(self):
        a = auth(["192.168.10.0/24"], exclude=["192.168.10.5"])
        self.assertEqual(decide("192.168.10.5", [a], NOW).reason, "excluded")
        self.assertEqual(decide("192.168.10.0/29", [a], NOW).reason, "excluded")
        self.assertTrue(decide("192.168.10.9", [a], NOW).allowed)

    def test_hostname_subdomains(self):
        a = auth(["lab.internal"], exclude=["db.lab.internal"])
        self.assertTrue(decide("web.lab.internal", [a], NOW).allowed)
        self.assertEqual(decide("x.db.lab.internal", [a], NOW).reason, "excluded")
        self.assertEqual(decide("evillab.internal", [a], NOW).reason, "not_in_scope")

    def test_state_and_validity(self):
        cases = {
            "not_approved": auth(["10.0.0.0/24"], state="draft"),
            "revoked": auth(["10.0.0.0/24"], state="revoked"),
            "not_yet_valid": auth(["10.0.0.0/24"], start=1, end=2),
            "expired": auth(["10.0.0.0/24"], start=-3, end=-1),
        }
        for reason, a in cases.items():
            self.assertEqual(decide("10.0.0.1", [a], NOW).reason, reason)

    def test_time_window_including_overnight(self):
        day = auth(["10.0.0.0/24"], window=(time(9), time(17)))
        night = auth(["10.0.0.0/24"], window=(time(22), time(6)))
        self.assertTrue(decide("10.0.0.1", [day], NOW).allowed)
        self.assertEqual(decide("10.0.0.1", [night], NOW).reason, "outside_window")
        self.assertTrue(decide("10.0.0.1", [night], NOW.replace(hour=23)).allowed)
        self.assertTrue(decide("10.0.0.1", [night], NOW.replace(hour=3)).allowed)

    def test_another_active_authorization_can_cover_a_revoked_one(self):
        revoked = auth(["10.0.0.0/24"], state="revoked")
        active = auth(["10.0.0.0/24"])
        self.assertTrue(decide("10.0.0.1", [revoked, active], NOW).allowed)

    def test_public_target_is_never_allowed(self):
        self.assertEqual(
            decide("8.8.8.8", [auth(["10.0.0.0/24"])], NOW).reason, "public_address"
        )


class ScopeApiTests(unittest.TestCase):
    def tearDown(self):
        app.dependency_overrides.clear()

    def as_role(self, role):
        app.dependency_overrides[membership] = lambda: Membership(
            actor_id=uuid4(), org_id=uuid4(), role=role, username="t"
        )

    def body(self, **changes):
        base = {
            "title": "Quarterly lab review",
            "target_owner": "IT department",
            "legal_basis": "own_assets",
            "valid_from": NOW.isoformat(),
            "valid_to": (NOW + timedelta(days=30)).isoformat(),
            "max_rps": 5,
            "include": ["192.168.10.0/24"],
            "attestation": True,
        }
        return {**base, **changes}

    def test_requires_session(self):
        with TestClient(app) as client:
            self.assertEqual(client.get("/scope/authorizations").status_code, 401)
            self.assertEqual(
                client.post("/scope/check", json={"target": "10.0.0.1"}).status_code,
                401,
            )

    def test_viewer_cannot_write(self):
        self.as_role("viewer")
        with TestClient(app) as client:
            self.assertEqual(
                client.post("/scope/authorizations", json=self.body()).status_code, 403
            )
            zero = "00000000-0000-0000-0000-000000000000"
            self.assertEqual(
                client.post(
                    f"/scope/authorizations/{zero}/approve", json={"attestation": True}
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    f"/scope/authorizations/{zero}/revoke", json={"reason": "abc"}
                ).status_code,
                403,
            )

    def test_validation_rejects_public_targets_and_bad_periods_before_storage(self):
        self.as_role("admin")
        with TestClient(app) as client:
            r = client.post(
                "/scope/authorizations", json=self.body(include=["8.8.8.0/24"])
            )
            self.assertEqual(
                (r.status_code, r.json()["detail"]["code"]), (422, "public_address")
            )
            r = client.post(
                "/scope/authorizations",
                json=self.body(valid_to=(NOW - timedelta(days=1)).isoformat()),
            )
            self.assertEqual(r.json()["detail"]["code"], "invalid_period")
            r = client.post(
                "/scope/authorizations",
                json=self.body(valid_to=(NOW + timedelta(days=400)).isoformat()),
            )
            self.assertEqual(r.json()["detail"]["code"], "period_too_long")
            r = client.post(
                "/scope/authorizations", json=self.body(exclude=["10.9.9.9"])
            )
            self.assertEqual(r.json()["detail"]["code"], "exclusion_outside_scope")
            self.assertEqual(
                client.post(
                    "/scope/authorizations", json=self.body(attestation=False)
                ).status_code,
                422,
            )
            self.assertEqual(
                client.post(
                    "/scope/authorizations", json=self.body(include=[])
                ).status_code,
                422,
            )
            r = client.post(
                "/scope/authorizations", json=self.body(notes="secret-note" * 200)
            )
            self.assertEqual(r.status_code, 422)
            self.assertNotIn("secret-note", r.text)
