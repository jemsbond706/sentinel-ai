import unittest
from uuid import uuid4

from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError

from sentinel_api import platform
from sentinel_api.auth import Account, account
from sentinel_api.inventory import membership
from sentinel_api.main import app


def person(**flags) -> Account:
    return Account(id=uuid4(), username="person", **flags)


class OperatorGateTests(unittest.TestCase):
    def test_only_operators_pass(self):
        with self.assertRaises(HTTPException) as denied:
            platform.operator(person())
        self.assertEqual(denied.exception.status_code, 403)
        self.assertTrue(
            platform.operator(person(platform_operator=True)).platform_operator
        )

    def test_one_time_password_must_be_replaced_first(self):
        for gate in (platform.operator, lambda user: membership(None, user)):
            with self.assertRaises(HTTPException) as denied:
                gate(person(platform_operator=True, password_change_required=True))
            self.assertEqual(denied.exception.status_code, 403)
            self.assertEqual(
                denied.exception.detail, {"code": "password_change_required"}
            )

    def test_routes_refuse_non_operators_before_touching_the_database(self):
        app.dependency_overrides[account] = lambda: person()
        try:
            client = TestClient(app)
            self.assertEqual(client.get("/platform/overview").status_code, 403)
            response = client.post(
                "/platform/accounts", json={"username": "new-user", "role": "admin"}
            )
            self.assertEqual(response.status_code, 403)
        finally:
            app.dependency_overrides.clear()


class ValidationTests(unittest.TestCase):
    def test_account_input(self):
        self.assertEqual(
            platform.AccountInput(username="  Ali.Valiyev ").username, "ali.valiyev"
        )
        for bad in ("ab", "-start", "has space", "x" * 65):
            with self.assertRaises(ValidationError):
                platform.AccountInput(username=bad)
        with self.assertRaises(ValidationError):
            platform.AccountInput(username="valid-name", role="owner")
        with self.assertRaises(ValidationError):
            platform.AccountInput(username="valid-name", platform_operator=True)

    def test_patch_cannot_grant_operator(self):
        with self.assertRaises(ValidationError):
            platform.AccountPatch(platform_operator=True)

    def test_org_and_system_input(self):
        platform.OrgInput(slug="acme-bank", display_name="Acme Bank")
        for slug in ("A", "Acme", "-acme", "acme-", "a_b"):
            with self.assertRaises(ValidationError):
                platform.OrgInput(slug=slug, display_name="x")
        with self.assertRaises(ValidationError):
            platform.OrgInput(slug="acme", display_name="bad\x1bname")
        system = platform.SystemInput(
            name="Portal",
            kind="web_app",
            location="https://portal.internal",
            description="line\nnext",
        )
        self.assertEqual(system.environment, "production")
        with self.assertRaises(ValidationError):
            platform.SystemInput(name="x", kind="satellite", location="y")
        with self.assertRaises(ValidationError):
            platform.SystemInput(
                name="x", kind="other", location="y", description="\x00"
            )

    def test_one_time_password(self):
        values = {platform.one_time_password() for _ in range(50)}
        self.assertEqual(len(values), 50)
        self.assertTrue(all(len(v) == 20 and v.isalnum() for v in values))

    def test_validation_errors_do_not_echo_input(self):
        app.dependency_overrides[account] = lambda: person(platform_operator=True)
        try:
            response = TestClient(app).post(
                "/platform/accounts", json={"username": "secret value here"}
            )
            self.assertEqual(response.status_code, 422)
            self.assertNotIn("secret", response.text)
        finally:
            app.dependency_overrides.clear()


class PasswordChangeTests(unittest.TestCase):
    def test_new_password_rules(self):
        from sentinel_api.auth import PasswordInput

        with self.assertRaises(ValidationError):
            PasswordInput(current_password="x", new_password="short")
        PasswordInput(current_password="x", new_password="a-long-enough-password")


class PasswordRouteAuthTests(unittest.TestCase):
    def test_anonymous_password_change_is_401_not_422(self):
        client = TestClient(app)
        for body in (
            {},
            {"current_password": "x"},
            {"current_password": "x", "new_password": "y" * 20},
        ):
            self.assertEqual(client.post("/auth/password", json=body).status_code, 401)
