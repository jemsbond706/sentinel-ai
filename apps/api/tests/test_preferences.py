import unittest
from unittest import mock
from uuid import uuid4

from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError

from sentinel_api import preferences
from sentinel_api.auth import Account, account
from sentinel_api.main import app


def person(**flags) -> Account:
    return Account(id=uuid4(), username="person", **flags)


class InputTests(unittest.TestCase):
    def test_accepts_known_modes_and_themes(self):
        for mode in ("easy", "professional", "expert"):
            self.assertEqual(preferences.PreferencesInput(mode=mode).mode, mode)
        for theme in preferences.THEMES:
            self.assertEqual(preferences.PreferencesInput(theme=theme).theme, theme)

    def test_rejects_unknown_values_extra_fields_and_empty_bodies(self):
        for body in (
            {"mode": "admin"},
            {"mode": "EXPERT"},
            {"theme": "hacker"},
            {"theme": "cyberpunk;x=1"},
            {"mode": "easy", "platform_operator": True},
            {"theme": "graphite", "account_id": str(uuid4())},
            {},
        ):
            with self.assertRaises(ValidationError, msg=body):
                preferences.PreferencesInput(**body)

    def test_ten_themes(self):
        self.assertEqual(len(preferences.THEMES), 10)
        self.assertEqual(len(set(preferences.THEMES)), 10)


class EffectiveTests(unittest.TestCase):
    def test_own_choice_wins_over_the_assigned_mode(self):
        self.assertEqual(
            preferences.effective("easy", None, None),
            preferences.Preferences(mode="easy", mode_saved=False, theme=None),
        )
        self.assertEqual(
            preferences.effective("easy", "expert", "graphite"),
            preferences.Preferences(mode="expert", mode_saved=True, theme="graphite"),
        )

    def test_explicit_null_clears_a_field_and_omitted_fields_are_kept(self):
        cleared = preferences.PreferencesInput(mode=None)
        self.assertEqual(cleared.model_fields_set, {"mode"})
        self.assertEqual(
            preferences.PreferencesInput(theme="graphite").model_fields_set, {"theme"}
        )


class GateTests(unittest.TestCase):
    def test_one_time_password_must_be_replaced_first(self):
        with self.assertRaises(HTTPException) as denied:
            preferences.signed_in(person(password_change_required=True))
        self.assertEqual(denied.exception.status_code, 403)
        self.assertEqual(denied.exception.detail, {"code": "password_change_required"})

    def test_anonymous_callers_get_401_before_body_validation(self):
        client = TestClient(app)
        self.assertEqual(client.get("/preferences").status_code, 401)
        self.assertEqual(
            client.put("/preferences", json={"mode": "admin"}).status_code, 401
        )

    def test_invalid_bodies_are_refused_without_echoing_input(self):
        app.dependency_overrides[account] = lambda: person()
        try:
            with mock.patch.object(preferences, "connect_postgres") as connect:
                response = TestClient(app).put(
                    "/preferences", json={"theme": "<script>"}
                )
            self.assertEqual(response.status_code, 422)
            self.assertNotIn("<script>", response.text)
            connect.assert_not_called()
        finally:
            app.dependency_overrides.clear()

    def test_responses_are_not_cached(self):
        app.dependency_overrides[account] = lambda: person(mode="easy")
        connection = mock.MagicMock()
        connection.__enter__.return_value.execute.return_value.fetchone.return_value = (
            None,
            "graphite",
        )
        try:
            with mock.patch.object(
                preferences, "connect_postgres", return_value=connection
            ):
                response = TestClient(app).get("/preferences")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(
                response.json(),
                {"mode": "easy", "mode_saved": False, "theme": "graphite"},
            )
            self.assertEqual(response.headers["cache-control"], "no-store")
        finally:
            app.dependency_overrides.clear()


class LoginTests(unittest.TestCase):
    """Sign-in returns the saved theme and the effective mode (own choice over the assigned one)."""

    def sign_in(self, saved_mode, theme):
        from sentinel_api import auth, mfa

        assigned = "easy"
        row = (
            uuid4(),
            bytes(16),
            bytes(32),
            saved_mode or assigned,
            False,
            False,
            theme,
            None,
            "local",
            False,
        )
        connection = mock.MagicMock()
        connection.__enter__.return_value.execute.return_value.fetchone.return_value = (
            row
        )
        with (
            mock.patch.object(auth, "limit_attempts", return_value=False),
            # This account has no second factor (test_intelligence_live covers accounts that do).
            mock.patch.object(mfa, "required", return_value=False),
            mock.patch.object(auth, "check_password", return_value=True),
            mock.patch.object(auth, "connect_postgres", return_value=connection),
            mock.patch.object(auth, "connect_redis"),
            mock.patch.object(auth, "log_sign_in"),
        ):
            response = TestClient(app).post(
                "/auth/login", json={"username": "person", "password": "synthetic"}
            )
        self.assertEqual(response.status_code, 200)
        query = connection.__enter__.return_value.execute.call_args_list[0][0][0]
        self.assertIn("LEFT JOIN user_preferences", query)
        return response.json()

    def test_nothing_saved_falls_back_to_the_assigned_mode(self):
        body = self.sign_in(None, None)
        self.assertEqual(
            (body["mode"], body["mode_saved"], body["theme"]), ("easy", True, None)
        )

    def test_saved_mode_and_theme_come_back(self):
        body = self.sign_in("expert", "graphite")
        self.assertEqual(
            (body["mode"], body["mode_saved"], body["theme"]),
            ("expert", True, "graphite"),
        )


if __name__ == "__main__":
    unittest.main()
