import unittest
from unittest import mock
from uuid import uuid4

from sentinel_api import features


class FakeCursor:
    def __init__(self, rows):
        self._rows = rows

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        return self

    def fetchall(self):
        return self._rows


class FakeConnection:
    def __init__(self, rows):
        self._rows = rows

    def cursor(self, row_factory=None):
        return FakeCursor(self._rows)


class FeaturesTest(unittest.TestCase):
    def test_catalog_is_nonempty_with_known_zones(self):
        self.assertTrue(features.CATALOG)
        self.assertLessEqual(
            set(features.CATALOG.values()), {"system", "blue", "red", "ai"}
        )

    def test_core_modules_are_not_toggleable(self):
        for core in ("overview", "status", "alerts", "assets", "incidents", "siem"):
            self.assertNotIn(core, features.CATALOG)

    def test_state_defaults_to_all_enabled(self):
        state = features.state_for(FakeConnection([]), uuid4())
        self.assertEqual(set(state), set(features.CATALOG))
        self.assertTrue(all(state.values()))

    def test_state_reflects_overrides(self):
        rows = [
            {"feature": "threatMap", "enabled": False},
            {"feature": "pentest", "enabled": True},
        ]
        state = features.state_for(FakeConnection(rows), uuid4())
        self.assertFalse(state["threatMap"])
        self.assertTrue(state["pentest"])
        self.assertTrue(state["topology"])  # untouched stays enabled

    def test_state_ignores_unknown_stored_feature(self):
        rows = [{"feature": "not_a_module", "enabled": False}]
        state = features.state_for(FakeConnection(rows), uuid4())
        self.assertNotIn("not_a_module", state)

    def test_set_feature_rejects_unknown_key(self):
        with self.assertRaises(features.HTTPException) as caught:
            features.set_feature("nope", features.Toggle(enabled=False), mock.Mock())
        self.assertEqual(caught.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
