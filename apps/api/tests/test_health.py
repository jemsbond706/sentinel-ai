import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from sentinel_api.main import app


class HealthTests(unittest.TestCase):
    def setUp(self):
        self.client = self.enterContext(TestClient(app))
        self.postgres = self.enterContext(patch("sentinel_api.main.postgres_is_ready"))
        self.redis = self.enterContext(patch("sentinel_api.main.redis_is_ready"))

    def test_liveness_does_not_contact_dependencies(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})
        self.postgres.assert_not_called()
        self.redis.assert_not_called()

    def test_ready_with_both_dependencies(self):
        self.postgres.return_value = self.redis.return_value = True
        response = self.client.get("/health/ready")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"status": "ready", "checks": {"postgres": "up", "redis": "up"}},
        )

    def test_unavailable_if_either_dependency_fails(self):
        for postgres, redis in ((False, True), (True, False), (False, False)):
            with self.subTest(postgres=postgres, redis=redis):
                self.postgres.return_value = postgres
                self.redis.return_value = redis
                response = self.client.get("/health/ready")
                self.assertEqual(response.status_code, 503)
                self.assertEqual(
                    response.json(),
                    {
                        "status": "unavailable",
                        "checks": {
                            "postgres": "up" if postgres else "down",
                            "redis": "up" if redis else "down",
                        },
                    },
                )


class SecurityHeaderTests(unittest.TestCase):
    def test_json_responses_are_locked_down_and_not_cors_readable(self):
        with TestClient(app) as client:
            response = client.get("/health", headers={"Origin": "https://evil.example"})
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertEqual(response.headers["x-frame-options"], "DENY")
        self.assertIn(
            "frame-ancestors 'none'", response.headers["content-security-policy"]
        )
        self.assertNotIn("access-control-allow-origin", response.headers)

    def test_errors_also_carry_headers(self):
        with TestClient(app) as client:
            response = client.get("/assets")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.headers["x-frame-options"], "DENY")
