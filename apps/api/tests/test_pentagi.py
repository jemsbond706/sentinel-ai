import json
import os
import ssl
import unittest
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import httpx

from sentinel_api import pentagi, permissions
from sentinel_api.inventory import Membership


def payload(flows, total=None):
    return {
        "status": "success",
        "data": {"total": len(flows) if total is None else total, "flows": flows},
    }


class Bridge(unittest.IsolatedAsyncioTestCase):
    async def request(self, handler):
        return await pentagi.read_flows(
            "https://lab.invalid",
            "test-only",
            ssl.create_default_context(),
            httpx.MockTransport(handler),
        )

    async def test_fixed_read_only_call_and_minimal_response(self):
        def handler(request):
            self.assertEqual(request.method, "GET")
            self.assertEqual(request.url.host, "lab.invalid")
            self.assertEqual(request.url.path, "/api/v1/flows/")
            self.assertEqual(
                dict(request.url.params),
                {"page": "1", "pageSize": "25", "type": "init"},
            )
            self.assertEqual(request.headers["authorization"], "Bearer test-only")
            return httpx.Response(
                200,
                json=payload(
                    [
                        {
                            "id": 2**60,
                            "status": "running",
                            "title": "private",
                            "created_at": "2026-01-01T12:00:00+05:00",
                            "functions": {"private": "sensitive"},
                        }
                    ]
                ),
            )

        answer = await self.request(handler)
        self.assertEqual(
            answer,
            {
                "status": "connected",
                "total": 1,
                "flows": [
                    {
                        "id": str(2**60),
                        "status": "running",
                        "created_at": "2026-01-01T07:00:00+00:00",
                        "updated_at": None,
                    }
                ],
            },
        )

    async def test_redirect_is_never_followed(self):
        count = 0

        def handler(request):
            nonlocal count
            count += 1
            return httpx.Response(302, headers={"Location": "https://other.invalid"})

        self.assertEqual((await self.request(handler))["status"], "unavailable")
        self.assertEqual(count, 1)

    async def test_auth_failure_and_size_limit(self):
        self.assertEqual(
            (await self.request(lambda _: httpx.Response(403)))["status"], "auth_failed"
        )
        self.assertEqual(
            (
                await self.request(
                    lambda _: httpx.Response(
                        200, content=b"x" * (pentagi.MAX_BYTES + 1)
                    )
                )
            )["status"],
            "invalid_response",
        )

    async def test_bad_metadata(self):
        for row in (
            {"id": True, "status": "running"},
            {"id": 1, "status": "custom"},
            {"id": 1, "status": "finished", "created_at": "2026-01-01"},
        ):
            with self.subTest(row=row):
                answer = await self.request(
                    lambda _: httpx.Response(200, json=payload([row]))
                )
                self.assertEqual(answer["status"], "invalid_response")

    async def test_empty_valid(self):
        actual = await self.request(lambda _: httpx.Response(200, json=payload([])))
        self.assertEqual(actual, {"status": "connected", "total": 0, "flows": []})

    async def test_invalid_json_and_http_error(self):
        self.assertEqual(
            (await self.request(lambda _: httpx.Response(200, content=b"bad")))[
                "status"
            ],
            "invalid_response",
        )

        def failed(request):
            raise httpx.ConnectError("synthetic")

        self.assertEqual((await self.request(failed))["status"], "unavailable")

    async def test_tenant_units_and_disabled_are_fail_closed(self):
        org = uuid4()
        member = Membership(actor_id=uuid4(), org_id=org, role="admin")
        other = member.model_copy(update={"org_id": uuid4()})
        unit = member.model_copy(update={"units": [uuid4()]})
        with (
            patch.dict(
                os.environ,
                {"PENTAGI_ENABLED": "true", "PENTAGI_ORG_ID": str(org)},
                clear=True,
            ),
            patch.object(pentagi, "read_flows", new_callable=AsyncMock) as read,
        ):
            self.assertEqual(
                (await pentagi.overview(other))["status"], "not_configured"
            )
            self.assertEqual((await pentagi.overview(unit))["status"], "not_configured")
            with patch.dict(os.environ, {"PENTAGI_ENABLED": "false"}):
                self.assertEqual(
                    (await pentagi.overview(member))["status"], "not_configured"
                )
            read.assert_not_called()

    async def test_rate_limit(self):
        org = uuid4()
        member = Membership(actor_id=uuid4(), org_id=org, role="admin")
        with (
            patch.dict(
                os.environ,
                {
                    "PENTAGI_ENABLED": "true",
                    "PENTAGI_ORG_ID": str(org),
                    "PENTAGI_URL": "https://lab.invalid",
                    "PENTAGI_TOKEN": "test-only",
                },
                clear=True,
            ),
            patch.object(pentagi, "allowed", return_value=False),
            patch.object(pentagi, "read_flows", new_callable=AsyncMock) as read,
        ):
            self.assertEqual((await pentagi.overview(member))["status"], "rate_limited")
            read.assert_not_called()


class Validation(unittest.TestCase):
    def test_permission_and_no_write(self):
        self.assertEqual(permissions.required("GET", "/pentagi"), ("redteam", "view"))
        self.assertFalse(permissions.scope_aware("GET", "/pentagi"))
        self.assertIsNone(permissions.required("POST", "/pentagi"))
        self.assertEqual(
            [(r.path, r.methods) for r in pentagi.router.routes],
            [("/pentagi", {"GET"})],
        )

    def test_origin_validation(self):
        for origin in (
            "http://lab.invalid",
            "https://name:pass@lab.invalid",
            "https://lab.invalid/path",
            "https://lab.invalid?query=1",
            "https://lab.invalid#anchor",
            "https://lab.invalid:99999",
        ):
            with (
                self.subTest(origin=origin),
                patch.dict(
                    os.environ,
                    {
                        "PENTAGI_URL": origin,
                        "PENTAGI_TOKEN": "test-only",
                    },
                    clear=True,
                ),
            ):
                with self.assertRaises(ValueError):
                    pentagi.configuration()

    def test_inconsistent_totals(self):
        with self.assertRaises(ValueError):
            pentagi.sanitized(
                json.dumps(payload([{"id": 1, "status": "created"}], 0)).encode()
            )
