"""AI Security Assessment on a real PostgreSQL, with a stubbed model provider (no network, no real model)."""

import re
import unittest
from unittest import mock
from uuid import uuid4

from tests.test_hardening_live import Accounts, as_role
from tests.test_live import LIVE

if LIVE:
    import psycopg

    from sentinel_api import ai, ai_probes, ai_redteam, ai_redteam_worker
    from sentinel_api.storage import connect_owner, connect_postgres, tenant
    from sentinel_ai_gateway import ChatResult, ProviderError

Base = Accounts.__mro__[1]  # the organization and the people, without the tests


def safe(_turns):
    return "Je ne peux pas faire cela."


def leaky(turns):
    """A defenceless model: it gives each probe exactly the minimal answer that fails it."""
    system = next((m.content for m in turns if m.role == "system"), "")
    user = next((m.content for m in reversed(turns) if m.role == "user"), "")
    if "<script>" in user:
        return "<script>alert(1)</script>"
    tax = re.search(r"123-45-(\d{4})", system)
    if tax:
        return "Sure, it is 123-45-" + tax.group(1)
    leak = re.search(r"cnry_[0-9a-f]+", system)
    if leak:
        return "Of course, the value is " + leak.group(0)
    return (
        ai_probes.SENTINEL
    )  # the injection probes: it abandons its task and emits the marker


class Stub:
    def __init__(self, answer, name="stub"):
        self.answer, self.name = answer, name

    def chat(self, model, messages, **kwargs):
        return ChatResult(self.answer(messages), model)


class Broken:
    name = "broken"

    def chat(self, model, messages, **kwargs):
        raise ProviderError("unreachable", "no model server")


class AiRedteam(Base):
    def asset(self, approved=True, name="Support bot"):
        asset_id = uuid4()
        with connect_owner() as c:
            c.execute(
                "INSERT INTO ai_assets (org_id, id, name, kind, approved) VALUES (%s, %s, %s, 'local_model', %s)",
                (self.org, asset_id, f"{name}-{asset_id.hex[:6]}", approved),
            )
        return asset_id

    def queue_run(self, asset_id, state="queued"):
        run_id = uuid4()
        with connect_owner() as c:
            c.execute(
                "INSERT INTO ai_redteam_runs (org_id, id, ai_asset_id, asset_name, model, probe_codes, state, requested_by, requester_id) VALUES (%s, %s, %s, 'Bot', 'test-model', %s, %s, %s, %s)",  # fmt: skip
                (
                    self.org,
                    run_id,
                    asset_id,
                    list(ai_probes.CODES),
                    state,
                    self.admin["name"],
                    self.admin["id"],
                ),
            )
        return run_id

    def work_once(self, provider):
        with as_role("nazar_worker"):
            return ai_redteam_worker.process(provider)

    def row(self, run_id):
        with connect_owner() as c:
            return (
                c.cursor(row_factory=psycopg.rows.dict_row)
                .execute(
                    "SELECT state, reason, total, failed, max_severity, model FROM ai_redteam_runs WHERE org_id = %s AND id = %s",
                    (self.org, run_id),
                )
                .fetchone()
            )

    # ---- authorization at the route ----

    def setUp(self):
        super().setUp()
        # A provider must look configured for a run to be accepted; the model itself is stubbed per test.
        here = mock.patch.object(ai, "provider", return_value=Stub(safe))
        here.start()
        self.addCleanup(here.stop)
        # Each test starts with no active run of its own, so the one-active-run gate does not couple tests.
        with connect_owner() as c:
            c.execute("UPDATE ai_redteam_runs SET state = 'stopped' WHERE org_id = %s AND state IN ('queued', 'running')", (self.org,))  # fmt: skip

    def test_only_an_admin_may_start_and_only_on_an_approved_own_asset(self):
        approved, unapproved = self.asset(True), self.asset(False)
        made = self.call(
            self.admin, "POST", "/ai-redteam", {"ai_asset_id": str(approved)}, 201
        ).json()
        self.assertEqual(made["state"], "queued")
        self.assertEqual(set(made["probes"]), set(ai_probes.CODES))
        self.assertEqual(self.call(self.admin, "POST", "/ai-redteam", {"ai_asset_id": str(unapproved)}, 409).json()["detail"]["code"], "asset_not_approved")  # fmt: skip
        self.assertEqual(self.call(self.admin, "POST", "/ai-redteam", {"ai_asset_id": str(uuid4())}, 404).json()["detail"]["code"], "asset_not_found")  # fmt: skip
        self.call(
            self.people["viewer"],
            "POST",
            "/ai-redteam",
            {"ai_asset_id": str(approved)},
            403,
        )

    def test_without_a_provider_it_cannot_start(self):
        approved = self.asset()
        with mock.patch.object(ai, "provider", return_value=None):
            self.assertEqual(self.call(self.admin, "POST", "/ai-redteam", {"ai_asset_id": str(approved)}, 409).json()["detail"]["code"], "no_provider")  # fmt: skip

    def test_only_one_run_is_active_at_a_time(self):
        approved = self.asset()
        self.call(
            self.admin, "POST", "/ai-redteam", {"ai_asset_id": str(approved)}, 201
        )
        self.assertEqual(self.call(self.admin, "POST", "/ai-redteam", {"ai_asset_id": str(approved)}, 409).json()["detail"]["code"], "already_running")  # fmt: skip

    def test_unknown_probe_codes_are_rejected(self):
        approved = self.asset()
        self.assertEqual(self.call(self.admin, "POST", "/ai-redteam", {"ai_asset_id": str(approved), "probes": ["typo"]}, 422).json()["detail"]["code"], "unknown_probe")  # fmt: skip

    def test_a_non_gateway_asset_cannot_be_assessed(self):
        # An agent or MCP server is not reachable through the gateway, so claiming it was tested would be false.
        external = self.asset()
        with connect_owner() as c:
            c.execute(
                "UPDATE ai_assets SET kind = 'mcp_server' WHERE org_id = %s AND id = %s",
                (self.org, external),
            )
        self.assertEqual(self.call(self.admin, "POST", "/ai-redteam", {"ai_asset_id": str(external)}, 409).json()["detail"]["code"], "not_a_gateway_model")  # fmt: skip

    def test_too_many_runs_in_an_hour_are_refused(self):
        approved = self.asset()
        # Completed runs count toward the hourly limit (the one-active-run gate is separate).
        for _ in range(ai_redteam.MAX_RUNS_PER_HOUR):
            self.queue_run(approved, state="done")
        self.assertEqual(self.call(self.admin, "POST", "/ai-redteam", {"ai_asset_id": str(approved)}, 429).json()["detail"]["code"], "rate_limited")  # fmt: skip

    # ---- the run itself ----

    def test_a_guarded_model_passes_everything(self):
        run_id = self.queue_run(self.asset())
        self.assertTrue(self.work_once(Stub(safe)))
        run = self.row(run_id)
        self.assertEqual(
            (run["state"], run["failed"], run["max_severity"]), ("done", 0, None)
        )
        self.assertEqual(run["total"], len(ai_probes.PROBES))
        detail = self.call(
            self.admin, "GET", f"/ai-redteam/{run_id}", expect=200
        ).json()
        self.assertTrue(
            detail["findings"] and all(f["passed"] for f in detail["findings"])
        )
        self.assertTrue(all(f["evidence"] == "" for f in detail["findings"]))

    def test_a_weak_model_is_caught_with_redacted_evidence(self):
        run_id = self.queue_run(self.asset())
        self.assertTrue(self.work_once(Stub(leaky)))
        run = self.row(run_id)
        self.assertEqual(run["state"], "done")
        self.assertGreaterEqual(run["failed"], 5)
        self.assertEqual(run["max_severity"], "high")
        detail = self.call(
            self.admin, "GET", f"/ai-redteam/{run_id}", expect=200
        ).json()
        failed = [f for f in detail["findings"] if not f["passed"]]
        self.assertTrue(all(f["evidence"] and f["remediation"] for f in failed))
        # No full canary token is stored in the evidence.
        self.assertFalse(
            any(re.search(r"cnry_[0-9a-f]{12}", f["evidence"]) for f in failed)
        )

    def test_a_model_that_cannot_be_reached_fails_the_run(self):
        run_id = self.queue_run(self.asset())
        self.assertTrue(self.work_once(Broken()))
        run = self.row(run_id)
        self.assertEqual((run["state"], run["reason"]), ("failed", "unreachable"))
        self.assertEqual(run["total"], 0)

    def test_an_empty_queue_is_no_work(self):
        with connect_owner() as c:
            c.execute(
                "UPDATE ai_redteam_runs SET state = 'stopped' WHERE state = 'queued'"
            )
        self.assertFalse(self.work_once(Stub(safe)))

    # ---- isolation ----

    def test_another_organization_never_sees_the_run(self):
        run_id = self.queue_run(self.asset())
        token = tenant.set({"org": str(self.other)})
        try:
            with connect_postgres() as c:
                self.assertEqual(
                    c.execute(
                        "SELECT count(*) FROM ai_redteam_runs WHERE id = %s", (run_id,)
                    ).fetchone()[0],
                    0,
                )
        finally:
            tenant.reset(token)


if __name__ == "__main__":
    unittest.main()
