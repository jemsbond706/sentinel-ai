import unittest
from datetime import date, timedelta

from sentinel_api.assurance_queue import queue_page

TODAY = date(2026, 1, 15)


def record(i, risk="high", standing="not_met", due=None, retest=None, result=None):
    return {
        "id": str(i),
        "standard": "owasp-top10",
        "control_id": "A01",
        "subject": f"Fixture {i}",
        "asset": None,
        "owner": None,
        "standing": standing,
        "risk": risk,
        "due_on": due,
        "retest_on": retest,
        "retest_result": result,
        "evidence": ["not returned"],
    }


class AssessmentQueue(unittest.TestCase):
    def test_risk_then_overdue_then_state_and_stable_ties(self):
        yesterday = TODAY - timedelta(days=1)
        rows = [
            record(5, "medium", due=yesterday),
            record(4, due=yesterday, standing="partly"),
            record(2, due=yesterday),
            record(3, due=yesterday),
            record(1, "critical"),
            record(6),
        ]
        result = queue_page(rows, TODAY, 1, 50)
        self.assertEqual([r["id"] for r in result["items"]], list("123465"))
        self.assertTrue(result["items"][1]["overdue"])
        self.assertFalse(result["items"][0]["overdue"])
        self.assertNotIn("evidence", result["items"][0])

    def test_filters_and_page_bounds(self):
        rows = [record(i) for i in range(1, 10)]
        rows.extend((record(10, "low"), record(11, standing="met")))
        first = queue_page(rows, TODAY, 1, 4, "high")
        second = queue_page(rows, TODAY, 2, 4, "high")
        last = queue_page(rows, TODAY, 99, 4, "high")
        self.assertEqual((first["total"], first["pages"], last["page"]), (9, 3, 3))
        self.assertEqual(
            [r["id"] for p in (first, second, last) for r in p["items"]],
            list("123456789"),
        )
        match = queue_page(rows, TODAY, 1, 4, "low", "not_met", "FIXTURE 10")
        self.assertEqual([r["id"] for r in match["items"]], ["10"])
        empty = queue_page(rows, TODAY, 2, 4, state="outdated")
        self.assertEqual(empty, {"items": [], "total": 0, "page": 1, "pages": 1})

    def test_retest_and_approval_are_actionable_but_exceptions_are_not(self):
        yesterday = TODAY - timedelta(days=1)
        rows = [
            record(1, standing="retest_due", retest=yesterday),
            record(2, standing="waiting_approval", retest=yesterday, result="passed"),
            record(3, standing="exception"),
            record(4, standing="met"),
            record(5, standing="outdated"),
        ]
        items = queue_page(rows, TODAY, 1, 20)["items"]
        self.assertEqual([r["id"] for r in items], ["1", "5", "2"])
        self.assertTrue(items[0]["overdue"])
        self.assertIsNone(items[-1]["deadline"])
