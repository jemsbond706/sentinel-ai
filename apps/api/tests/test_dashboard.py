import unittest

from sentinel_api.dashboard_api import PENALTIES, posture


class PostureTests(unittest.TestCase):
    def test_clean_organization_scores_100(self):
        result = posture({})
        self.assertEqual((result["score"], result["grade"]), (100, "good"))
        self.assertEqual(
            [f["key"] for f in result["factors"]], [p[0] for p in PENALTIES]
        )
        self.assertTrue(all(f["penalty"] == 0 for f in result["factors"]))

    def test_penalties_are_capped_per_factor(self):
        result = posture({"high_vulns": 100})
        factor = next(f for f in result["factors"] if f["key"] == "high_vulns")
        self.assertEqual((factor["count"], factor["penalty"]), (100, 16))
        self.assertEqual((result["score"], result["grade"]), (84, "fair"))

    def test_grades_and_floor(self):
        self.assertEqual(posture({"critical_vulns": 1})["grade"], "good")  # 90
        self.assertEqual(
            posture({"kev": 2, "critical_vulns": 1})["grade"], "fair"
        )  # 100 - 30 - 10 = 60
        self.assertEqual(
            posture({"kev": 2, "critical_vulns": 2})["grade"], "poor"
        )  # 50
        everything = {key: 1000 for key, _, _ in PENALTIES}
        self.assertEqual(posture(everything)["score"], 0)

    def test_none_counts_are_zero(self):
        self.assertEqual(posture({"kev": None, "attackers": 3})["score"], 94)


if __name__ == "__main__":
    unittest.main()
