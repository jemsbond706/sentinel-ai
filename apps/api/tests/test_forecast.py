import random
import unittest

from sentinel_api import forecast

LIMITS = {
    "low_critical": 10,
    "low_warning": 15,
    "high_warning": 30,
    "high_critical": 40,
}


def series(days, value):
    return [((h - days * 24) / 24, value(h)) for h in range(days * 24 + 1)]


class Forecast(unittest.TestCase):
    def test_little_data_gives_no_date(self):
        for days in (0, 1, 2):
            got = forecast.look_ahead(series(days, lambda h: h), LIMITS)
            self.assertEqual(got["state"], "little_data")
            self.assertNotIn("limit", got)
        self.assertEqual(forecast.look_ahead([], LIMITS)["state"], "little_data")

    def test_noise_and_a_daily_rhythm_are_not_a_trend(self):
        import math

        dice = random.Random(4)
        for value in (lambda h: 24 + dice.gauss(0, 1), lambda h: 24 + 3 * math.sin(h / 24 * 2 * math.pi), lambda h: 24.0):  # fmt: skip
            got = forecast.look_ahead(series(14, value), LIMITS)
            self.assertEqual(got["state"], "no_trend", got)

    def test_a_steady_rise_reaches_the_limit_inside_the_stated_margin(self):
        dice = random.Random(7)
        got = forecast.look_ahead(series(10, lambda h: 20 + h * 0.03 + dice.gauss(0, 0.2)), LIMITS)  # fmt: skip
        truth = (30 - 27.2) / 0.72
        self.assertEqual((got["state"], got["limit"]["key"]), ("trend", "high_warning"))
        self.assertTrue(got["limit"]["earliest"] <= truth <= got["limit"]["latest"], got["limit"])  # fmt: skip
        self.assertLess(got["error"], got["naive_error"])
        self.assertLessEqual(got["confidence"], 80)
        widths = [p["high"] - p["low"] for p in got["path"]]
        self.assertEqual(widths, sorted(widths), "the farther, the less sure")

    def test_a_fall_looks_at_the_low_limits_and_wild_readings_do_not_turn_it(self):
        got = forecast.look_ahead(series(10, lambda h: 999 if h % 50 == 7 else 40 - h * 0.08), LIMITS)  # fmt: skip
        self.assertEqual((got["state"], got["limit"]["key"]), ("trend", "low_warning"), got)  # fmt: skip


if __name__ == "__main__":
    unittest.main()
