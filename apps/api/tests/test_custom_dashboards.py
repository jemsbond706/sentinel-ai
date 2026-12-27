"""User-built dashboards: layout validation against the widget catalog (no database)."""

import unittest

from fastapi import HTTPException

from sentinel_api import custom_dashboards as cd


def _w(widget="posture", viz="gauge", size="md", id="w1"):
    return cd.Widget(id=id, widget=widget, viz=viz, size=size)


class Validate(unittest.TestCase):
    def test_accepts_known_widgets_and_viz(self):
        layout = [
            _w("posture", "gauge", id="a"),
            _w("events_timeline", "bars", id="b"),
            _w("attacks_severity", "donut", id="c"),
        ]
        out = cd._validate(layout)
        self.assertEqual(
            [w["widget"] for w in out],
            ["posture", "events_timeline", "attacks_severity"],
        )
        self.assertEqual(
            out[0], {"id": "a", "widget": "posture", "viz": "gauge", "size": "md"}
        )

    def test_rejects_unknown_widget(self):
        with self.assertRaises(HTTPException) as ctx:
            cd._validate([_w("secret_backdoor", "gauge")])
        self.assertEqual(ctx.exception.status_code, 422)

    def test_rejects_viz_not_allowed_for_widget(self):
        # posture may only be a gauge, never a donut.
        with self.assertRaises(HTTPException) as ctx:
            cd._validate([_w("posture", "donut")])
        self.assertEqual(ctx.exception.status_code, 422)

    def test_rejects_bad_size(self):
        with self.assertRaises(HTTPException):
            cd._validate([_w(size="enormous")])

    def test_rejects_duplicate_ids(self):
        with self.assertRaises(HTTPException) as ctx:
            cd._validate([_w(id="dup"), _w("events_timeline", "line", id="dup")])
        self.assertEqual(ctx.exception.status_code, 422)

    def test_empty_layout_is_fine(self):
        self.assertEqual(cd._validate([]), [])


class Catalog(unittest.TestCase):
    def test_every_widget_default_is_an_allowed_viz(self):
        for key, spec in cd.WIDGETS.items():
            self.assertIn(spec["default"], spec["viz"], key)

    def test_band_thresholds(self):
        self.assertEqual(cd._band(100), "healthy")
        self.assertEqual(cd._band(85), "healthy")
        self.assertEqual(cd._band(70), "attention")
        self.assertEqual(cd._band(59), "critical")
        self.assertEqual(cd._band(0), "critical")


class InputModel(unittest.TestCase):
    def test_layout_is_capped(self):
        from pydantic import ValidationError

        too_many = [
            {"id": f"w{i}", "widget": "posture", "viz": "gauge"}
            for i in range(cd.MAX_WIDGETS + 1)
        ]
        with self.assertRaises(ValidationError):
            cd.DashboardInput(name="x", layout=too_many)

    def test_unknown_field_rejected(self):
        from pydantic import ValidationError

        with self.assertRaises(ValidationError):
            cd.DashboardInput(name="x", layout=[], extra="nope")


if __name__ == "__main__":
    unittest.main()
