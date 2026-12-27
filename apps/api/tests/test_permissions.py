"""The permission matrix: every route has a rule, and roles hold what the product promises (no database)."""

import unittest

from fastapi.routing import APIRoute

from sentinel_api import permissions as p
from sentinel_api.main import app


def routes():
    """(method, path, dependency names) of every API route."""

    def names(dependant, out):
        for child in dependant.dependencies:
            out.add(getattr(child.call, "__name__", ""))
            names(child, out)
        return out

    for route in app.routes:
        if isinstance(route, APIRoute):
            for method in route.methods - {"HEAD"}:
                yield method, route.path, names(route.dependant, set())


def can(role, module, action):
    return action in p.ROLES[role][2].get(module, ())


class Coverage(unittest.TestCase):
    def test_every_organization_route_has_a_permission(self):
        missing = [
            f"{m} {path}"
            for m, path, deps in routes()
            if "membership" in deps and not p.required(m, path)
        ]
        self.assertEqual(missing, [])

    def test_only_known_routes_work_without_an_organization_role(self):
        # A new route outside this list must depend on `Member`, or be added here on purpose.
        open_routes = {
            path
            for _, path, deps in routes()
            if not deps & {"membership", "operator", "account"}
        }
        self.assertEqual(
            open_routes,
            {
                "/auth/login",
                "/auth/me",
                "/auth/logout",
                "/health",
                "/health/ready",
                "/ingest/{connector_id}",
                "/collector-agent/enroll",
                "/collector-agent/tasks",
                "/collector-agent/results",
            },
        )

    def test_changes_are_never_covered_by_a_view_permission(self):
        harmless = (
            "/telegram",
            "/discover",
            "/dashboards/{board_id}/",
            "/dashboards/panels",
            "/scope/check",
            "/automation/preview",
        )
        for method, path, deps in routes():
            if (
                method != "GET"
                and "membership" in deps
                and not path.startswith(harmless)
            ):
                self.assertNotEqual(
                    p.required(method, path)[1], "view", f"{method} {path}"
                )

    def test_unknown_routes_and_roles_get_nothing(self):
        self.assertIsNone(p.required("GET", "/something-new"))
        self.assertEqual(p.matrix_of("no_such_role", "viewer", None), {})
        self.assertEqual(p.matrix_of("no_such_role", "admin", None), {})


class Roles(unittest.TestCase):
    def test_every_assignable_role_is_well_formed(self):
        # 25 in the specification; Super Administrator is the platform operator flag (server CLI only).
        self.assertEqual(len(p.ROLES), 25)
        for key, (mode, board, matrix) in p.ROLES.items():
            self.assertIn(mode, ("easy", "professional", "expert"), key)
            self.assertTrue(board.startswith("tpl:"), key)
            for module, actions in matrix.items():
                self.assertIn(module, p.MODULES, key)
                self.assertLessEqual(set(actions), set(p.ACTIONS), key)
                self.assertIn("view", actions, f"{key}.{module}")

    def test_only_the_administrator_manages_people_and_settings(self):
        for role in p.ROLES:
            self.assertEqual(can(role, "iam", "manage"), role == "org_admin", role)
            self.assertEqual(
                can(role, "settings", "configure"), role == "org_admin", role
            )
            self.assertEqual(can(role, "audit", "delete"), role == "org_admin", role)

    def test_monitoring_operator(self):
        may = [
            ("monitoring", "acknowledge"),
            ("discover", "search"),
            ("incidents", "create"),
            ("incidents", "edit"),
            ("incidents", "assign"),
        ]
        may_not = [
            ("monitoring", "configure"),
            ("incidents", "resolve"),
            ("assets", "edit"),
            ("collectors", "configure"),
            ("datasources", "configure"),
            ("logs", "configure"),
        ]
        self.assertTrue(all(can("monitoring_operator", *x) for x in may))
        self.assertFalse(any(can("monitoring_operator", *x) for x in may_not))

    def test_leaders_decide_but_do_not_configure(self):
        for role in ("director", "deputy_director"):
            self.assertTrue(can(role, "approvals", "approve"))
            for module, actions in p.ROLES[role][2].items():
                self.assertFalse(
                    set(actions) & {"configure", "manage", "delete", "edit"}, module
                )

    def test_the_tester_never_approves_the_scope(self):
        self.assertTrue(can("red_team", "redteam", "execute"))
        self.assertFalse(can("red_team", "redteam", "approve"))

    def test_the_auditor_reads_and_changes_nothing(self):
        for module, actions in p.ROLES["auditor"][2].items():
            self.assertLessEqual(set(actions), {"view", "search", "export"}, module)

    def test_personal_limits_only_take_away(self):
        full = p.matrix_of("soc_l3", "viewer", None)
        less = p.restrict(full, ["siem", "iam", "ai"], False, False)
        self.assertEqual(set(less), {"siem"})
        self.assertNotIn("export", less["siem"])

    def test_custom_matrix(self):
        self.assertEqual(
            p.clean_matrix({"siem": ["export"]}), {"siem": ["view", "export"]}
        )
        for bad in ({}, {"nope": ["view"]}, {"siem": ["fly"]}, {"siem": "view"}, []):
            with self.assertRaises(ValueError):
                p.clean_matrix(bad)
        self.assertFalse(p.covers({"siem": {"view"}}, {"siem": ["view", "export"]}))


if __name__ == "__main__":
    unittest.main()
