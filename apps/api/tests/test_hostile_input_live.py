"""Hostile text in every parameter and body field the API publishes: nothing may crash, leak an error or change shape.

The addresses, parameters and bodies come from the published schema, so a new route is covered the moment it exists.
Runs against a *_test database only; all data is synthetic.
"""

import json
import unittest
from uuid import uuid4

from tests import test_live
from tests.test_live import LIVE

if LIVE:
    from sentinel_api.main import app

TEXTS = (
    "'\"`;--\\",
    "%s%(x)s{0}{x}${x}",
    "a\x00b",
    "\ud7ff\U0010ffff\u202e",
    "<svg/onload=1>",
    "../../etc/x",
    "=1+1",
    "x" * 300,
)
# Words of a database, a stack or a path that no answer may contain.
SECRET = ("psycopg", "Traceback", "SELECT ", "INSERT ", "sentinel_api/", "syntax error")
NOT_CALLED = ("/auth/logout", "/auth/login", "/auth/password", "/collector-agent", "/ingest", "/activity", "/models")  # fmt: skip


@unittest.skipUnless(LIVE, "needs NAZAR_LIVE_TESTS=1 and a *_test database")
class Hostile(unittest.TestCase):
    person = classmethod(test_live.Live.person.__func__)
    call = test_live.Live.call

    @classmethod
    def setUpClass(cls):
        test_live.Live.setUpClass.__func__(cls)
        cls.schema = app.openapi()

    @classmethod
    def tearDownClass(cls):
        from tests.test_isolation_live import Isolation

        Isolation.tearDownClass.__func__(type("Sweep", (Isolation,), {k: v for k, v in cls.__dict__.items() if not k.startswith("_") and k not in ("setUpClass", "tearDownClass")}))  # fmt: skip

    def value(self, schema, text, depth=0):
        """A value that fits the schema wherever it can, with the hostile text in each string."""
        if "$ref" in schema:
            schema = self.schema["components"]["schemas"][schema["$ref"].split("/")[-1]]
        if depth > 6:
            return None
        if "const" in schema:
            return schema["const"]
        if "enum" in schema:
            return schema["enum"][0]
        for word in ("anyOf", "oneOf", "allOf"):
            if word in schema:
                return self.value(schema[word][0], text, depth + 1)
        kind = schema.get("type")
        if kind == "object":
            if "properties" in schema:
                return {k: self.value(v, text, depth + 1) for k, v in schema["properties"].items()}  # fmt: skip
            inner = schema.get("additionalProperties")
            return {text[:20]: self.value(inner, text, depth + 1)} if isinstance(inner, dict) else {}  # fmt: skip
        if kind == "array":
            return [self.value(schema.get("items", {}), text, depth + 1)] * max(schema.get("minItems", 1), 1)  # fmt: skip
        if kind in ("integer", "number"):
            return schema.get("minimum", schema.get("exclusiveMinimum", 0) + 1)
        if kind == "boolean":
            return True
        form = schema.get("format")
        if form == "uuid":
            return str(uuid4())
        if form == "date-time":
            return "2026-01-01T00:00:00Z"
        if form == "date":
            return "2026-01-01"
        return text[: schema.get("maxLength", 300)]

    def judge(self, got, where, bad):
        if got.status_code >= 500 and (
            got.status_code != 503 or "database" in got.text
        ):
            bad.append(f"{where} -> {got.status_code} {got.text[:120]}")
        for word in SECRET:
            if word in got.text and "json" in got.headers.get("content-type", "") and got.status_code >= 400:  # fmt: skip
                bad.append(f"{where} shows {word!r}")

    def sweep(self, methods):
        bad, calls = [], 0
        for path, item in self.schema["paths"].items():
            if path.startswith(NOT_CALLED):
                continue
            for method, op in item.items():
                if method not in methods:
                    continue
                body = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema")  # fmt: skip
                for text in TEXTS:
                    url, query = path, {}
                    for p in op.get("parameters", []):
                        v = self.value(p["schema"], text)
                        if p["in"] == "path":
                            safe = str(v) if p["schema"].get("format") == "uuid" else "x'\""  # fmt: skip
                            url = url.replace("{%s}" % p["name"], safe)
                        elif p["in"] == "query" and v is not None:
                            query[p["name"]] = v
                    sent = {"content": json.dumps(self.value(body, text))} if body else {}  # fmt: skip
                    try:
                        got = self.client.request(method.upper(), url, params=query, headers={**self.admin["h"], "content-type": "application/json"}, **sent)  # fmt: skip
                    except Exception as error:  # noqa: BLE001 - what a running server answers with 500
                        bad.append(
                            f"{method} {path} {text[:12]!a} raised {type(error).__name__}: {str(error)[:90]}"
                        )
                        continue
                    self.judge(got, f"{method} {path} {text[:12]!a}", bad)
                    calls += 1
        self.assertEqual(bad, [], "\n" + "\n".join(bad[:60]))
        return calls

    def test_reading(self):
        self.assertGreater(self.sweep({"get"}), 500)

    def test_writing(self):
        self.assertGreater(self.sweep({"post", "put", "patch"}), 500)


if __name__ == "__main__":
    unittest.main()
