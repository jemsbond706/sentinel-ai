"""NQL: parser, typed values, errors with positions, and that no typed text ever reaches the SQL string."""

import unittest

from sentinel_api import nql
from sentinel_api.nql import Bool, Field, Not, NqlError, Term

FIELDS = {
    f.name: f
    for f in (
        Field("event.severity", "keyword", "e.severity"),
        Field("event.message", "text", "e.message"),
        Field("source.ip", "ip", "e.src_ip"),
        Field("event.repeats", "number", "e.repeats"),
        Field("event.time", "date", "e.occurred_at"),
        Field("device.simulated", "bool", "a.simulated"),
    )
}


def sql(text):
    return nql.compile_query(text, FIELDS, ["e.name", "e.message"])


class Parse(unittest.TestCase):
    def test_precedence_and_implicit_and(self):
        node = nql.parse("a:1 OR b:2 AND NOT c:3")
        self.assertEqual(node.op, "OR")
        self.assertEqual(node.nodes[1].op, "AND")
        self.assertIsInstance(node.nodes[1].nodes[1], Not)
        self.assertEqual(nql.parse("a:1 b:2").op, "AND")
        self.assertEqual(nql.parse("(a:1 OR b:2) AND c:3").op, "AND")

    def test_examples_from_the_specification(self):
        for text in (
            'host.name:"FortiGate-201F"',
            "system.cpu.usage > 90",
            'event.category:"authentication"\n AND event.outcome:"failure"',
            'interface.name:"wan1" AND network.packet_loss > 2',
        ):
            self.assertIsNotNone(nql.parse(text), text)

    def test_value_lists_wildcards_and_free_text(self):
        node = nql.parse("x:(a OR b OR c)")
        self.assertIsInstance(node, Bool)
        self.assertEqual([t.value for t in node.nodes], ["a", "b", "c"])
        self.assertEqual(nql.parse("x:*").op, "exists")
        self.assertIsNone(nql.parse('"port scan"').field)
        self.assertIsInstance(
            nql.parse("order"), Term
        )  # `or` inside a word is not an operator
        self.assertEqual(nql.parse("x:fe80::1").value, "fe80::1")

    def test_errors_carry_a_code_and_position(self):
        for text, code in {
            "(a:1": "unclosed",
            'a:"x': "unclosed_quote",
            "a:": "missing_value",
            "a:1 AND": "incomplete",
            "a:1)": "unexpected",
            "a:(1 OR 2 AND 3)": "mixed_list",
            "x" * 2001: "too_long",
            "(" * 20 + "a" + ")" * 20: "too_deep",
            " ".join(["a:1"] * 61): "too_many",
        }.items():
            with self.assertRaises(NqlError, msg=text) as got:
                nql.parse(text)
            self.assertEqual(got.exception.code, code, text)
        with self.assertRaises(NqlError) as got:
            nql.parse("a:1 AND b:")
        self.assertEqual(got.exception.position, 10)


class Compile(unittest.TestCase):
    def test_types(self):
        self.assertEqual(
            sql("event.repeats >= 5"), ("e.repeats >= %(q0)s", {"q0": 5.0})
        )
        text, params = sql("source.ip:203.0.113.*")
        self.assertIn("<<=", text)
        self.assertEqual(params["q0"], "203.0.113.0/24")
        self.assertEqual(sql("source.ip:203.0.113.9/24")[1]["q0"], "203.0.113.0/24")
        self.assertEqual(sql("device.simulated:true")[1]["q0"], True)
        self.assertEqual(sql("event.severity:crit*")[1]["q0"], "crit%")
        self.assertEqual(sql('event.severity:"crit*"')[1]["q0"], "crit*")
        self.assertIn("ILIKE", sql("event.message:deny")[0])
        self.assertEqual(sql("")[0], "true")

    def test_typed_errors(self):
        for text, code in {
            "nope:1": "unknown_field",
            "source.ip:300.1.1.1": "bad_ip",
            "source.ip > 1.1.1.1": "not_comparable",
            "event.repeats:many": "bad_number",
            "event.repeats:nan": "bad_number",
            "event.time > yesterday": "bad_date",
            "device.simulated:maybe": "bad_value",
        }.items():
            with self.assertRaises(NqlError, msg=text) as got:
                sql(text)
            self.assertEqual(got.exception.code, code, text)

    def test_typed_text_is_always_a_parameter(self):
        for payload in (
            "'; DROP TABLE assets; --",
            "x' OR '1'='1",
            "%s %(o)s {x}",
            "$(rm -rf /)",
        ):
            text, params = sql('event.severity:"' + payload + '" OR "' + payload + '"')
            self.assertNotIn(payload, text)
            self.assertNotIn("DROP", text)
            self.assertIn(payload, params["q0"])

    def test_like_metacharacters_are_literal(self):
        self.assertEqual(sql('event.message:"100%_"')[1]["q0"], "%100\\%\\_%")

    def test_visual_filters_become_the_same_model(self):
        self.assertEqual(
            nql.filter_nql("event.severity", "in", ["high", "critical"], True),
            'NOT event.severity:("high" OR "critical")',
        )
        text = nql.filter_nql("event.severity", "is", 'a" OR x:"b', False)
        self.assertEqual(nql.parse(text).value, 'a" OR x:"b')


if __name__ == "__main__":
    unittest.main()
