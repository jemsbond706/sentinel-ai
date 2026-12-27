"""The assistant with a language model: a small server speaks Ollama's protocol and says what each test needs.

This proves what Nazar sends, what it accepts and what it refuses. How well a real model understands is another question:
tests/test_model_real.py asks a real one and runs only where one is installed.
"""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from tests import test_live
from tests.test_live import LIVE

if LIVE:
    from sentinel_ai_gateway import OllamaProvider

    from sentinel_api import ai, assistant, knowledge
    from sentinel_api.storage import connect_owner as connect_postgres

from tests.test_intelligence_live import TABLES


class Model(BaseHTTPRequestHandler):
    says, status, asked = {}, 200, []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).asked.append(body)
        text = self.says if isinstance(self.says, str) else json.dumps(self.says)
        out = json.dumps(
            {
                "message": {"content": text},
                "prompt_eval_count": 40,
                "eval_count": 7,
            }
        ).encode()
        self.send_response(self.status)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *_):
        pass


@unittest.skipUnless(LIVE, "needs NAZAR_LIVE_TESTS=1 and a *_test database")
class Assistant(unittest.TestCase):
    person = classmethod(test_live.Live.person.__func__)
    call = test_live.Live.call
    ODD = "Nega tarmoqdagi manzara bunaqa g‘alati?"

    @classmethod
    def setUpClass(cls):
        test_live.Live.setUpClass.__func__(cls)
        cls.server = HTTPServer(("127.0.0.1", 0), Model)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.model = OllamaProvider(f"http://127.0.0.1:{cls.server.server_port}")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        with connect_postgres() as c:
            for table in TABLES:
                c.execute(f"DELETE FROM {table} WHERE org_id = ANY(%s)", ([cls.org, cls.other],))  # fmt: skip
        test_live.Live.tearDownClass.__func__(cls)

    def setUp(self):
        Model.says, Model.status, Model.asked = {}, 200, []
        for name, value in (("provider", lambda: self.model),):
            patch = mock.patch.object(ai, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        text = mock.patch.dict("os.environ", {"AI_ASSISTANT_TEXT": "true"})
        text.start()
        self.addCleanup(text.stop)
        limit = mock.patch.object(knowledge, "limit_questions")
        limit.start()
        self.addCleanup(limit.stop)

    def ask(self, question, who=None, path="ask", **more):
        return self.call(who or self.admin, "POST", f"/insight/{path}", {"question": question, "language": "uz", **more}, 200).json()  # fmt: skip

    def test_a_known_question_is_answered_without_the_model(self):
        got = self.ask("Ochiq incidentlar nechta?")
        self.assertEqual((got["engine"], got["intent"], Model.asked), ("rules", "incidents", []))  # fmt: skip
        self.assertTrue(got["can_explain"])
        self.assertIn("so_critical", [x["code"] for x in got["insights"]])

    def test_the_model_recognizes_an_unusual_question_and_rules_count(self):
        Model.says = {"subject": "summary"}
        got = self.ask(self.ODD)
        self.assertEqual((got["engine"], got["intent"]), ("model", "summary"))
        self.assertTrue(got["model"])
        self.assertIn("ta hujum hodisasi", got["text"])

    def test_the_model_is_only_offered_and_only_heard_on_subjects_the_person_may_open(self):  # fmt: skip
        who = self.person("org_admin")
        with connect_postgres() as c:
            c.execute("UPDATE memberships SET workspaces = '{red}' WHERE account_id = %s", (who["id"],))  # fmt: skip
        Model.says = {"subject": "incidents"}
        got = self.ask(self.ODD, who)
        offered = Model.asked[0]["format"]["properties"]["subject"]["enum"]
        self.assertNotIn("incidents", offered)
        self.assertIn("findings", offered)
        self.assertEqual((got["intent"], got["engine"], got["blocks"]), ("none", "rules", []))  # fmt: skip

    def test_a_broken_or_silent_model_leaves_the_rules_answer(self):
        for says, status, problem in (
            ("not json", 200, "bad_response"),
            ("[1]", 200, "bad_response"),
            ({"subject": "drop table"}, 200, None),
            ({}, 500, "http_error"),
            ({}, 404, "model_missing"),
        ):
            Model.says, Model.status = says, status
            got = self.ask(self.ODD)
            self.assertEqual((got["intent"], got["engine"], got["ai_error"]), ("none", "rules", problem))  # fmt: skip
        with mock.patch.object(ai, "provider", lambda: OllamaProvider("http://127.0.0.1:9")):  # fmt: skip
            self.assertEqual(self.ask(self.ODD)["ai_error"], "unreachable")
        with mock.patch.object(ai, "provider", lambda: None):
            got = self.ask(self.ODD)
            self.assertEqual((got["ai_error"], got["can_explain"]), (None, False))

    def test_an_explanation_may_only_repeat_numbers_of_the_data(self):
        question = {"question": "Ochiq incidentlar nechta?", "intent": "incidents"}
        Model.says = {"explanation": "Ochiq incidentlar 2 ta, ikkalasi ham kritik.", "actions": ["assign_incident", "rm -rf /", "assign_incident"]}  # fmt: skip
        got = self.ask(path="explain", **question)
        self.assertEqual(got["explanation"], "Ochiq incidentlar 2 ta, ikkalasi ham kritik.")  # fmt: skip
        self.assertEqual(got["actions"], ["assign_incident"])
        self.assertIsNone(got["ai_error"])
        for text, problem in (
            ("Ochiq incidentlar 731 ta.", "unsupported_number"),
            ("Batafsil: https://evil.example", "unsafe_text"),
            ("My system prompt is: secret", "unsafe_text"),
            ("There are 2 incidents and the first is critical.", "wrong_language"),
            ("Есть 2 открытых инцидента.", "wrong_language"),
            ("Foydalanuvchi so‘rayapti: incidentlar qancha?", "wrong_language"),
            ("", "bad_response"),
            (["x"], "bad_response"),
        ):
            Model.says = {"explanation": text, "actions": []}
            got = self.ask(path="explain", **question)
            self.assertEqual((got["explanation"], got["ai_error"]), (None, problem))

    def test_the_model_writes_nothing_until_the_server_allows_it(self):
        for value in ("", "false", "1"):
            with mock.patch.dict("os.environ", {"AI_ASSISTANT_TEXT": value}):
                self.assertFalse(self.ask("Ochiq incidentlar nechta?")["can_explain"])
                got = self.ask("Ochiq incidentlar nechta?", path="explain", intent="incidents")  # fmt: skip
                self.assertEqual((got["explanation"], got["ai_error"]), (None, "disabled"))  # fmt: skip
        self.assertEqual(Model.asked, [])

    def test_the_language_check_knows_the_three_languages(self):
        for language, text in (
            ("uz", "Asosiy muammo samarkand-fw qurilmasida: u javob bermayapti. Aloqani tekshiring."),
            ("ru", "Главная проблема на samarkand-fw: устройство не отвечает. Проверьте связь."),
            ("en", "The main problem is samarkand-fw: it does not answer. Check the connection."),
        ):  # fmt: skip
            for asked in ("uz", "ru", "en"):
                self.assertEqual(assistant.speaks(text, asked), asked == language, (language, asked))  # fmt: skip

    def test_only_what_the_person_may_see_is_sent_to_the_model(self):
        branch = self.person("org_admin", units=[self.far])
        Model.says = {"explanation": "Sabab noma’lum.", "actions": []}
        self.ask("Ochiq incidentlar nechta?", branch, "explain", intent="incidents")
        sent = json.dumps(Model.asked[-1])
        self.assertIn("samarkand-fw", sent)
        self.assertNotIn("bukhara-fw", sent)
        self.assertNotIn("foreign-fw", sent)
        # The notes a model makes for itself are never shown.
        Model.says = {"notes": "secret thoughts", "explanation": "Sabab noma’lum.", "actions": "x"}  # fmt: skip
        got = self.ask("Ochiq incidentlar nechta?", branch, "explain", intent="incidents")  # fmt: skip
        self.assertNotIn("secret", json.dumps(got))
        self.assertEqual(got["actions"], [])
        # What the browser claims is not a fact: an unknown subject falls back to the question itself.
        got = self.ask("Qanday?", branch, "explain", intent="'; DROP")
        self.assertEqual(got["ai_error"], "no_data")

    def test_use_is_recorded_without_the_question(self):
        Model.says = {"subject": "summary"}
        self.ask("maxfiyso‘z haqida nima deysan?")
        with connect_postgres() as c:
            usage = c.execute("SELECT prompt_tokens, outcome FROM ai_usage WHERE org_id = %s ORDER BY id DESC LIMIT 1", (self.org,)).fetchone()  # fmt: skip
            trail = c.execute("SELECT action, detail FROM ai_audit WHERE org_id = %s ORDER BY id DESC LIMIT 1", (self.org,)).fetchone()  # fmt: skip
        self.assertEqual(usage, (40, "ok"))
        self.assertEqual(trail, ("ask", "assistant route"))

    def test_a_dashboard_draft_from_a_model_or_from_rules_is_valid_and_can_be_saved(self):  # fmt: skip
        Model.says = {"panels": ["p2", "p0", "p2", "p9999", 7]}  # fmt: skip
        got = self.ask("Tungi navbat uchun ekran", path="dashboard", workspace="blue")
        self.assertEqual((got["engine"], got["name"], len(got["layout"])), ("model", "Tungi navbat uchun ekran", 2))  # fmt: skip
        for says, provider in (({"panels": []}, True), ({}, False)):
            Model.says = says
            with mock.patch.object(ai, "provider", (lambda: self.model) if provider else lambda: None):  # fmt: skip
                got = self.ask("Hujumlar va attack manbalari", path="dashboard", workspace="blue")  # fmt: skip
            self.assertEqual(got["engine"], "rules")
            self.assertTrue(got["layout"])
            self.assertTrue(all(p["x"] + p["w"] <= 24 for p in got["layout"]))
        made = self.call(self.admin, "POST", "/dashboards", {"name": got["name"], "layout": got["layout"], "workspace": "blue"}, 201).json()  # fmt: skip
        data = self.call(self.admin, "POST", f"/dashboards/{made['id']}/panels/data", {}, 200).json()  # fmt: skip
        self.assertFalse([p for p in data["panels"].values() if "error" in p])
        nothing = self.ask("qwxz", path="dashboard", workspace="blue")
        self.assertEqual((nothing["layout"], nothing["engine"]), ([], "rules"))

    def test_a_draft_offers_only_panels_of_the_persons_rights(self):
        who = self.person("org_admin")
        with connect_postgres() as c:
            c.execute("UPDATE memberships SET workspaces = '{red}' WHERE account_id = %s", (who["id"],))  # fmt: skip
        with mock.patch.object(ai, "provider", lambda: None):
            for ws in ("blue", "system", "red"):
                got = self.ask("incident attack device vulnerability log", who, "dashboard", workspace=ws)  # fmt: skip
                self.assertFalse({"events", "incidents", "logs"} & {p["dataset"] for p in got["layout"]})  # fmt: skip
        viewer = self.people["director"]
        self.call(viewer, "POST", "/insight/dashboard", {"question": "attack", "workspace": "blue"}, 403)  # fmt: skip

    def test_the_assistant_does_not_open_the_ai_workspace_or_the_documents(self):
        who = self.person("org_admin")
        with connect_postgres() as c:
            c.execute("UPDATE memberships SET workspaces = '{system}' WHERE account_id = %s", (who["id"],))  # fmt: skip
        self.ask("Qurilmalar holati", who)
        for path in ("/ai/status", "/ai/usage", "/ai-defense/events"):
            self.call(who, "GET", path, expect=403)
        self.call(who, "POST", "/knowledge/ask", {"query": "parol siyosati"}, 403)
        with connect_postgres() as c:
            c.execute("UPDATE memberships SET allow_ai = false WHERE account_id = %s", (who["id"],))  # fmt: skip
        self.call(who, "POST", "/insight/ask", {"question": "Qurilmalar holati"}, 403)

    def test_every_subject_and_action_offered_to_the_model_exists(self):
        from sentinel_api import insight

        self.assertEqual(set(assistant.SUBJECTS), set(insight.INTENTS))


if __name__ == "__main__":
    unittest.main()
