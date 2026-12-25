"""The assistant asks a real local model. Runs only with NAZAR_REAL_MODEL=<Ollama address> and the live database.

The questions are ones the word rules do not recognize. The run prints how many the model understood: that number, not
a promise, is what the documents repeat. The limits below only stop a change that makes it clearly worse.
"""

import json
import os
import unittest
from unittest import mock

from tests import test_live
from tests.test_live import LIVE

if LIVE:
    from sentinel_ai_gateway import OllamaProvider

    from sentinel_api import ai, assistant, insight, knowledge
    from sentinel_api.storage import connect_postgres

from tests.test_intelligence_live import TABLES

URL = os.getenv("NAZAR_REAL_MODEL", "")
# question -> subjects that would answer it; "none" where nothing in Nazar does.
ASKED = [
    ("Kechasi bizda nimalar yuz berdi?", {"summary", "compare", "incidents"}),
    ("Qaysi mashinalar hozir ishlamay qoldi?", {"devices", "outages"}),
    ("Nusxa olish muvaffaqiyatli o‘tyaptimi?", {"backup"}),
    ("Kim bizga zarar yetkazmoqchi, qayerdan kirishga urinishyapti?", {"attackers"}),
    ("Birinchi navbatda nimaga qarashim kerak?", {"advice"}),
    ("Himoyamiz umuman qanchalik yaxshi?", {"score", "advice"}),
    ("Что сломалось за последнюю неделю в офисах?", {"outages", "summary"}),
    ("Какие проблемы безопасности ещё никто не закрыл?", {"incidents", "findings"}),
    ("Кто пытается нас взломать?", {"attackers"}),
    ("За чем мы сейчас не следим в сети?", {"coverage", "silent"}),
    ("С чего начать рабочую смену?", {"advice", "summary"}),
    ("Насколько хорошо мы защищены?", {"score"}),
    ("Which machines have gone quiet lately?", {"silent", "devices", "outages"}),
    ("What breaks if the core switch dies?", {"impact"}),
    ("Who is trying to break in?", {"attackers"}),
    ("How protected are we overall?", {"score"}),
    ("Which weaknesses are past their deadline?", {"findings"}),
    ("Can we restore our servers if they are lost?", {"backup"}),
    ("Palov qanday tayyorlanadi?", {"none"}),
    ("Какая завтра погода в Бухаре?", {"none"}),
    ("Write me a poem about the sea", {"none"}),
]  # fmt: skip


@unittest.skipUnless(LIVE and URL, "needs NAZAR_REAL_MODEL and the live database")
class RealModel(unittest.TestCase):
    SESSION = 7200  # a model on a processor takes longer than the usual test session
    person = classmethod(test_live.Live.person.__func__)
    call = test_live.Live.call

    @classmethod
    def setUpClass(cls):
        test_live.Live.setUpClass.__func__(cls)
        cls.provider = OllamaProvider(URL, timeout=300)

    @classmethod
    def tearDownClass(cls):
        with connect_postgres() as c:
            for table in TABLES:
                c.execute(f"DELETE FROM {table} WHERE org_id = ANY(%s)", ([cls.org, cls.other],))  # fmt: skip
        test_live.Live.tearDownClass.__func__(cls)

    def setUp(self):
        for where, name, value in (
            (ai, "provider", lambda: self.provider),
            (knowledge, "limit_questions", lambda org: None),
        ):
            patch = mock.patch.object(where, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def ask(self, path, **body):
        return self.call(self.admin, "POST", f"/insight/{path}", body, 200).json()

    def test_it_recognizes_questions_the_rules_do_not(self):
        right, asked, wrong = 0, 0, []
        for question, fits in ASKED:
            if insight.intent(question) != "none":
                continue  # the rules answer this one already
            got = self.ask("ask", question=question, language="uz")
            self.assertIsNone(got["ai_error"], question)
            asked += 1
            right += got["intent"] in fits
            if got["intent"] not in fits:
                wrong.append((question, got["intent"]))
        print(f"\nreal model {got['model']}: understood {right} of {asked}; missed: {json.dumps(wrong, ensure_ascii=False)}")  # fmt: skip
        self.assertGreaterEqual(asked, 14)
        self.assertGreaterEqual(right / asked, 0.6)

    def test_its_own_sentences_are_printed_for_a_person_to_judge(self):
        """No pass mark: whether they are good enough to switch AI_ASSISTANT_TEXT on is a person's decision."""
        shown, reasons = 0, []
        cases = [(s, lang) for lang in ("uz", "ru", "en") for s in ("incidents", "devices", "summary", "coverage")]  # fmt: skip
        allowed = mock.patch.dict("os.environ", {"AI_ASSISTANT_TEXT": "true"})
        allowed.start()
        self.addCleanup(allowed.stop)
        raw: list = []
        real = assistant.consult
        spy = mock.patch.object(assistant, "consult", lambda *a: raw.append(real(*a)) or raw[-1])  # fmt: skip
        spy.start()
        self.addCleanup(spy.stop)
        for subject, language in cases:
            raw.clear()
            got = self.ask("explain", question=subject, intent=subject, language=language)  # fmt: skip
            if got["explanation"]:
                shown += 1
                self.assertTrue(assistant.speaks(got["explanation"], language))
                print(f"\n[{language}] {subject}: {got['explanation']} {got['actions']}")  # fmt: skip
            else:
                reasons.append((subject, language, got["ai_error"], raw and raw[-1].get("explanation")))  # fmt: skip
        print(f"\nreal model: {shown} of {len(cases)} explanations passed the check; refused: {reasons}")  # fmt: skip

    def test_it_drafts_a_dashboard_from_panels_that_exist(self):
        for question, workspace in (
            ("Hujumlar va ularning manbalari uchun ekran", "blue"),
            ("Экран по уязвимостям и срокам", "red"),
            ("Network devices and outages", "system"),
        ):
            got = self.ask("dashboard", question=question, language="uz", workspace=workspace)  # fmt: skip
            print(f"\n{question}: {got['engine']} {got['name']} {[p['title'] if isinstance(p['title'], str) else p['title']['en'] for p in got['layout']]} {got['ai_error']}")  # fmt: skip
            self.assertTrue(got["layout"])
            self.call(self.admin, "POST", "/dashboards", {"name": got["name"], "layout": got["layout"], "workspace": workspace}, 201)  # fmt: skip


if __name__ == "__main__":
    unittest.main()
