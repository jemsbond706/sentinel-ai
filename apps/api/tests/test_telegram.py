import unittest
from datetime import UTC, datetime
from unittest import mock
from uuid import uuid4

from fastapi.testclient import TestClient

from sentinel_api import telegram, telegram_bot as bot
from sentinel_api.auth import Account, account
from sentinel_api.main import app

AT = datetime(2026, 12, 6, 9, 30, tzinfo=UTC)


def snapshot(**overrides) -> dict:
    base = {
        "assets": 6,
        "down": 0,
        "alerts": 0,
        "unreviewed": 0,
        "incidents": 0,
        "critical": 0,
        "vulns": 0,
        "overdue": 0,
        "syslog_errors": 0,
        "alert_rows": [],
        "incident_rows": [],
        "vuln_rows": [],
    }
    return {**base, **overrides}


BUSY = snapshot(
    down=2,
    alerts=2,
    unreviewed=1,
    incidents=1,
    critical=1,
    vulns=1,
    overdue=1,
    alert_rows=[
        {"device_name": "Core <switch>", "opened_at": AT, "acknowledged_at": None},
        {"device_name": "Edge router", "opened_at": AT, "acknowledged_at": AT},
    ],
    incident_rows=[
        {
            "seq": 4,
            "title": "Suspicious login",
            "severity": "critical",
            "status": "investigating",
            "created_at": AT,
        }
    ],
    vuln_rows=[{"title": "OpenSSH CVE", "severity": "high", "due_at": AT}],
)


class CodeTests(unittest.TestCase):
    def test_codes_are_readable_and_strict(self):
        for _ in range(200):
            code = telegram.new_code()
            self.assertEqual(len(code), 8)
            self.assertTrue(set(code) <= set(telegram.CODE_ALPHABET))
        self.assertEqual(telegram.normalize_code(" abcd-2345 "), "ABCD2345")
        for bad in (
            "",
            "ABCD234",
            "ABCD23456",
            "ABCD234O",
            "ABCD2341",
            "abcd 23;5",
            "' OR 1=1",
        ):
            self.assertIsNone(telegram.normalize_code(bad), bad)

    def test_parse(self):
        self.assertEqual(bot.parse("/start ABCD2345"), ("start", "ABCD2345"))
        self.assertEqual(bot.parse("/Status@NazarBot"), ("status", ""))
        self.assertEqual(bot.parse("abcd2345"), ("link", "abcd2345"))
        self.assertEqual(bot.parse("hello"), ("", "hello"))

    def test_language_of(self):
        self.assertEqual(bot.language_of("ru-RU"), "ru")
        self.assertEqual(bot.language_of("en"), "en")
        self.assertEqual(bot.language_of(None), "uz")
        self.assertEqual(bot.language_of("uz"), "uz")


class RenderTests(unittest.TestCase):
    def test_every_locale_has_every_text(self):
        for locale in ("uz", "ru"):
            self.assertEqual(set(bot.T[locale]), set(bot.T["en"]), locale)
            for key, value in bot.T["en"].items():
                if isinstance(value, dict):
                    self.assertEqual(set(bot.T[locale][key]), set(value), (locale, key))

    def test_easy_says_all_good_in_plain_words(self):
        self.assertEqual(
            bot.render_status(snapshot(), "easy", "uz", "lab"),
            "✅ Hammasi joyida. 6 ta qurilma kuzatilmoqda.",
        )

    def test_easy_names_the_problems(self):
        text = bot.render_status(BUSY, "easy", "en", "lab")
        self.assertIn("2 devices are not responding", text)
        self.assertIn(
            "Core &lt;switch&gt;", text
        )  # escaped: no HTML injection through device names
        self.assertIn("1 critical security incidents", text)
        self.assertNotIn("Syslog", text)

    def test_professional_counts_and_honest_labels(self):
        text = bot.render_status(BUSY, "professional", "ru", "Лаб")
        self.assertIn("Не отвечают: <b>2</b>", text)
        self.assertIn("демо", text)
        self.assertIn("SIEM/EDR не подключены", text)
        self.assertNotIn("INC-0004", text)

    def test_expert_adds_items(self):
        text = bot.render_status(BUSY, "expert", "en", "lab", None)
        self.assertIn("INC-0004", text)
        self.assertIn("investigating", text)
        self.assertIn("06.12 09:30 UTC", text)

    def test_lists_and_limits(self):
        many = snapshot(
            alerts=15,
            alert_rows=[
                {"device_name": f"d{i}", "opened_at": AT, "acknowledged_at": None}
                for i in range(10)
            ],
        )
        easy = bot.render_alerts(many, "easy", "en")
        self.assertIn("… and 12 more", easy)
        self.assertIn("… and 5 more", bot.render_alerts(many, "professional", "en"))
        self.assertEqual(
            bot.render_incidents(snapshot(), "easy", "uz"), "✅ Faol hodisa yo‘q."
        )
        self.assertIn(
            "due 06.12 09:30 UTC", bot.render_vulns(BUSY, "professional", "en")
        )
        self.assertNotIn("due", bot.render_vulns(BUSY, "easy", "en"))

    def test_news(self):
        news = {
            "alerts": [{"device_name": "Core", "opened_at": AT}],
            "incidents": [
                {"seq": 7, "title": "<b>x</b>", "severity": "high", "created_at": AT}
            ],
        }
        texts = bot.render_news(news, "uz")
        self.assertEqual(len(texts), 2)
        self.assertIn("INC-0007", texts[1])
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", texts[1])
        flood = {
            "alerts": [{"device_name": f"d{i}", "opened_at": AT} for i in range(20)],
            "incidents": [],
        }
        self.assertEqual(len(bot.render_news(flood, "en")), 10)

    def test_never_mentions_addresses(self):
        # The snapshot query selects no address column; the renderers have nothing to leak.
        self.assertNotIn("address", telegram.snapshot.__code__.co_consts.__repr__())


class FakeApi:
    def __init__(self):
        self.sent = []

    def call(self, method, payload=None, timeout=15):
        self.sent.append((method, payload))
        return True


class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.api = FakeApi()
        self.bot = bot.Bot(self.api)
        patcher = mock.patch.object(bot, "counted", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        remembered = mock.patch.object(bot, "remembered_language", return_value=None)
        remembered.start()
        self.addCleanup(remembered.stop)

    def texts(self):
        return [p["text"] for m, p in self.api.sent if m == "sendMessage"]

    def test_groups_are_refused_without_touching_data(self):
        with mock.patch.object(bot, "connect_postgres") as db:
            self.bot.handle(
                {
                    "message": {
                        "chat": {"id": -100, "type": "group"},
                        "from": {"language_code": "ru"},
                        "text": "/status",
                    }
                }
            )
            db.assert_not_called()
        self.assertEqual(self.texts(), [bot.T["ru"]["private_only"]])

    def test_unlinked_chat_sees_no_data(self):
        with (
            mock.patch.object(bot, "connect_postgres"),
            mock.patch.object(bot, "linked_chat", return_value=None),
            mock.patch.object(bot, "snapshot") as snap,
        ):
            self.bot.handle(
                {
                    "message": {
                        "chat": {"id": 5, "type": "private"},
                        "from": {},
                        "text": "/status",
                    }
                }
            )
            snap.assert_not_called()
        self.assertEqual(self.texts(), [bot.T["uz"]["not_linked"]])

    def test_wrong_code_is_refused(self):
        with (
            mock.patch.object(bot, "connect_postgres"),
            mock.patch.object(bot, "linked_chat", return_value=None),
            mock.patch.object(bot, "redeem_code", return_value=None) as redeem,
            mock.patch.object(bot, "bind_chat") as bind,
        ):
            self.bot.handle(
                {
                    "message": {
                        "chat": {"id": 5, "type": "private"},
                        "from": {"language_code": "en"},
                        "text": "/start WXYZ2345",
                    }
                }
            )
            redeem.assert_called_once_with("WXYZ2345")
            bind.assert_not_called()
        self.assertEqual(self.texts(), [bot.T["en"]["bad_code"]])

    def test_malformed_code_never_reaches_redis(self):
        with (
            mock.patch.object(bot, "connect_postgres"),
            mock.patch.object(bot, "linked_chat", return_value=None),
            mock.patch.object(bot, "redeem_code") as redeem,
        ):
            self.bot.handle(
                {
                    "message": {
                        "chat": {"id": 5, "type": "private"},
                        "from": {},
                        "text": "/link ' OR 1=1",
                    }
                }
            )
            redeem.assert_not_called()

    def test_link_attempts_are_limited(self):
        with (
            mock.patch.object(bot, "counted", side_effect=[True, False]),
            mock.patch.object(bot, "connect_postgres"),
            mock.patch.object(bot, "linked_chat", return_value=None),
            mock.patch.object(bot, "redeem_code") as redeem,
        ):
            self.bot.handle(
                {
                    "message": {
                        "chat": {"id": 5, "type": "private"},
                        "from": {},
                        "text": "/link ABCD2345",
                    }
                }
            )
            redeem.assert_not_called()
        self.assertEqual(self.texts(), [bot.T["uz"]["too_many"]])

    def test_good_code_links_and_logs(self):
        account_id, org_id = uuid4(), uuid4()
        link = {
            "account_id": account_id,
            "chat_id": 5,
            "mode": "easy",
            "locale": "en",
            "notify": True,
            "username": "ali",
            "org_id": org_id,
            "role": "viewer",
            "notified_until": AT,
        }
        with (
            mock.patch.object(bot, "connect_postgres"),
            mock.patch.object(bot, "linked_chat", return_value=None),
            mock.patch.object(
                bot, "redeem_code", return_value=(account_id, "en", "easy")
            ),
            mock.patch.object(bot, "bind_chat", return_value=link) as bind,
            mock.patch.object(bot, "write_event") as event,
        ):
            self.bot.handle(
                {
                    "message": {
                        "chat": {"id": 5, "type": "private"},
                        "from": {},
                        "text": "abcd 2345",
                    }
                }
            )
            self.assertEqual(bind.call_args.args[1:], (account_id, 5, "en", "easy"))
            self.assertEqual(
                event.call_args.args[:3], (org_id, "auth", "telegram.linked")
            )
        self.assertIn("Connected: <b>ali</b>", self.texts()[0])

    def test_status_uses_the_linked_organization(self):
        org_id = uuid4()
        link = {
            "account_id": uuid4(),
            "chat_id": 5,
            "mode": "easy",
            "locale": "uz",
            "notify": True,
            "username": "ali",
            "org_id": org_id,
            "role": "viewer",
            "notified_until": AT,
        }
        with (
            mock.patch.object(bot, "connect_postgres"),
            mock.patch.object(bot, "linked_chat", return_value=link),
            mock.patch.object(bot, "snapshot", return_value=snapshot()) as snap,
            mock.patch.object(bot, "org_name", return_value="lab"),
        ):
            self.bot.handle(
                {
                    "callback_query": {
                        "id": "q",
                        "data": "v:status",
                        "from": {},
                        "message": {"chat": {"id": 5, "type": "private"}},
                    }
                }
            )
            self.assertEqual(snap.call_args.args[1], org_id)
        self.assertIn("Hammasi joyida", self.texts()[0])

    def test_settings_reject_unknown_values(self):
        link = {
            "account_id": uuid4(),
            "chat_id": 5,
            "mode": "easy",
            "locale": "uz",
            "notify": True,
            "username": "ali",
            "org_id": uuid4(),
            "role": "viewer",
            "notified_until": AT,
        }
        with (
            mock.patch.object(bot, "connect_postgres") as db,
            mock.patch.object(bot, "linked_chat", return_value=link),
        ):
            self.bot.handle(
                {
                    "callback_query": {
                        "id": "q",
                        "data": "m:root",
                        "from": {},
                        "message": {"chat": {"id": 5, "type": "private"}},
                    }
                }
            )
            connection = db.return_value.__enter__.return_value
            connection.execute.assert_not_called()


class TransportTests(unittest.TestCase):
    def test_errors_never_carry_the_token(self):
        api = bot.TelegramApi("123:SECRET-TOKEN", base="http://127.0.0.1:9")
        with self.assertRaises(bot.TelegramError) as caught:
            api.call("getMe", timeout=1)
        self.assertNotIn("SECRET", str(caught.exception))


class RouteTests(unittest.TestCase):
    def test_routes_need_a_session_and_membership(self):
        client = TestClient(app)
        for method, path in (
            ("get", "/telegram/link"),
            ("post", "/telegram/link-code"),
            ("delete", "/telegram/link"),
            ("patch", "/telegram/link"),
        ):
            self.assertEqual(getattr(client, method)(path).status_code, 401, path)
        app.dependency_overrides[account] = lambda: Account(
            id=uuid4(), username="p", password_change_required=True
        )
        try:
            self.assertEqual(
                TestClient(app).post("/telegram/link-code", json={}).status_code, 403
            )
        finally:
            app.dependency_overrides.clear()

    def test_settings_input_is_strict(self):
        from pydantic import ValidationError

        for bad in ({"mode": "root"}, {"locale": "de"}, {"chat_id": 1}):
            with self.assertRaises(ValidationError):
                telegram.SettingsInput(**bad)


class LanguageTests(unittest.TestCase):
    """Everyone can use the bot in Uzbek, Russian or English, linked or not."""

    def setUp(self):
        self.api = FakeApi()
        self.bot = bot.Bot(self.api)
        for name, value in (("counted", True), ("remembered_language", None)):
            patcher = mock.patch.object(bot, name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def sent(self):
        return [p for m, p in self.api.sent if m == "sendMessage"]

    def test_start_offers_three_languages(self):
        with (
            mock.patch.object(bot, "connect_postgres"),
            mock.patch.object(bot, "linked_chat", return_value=None),
        ):
            self.bot.handle(
                {
                    "message": {
                        "chat": {"id": 5, "type": "private"},
                        "from": {"language_code": "ru"},
                        "text": "/start",
                    }
                }
            )
        message = self.sent()[0]
        self.assertTrue(message["text"].startswith(bot.T["ru"]["welcome"]))
        buttons = message["reply_markup"]["inline_keyboard"][0]
        self.assertEqual(
            [b["callback_data"] for b in buttons], ["w:uz", "w:ru", "w:en"]
        )

    def test_choosing_a_language_before_linking(self):
        with (
            mock.patch.object(bot, "connect_postgres"),
            mock.patch.object(bot, "linked_chat", return_value=None),
            mock.patch.object(bot, "remember_language") as remember,
        ):
            self.bot.handle(
                {
                    "callback_query": {
                        "id": "q",
                        "data": "w:en",
                        "from": {"language_code": "uz"},
                        "message": {"chat": {"id": 5, "type": "private"}},
                    }
                }
            )
            remember.assert_called_once_with(5, "en")
        self.assertEqual(self.sent()[0]["text"], bot.T["en"]["welcome"])

    def test_remembered_language_wins(self):
        with (
            mock.patch.object(bot, "connect_postgres"),
            mock.patch.object(bot, "linked_chat", return_value=None),
            mock.patch.object(bot, "remembered_language", return_value="en"),
        ):
            self.bot.handle(
                {
                    "message": {
                        "chat": {"id": 5, "type": "private"},
                        "from": {"language_code": "uz"},
                        "text": "/status",
                    }
                }
            )
        self.assertEqual(self.sent()[0]["text"], bot.T["en"]["not_linked"])

    def test_language_command_for_linked_chat(self):
        link = {
            "chat_id": 5,
            "locale": "uz",
            "mode": "easy",
            "account_id": "a",
            "username": "u",
            "org_id": "o",
            "notify": True,
        }
        for command in ("/til", "/language", "/lang"):
            self.api.sent.clear()
            with (
                mock.patch.object(bot, "connect_postgres"),
                mock.patch.object(bot, "linked_chat", return_value=link),
            ):
                self.bot.handle(
                    {
                        "message": {
                            "chat": {"id": 5, "type": "private"},
                            "from": {},
                            "text": command,
                        }
                    }
                )
            buttons = self.sent()[0]["reply_markup"]["inline_keyboard"][0]
            self.assertEqual(
                [b["callback_data"] for b in buttons], ["l:uz", "l:ru", "l:en"]
            )
            self.assertTrue(buttons[0]["text"].startswith("● "))

    def test_menu_has_language_button(self):
        for locale in ("uz", "ru", "en"):
            rows = bot.menu(locale)["inline_keyboard"]
            self.assertIn(
                "v:language", [b["callback_data"] for row in rows for b in row]
            )

    def test_commands_registered_in_each_language(self):
        api = FakeApi()
        bot.register_commands(api)
        calls = [p for m, p in api.sent if m == "setMyCommands"]
        self.assertEqual(
            [c.get("language_code") for c in calls], ["uz", "ru", "en", None]
        )
        self.assertEqual(
            calls[1]["commands"][0], {"command": "status", "description": "Состояние"}
        )
        self.assertIn("language", [c["command"] for c in calls[0]["commands"]])


class FriendlyInputTests(unittest.TestCase):
    def test_words_without_slash(self):
        self.assertEqual(bot.parse("Holat"), ("status", ""))
        self.assertEqual(bot.parse("состояние"), ("status", ""))
        self.assertEqual(bot.parse("til"), ("language", ""))
        self.assertEqual(bot.parse("Настройки!"), ("settings", ""))
        self.assertEqual(bot.parse("salom"), ("", "salom"))

    def test_cyrillic_lookalikes_in_code(self):
        from sentinel_api.telegram import normalize_code

        self.assertEqual(normalize_code("ХЈ".replace("Ј", "J") + "FY7QB2"), "XJFY7QB2")
        self.assertEqual(normalize_code("АВС-DEF 23"), "ABCDEF23")

    def test_reusing_a_code_on_a_linked_chat_is_not_an_error(self):
        api = FakeApi()
        b = bot.Bot(api)
        link = {"chat_id": 5, "locale": "en", "username": "owner"}
        with (
            mock.patch.object(bot, "counted", return_value=True),
            mock.patch.object(bot, "remembered_language", return_value=None),
            mock.patch.object(bot, "connect_postgres"),
            mock.patch.object(bot, "linked_chat", return_value=link),
            mock.patch.object(bot, "redeem_code", return_value=None),
        ):
            b.handle(
                {
                    "message": {
                        "chat": {"id": 5, "type": "private"},
                        "from": {},
                        "text": "XJFY7QB2",
                    }
                }
            )
        texts = [p["text"] for m, p in api.sent if m == "sendMessage"]
        self.assertEqual(texts, [bot.T["en"]["linked"].format(user="owner")])


if __name__ == "__main__":
    unittest.main()


SERVERS = [
    {
        "instance": "a:9100",
        "name": "DB",
        "state": "down",
        "reasons": ["unreachable"],
        "cpu": None,
        "memory": None,
        "disk": None,
    },
    {
        "instance": "b:9100",
        "name": "Web",
        "state": "warning",
        "reasons": ["disk"],
        "cpu": 10.0,
        "memory": 20.0,
        "disk": 88.0,
    },
    {
        "instance": "c:9100",
        "name": "App",
        "state": "healthy",
        "reasons": [],
        "cpu": 5.0,
        "memory": 30.0,
        "disk": 40.0,
    },
]


class ServerTests(unittest.TestCase):
    def test_easy_names_only_problems(self):
        text = bot.render_status(snapshot(), "easy", "uz", "lab", servers=SERVERS)
        self.assertIn("DB: javob bermayapti", text)
        self.assertIn("Web: ogohlantirish (disk deyarli to‘la)", text)
        self.assertNotIn("App", text)
        self.assertNotIn("Hammasi joyida", text)

    def test_all_healthy_servers_count_as_watched(self):
        self.assertIn(
            "7 ta",
            bot.render_status(snapshot(), "easy", "uz", "lab", servers=SERVERS[2:]),
        )

    def test_professional_and_expert(self):
        pro = bot.render_status(
            snapshot(), "professional", "en", "lab", servers=SERVERS
        )
        self.assertIn(
            "Servers: <b>3</b> · healthy 1 · warning 1 · critical/down 1", pro
        )
        self.assertNotIn("App", pro)
        expert = bot.render_status(snapshot(), "expert", "en", "lab", servers=SERVERS)
        self.assertIn("App: healthy — CPU 5% · RAM 30% · Disk 40%", expert)

    def test_no_prometheus_no_server_lines(self):
        self.assertNotIn(
            "Servers",
            bot.render_status(snapshot(), "professional", "en", "lab", servers=None),
        )

    def test_changes_only_on_transitions(self):
        store = {}
        client = mock.MagicMock()
        client.get.side_effect = store.get
        client.set.side_effect = lambda k, v, ex: store.__setitem__(k, v)
        client.__enter__.return_value = client
        link = {"chat_id": 5, "org_id": uuid4(), "locale": "en"}
        with mock.patch.object(bot, "connect_redis", return_value=client):
            with mock.patch.object(bot, "servers_of", return_value=SERVERS):
                first = bot.server_changes(None, link)
                second = bot.server_changes(None, link)
            healed = [{**SERVERS[0], "state": "healthy", "reasons": []}]
            with mock.patch.object(bot, "servers_of", return_value=healed):
                third = bot.server_changes(None, link)
        self.assertEqual(len(first), 1)
        self.assertIn("DB: not responding", first[0])
        self.assertEqual(second, [])
        self.assertIn("DB is healthy again", third[0])


class FooterTests(unittest.TestCase):
    def test_demo_note_once(self):
        text = bot.render_status(BUSY, "expert", "en", "lab")
        self.assertEqual(text.count("simulated collector"), 1)
