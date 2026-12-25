"""Shared answers: one computation for many readers, never across organizations, branches or rights."""

import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest import mock
from uuid import uuid4

from sentinel_api import cache


def who(org, units=None, **rights):
    return SimpleNamespace(
        org_id=org, units=units, matrix={m: frozenset(a) for m, a in rights.items()}
    )


class Cache(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(cache, "SECONDS", 30)
        patch.start()
        self.addCleanup(patch.stop)
        self.org, self.made = uuid4(), 0
        # Redis stands in memory; `store = None` is a Redis that does not answer.
        self.store: dict | None = {}
        client = SimpleNamespace(
            get=lambda k: self.store.get(k),
            set=lambda k, v, ex: self.store.update({k: v}),
        )
        shared = mock.patch.object(
            cache,
            "_shared",
            lambda work: None if self.store is None else work(client),
        )
        shared.start()
        self.addCleanup(shared.stop)

    def work(self, value=None):
        def make():
            self.made += 1
            return value or self.made

        return make

    def test_many_readers_cause_one_computation(self):
        start = threading.Barrier(12)

        def slow():
            self.made += 1
            time.sleep(0.1)
            return "answer"

        def read(_):
            start.wait()
            return cache.cached(who(self.org), "x", slow)

        with ThreadPoolExecutor(12) as pool:
            self.assertEqual(set(pool.map(read, range(12))), {"answer"})
        self.assertEqual(self.made, 1)

    def test_an_answer_never_crosses_organizations_branches_or_rights(self):
        a, b = uuid4(), uuid4()
        readers = [
            who(self.org, siem=("view",)),
            who(uuid4(), siem=("view",)),
            who(self.org, [a], siem=("view",)),
            who(self.org, [b], siem=("view",)),
            who(self.org, [], siem=("view",)),
            who(self.org, siem=("view", "export")),
            who(self.org),
        ]
        got = [cache.cached(r, "x", self.work()) for r in readers]
        self.assertEqual(len(set(got)), len(readers))
        # The same rights and branches in another order are the same reader.
        self.assertEqual(cache.cached(who(self.org, [b, a]), "y", self.work("q")), "q")
        self.assertEqual(cache.cached(who(self.org, [a, b]), "y", self.work("w")), "q")

    def test_shared_answers_still_keep_organizations_and_branches_apart(self):
        unit = uuid4()
        got = [
            cache.cached(r, "x", self.work(), shared=True)
            for r in (who(self.org), who(uuid4()), who(self.org, [unit]))
        ]
        self.assertEqual(len(set(got)), 3)
        self.assertEqual(
            cache.cached(
                who(self.org, siem=("view",)), "x", self.work("new"), shared=True
            ),
            got[0],
        )

    def test_a_change_drops_the_answers_of_that_organization_only(self):
        other = who(uuid4())
        mine = who(self.org)
        first, theirs = (
            cache.cached(mine, "x", self.work()),
            cache.cached(other, "x", self.work()),
        )
        cache.forget(self.org)
        self.assertNotEqual(cache.cached(mine, "x", self.work()), first)
        self.assertEqual(cache.cached(other, "x", self.work()), theirs)

    def test_a_change_made_by_another_process_is_noticed(self):
        me = who(self.org)
        first = cache.cached(me, "x", self.work())
        self.assertEqual(cache.cached(me, "x", self.work()), first)
        self.store[f"nazar:changed:{self.org}"] = "made elsewhere"
        self.assertNotEqual(cache.cached(me, "x", self.work()), first)

    def test_without_redis_the_process_still_notices_its_own_changes(self):
        self.store, me = None, who(self.org)
        first = cache.cached(me, "x", self.work())
        self.assertEqual(cache.cached(me, "x", self.work()), first)
        cache.forget(self.org)
        self.assertNotEqual(cache.cached(me, "x", self.work()), first)

    def test_an_answer_overtaken_by_a_change_is_not_kept(self):
        def during():
            cache.forget(self.org)
            return "old"

        self.assertEqual(cache.cached(who(self.org), "x", during), "old")
        self.assertEqual(cache.cached(who(self.org), "x", self.work("new")), "new")

    def test_a_failure_is_not_kept_and_the_next_reader_tries_again(self):
        def broken():
            raise RuntimeError

        with self.assertRaises(RuntimeError):
            cache.cached(who(self.org), "x", broken)
        self.assertEqual(cache.cached(who(self.org), "x", self.work("ok")), "ok")

    def test_answers_expire_and_their_number_is_limited(self):
        with (
            mock.patch.object(cache, "SECONDS", 0.05),
            mock.patch.object(cache, "MOST", 5),
        ):
            first = cache.cached(who(self.org), "x", self.work())
            time.sleep(0.07)
            self.assertNotEqual(cache.cached(who(self.org), "x", self.work()), first)
            for i in range(20):
                cache.cached(who(self.org), str(i), self.work())
            self.assertLessEqual(len(cache._kept), 5)

    def test_reading_does_not_count_as_a_change(self):
        self.assertFalse(cache.changes("dashboards", "view"))
        self.assertFalse(cache.changes("ai", "execute"))
        self.assertTrue(cache.changes("assets", "edit"))
        self.assertTrue(cache.changes("siem", "execute"))


if __name__ == "__main__":
    unittest.main()
