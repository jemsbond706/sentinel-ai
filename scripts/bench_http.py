"""P50/P95/P99 of the pages' requests against a running test instance, over real HTTP. Synthetic data only.

    BENCH_USER=... BENCH_PASSWORD=... python scripts/bench_http.py http://127.0.0.1:8000 [users] [rounds]

Each user asks every address `rounds` times in a random order; nothing is written and no other host is contacted.
"""

import http.client
import json
import os
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

PATHS = ["/alert-groups", "/alert-groups?state=all&page=3", "/datacenter", "/forecasts", "/schedule", "/assurance", "/exercises", "/passport?size=50", "/coverage", "/twin", "/purple/blue", "/insight/advice", "/investigations", "/incidents", "/assets?limit=50"]  # fmt: skip


def main() -> None:
    base = urlsplit(sys.argv[1])
    if base.hostname not in ("127.0.0.1", "localhost"):
        sys.exit("only a local test instance")
    users, rounds = (int(x) for x in (sys.argv[2:4] + ["20", "10"])[:2])

    def ask(line, method, path, token=None, body=None):
        line.request(method, path, json.dumps(body) if body else None, {"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})})  # fmt: skip
        got = line.getresponse()
        return got.status, got.read()

    first = http.client.HTTPConnection(base.hostname, base.port, timeout=60)
    status, answer = ask(first, "POST", "/auth/login", body={"username": os.environ["BENCH_USER"], "password": os.environ["BENCH_PASSWORD"]})  # fmt: skip
    if status != 200:
        sys.exit(f"login: {status}")
    token = json.loads(answer)["access_token"]

    def person(n):
        line, out = http.client.HTTPConnection(base.hostname, base.port, timeout=60), []  # fmt: skip
        todo = PATHS * rounds
        random.Random(n).shuffle(todo)
        for path in todo:
            start = time.perf_counter()
            status, _ = ask(line, "GET", path, token)
            out.append((path, status, (time.perf_counter() - start) * 1000))
        return out

    start = time.perf_counter()
    with ThreadPoolExecutor(users) as pool:
        got = [x for rows in pool.map(person, range(users)) for x in rows]
    took = time.perf_counter() - start
    print(f"users {users}, requests {len(got)}, {len(got) / took:.0f}/s, not 200: {sum(s != 200 for _, s, _ in got)}")  # fmt: skip
    print("| Manzil | n | P50 | P95 | P99 |\n|---|---|---|---|---|")
    for path in [*PATHS, None]:
        ms = sorted(t for p, _, t in got if path in (None, p))
        at = lambda q: ms[min(int(len(ms) * q), len(ms) - 1)]  # noqa: E731, B023
        print(f"| {path or 'Jami'} | {len(ms)} | {at(0.5):.0f} | {at(0.95):.0f} | {at(0.99):.0f} |")  # fmt: skip


main()
