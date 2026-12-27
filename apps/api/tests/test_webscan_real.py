"""The web check with a real OWASP ZAP, against a page served by this test on this machine.

NAZAR_REAL_ZAP=http://127.0.0.1:8090 and ZAP_API_KEY; ZAP must reach this process at WEBSCAN_GATE_HOST (127.0.0.1).
"""

import os
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sentinel_api import egress, webscan, webscan_worker

ZAP = os.getenv("NAZAR_REAL_ZAP")


class Shop(BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
        Shop.seen.append((time.monotonic(), self.headers["Host"], self.path))
        page = int(self.path.rsplit("/", 1)[-1] or 0) if self.path[1:].isdigit() else 0
        body = f"<html><body><a href='/{page + 1}'>n</a><a href='/{page + 100}'>n</a><a href='http://169.254.169.254/x'>m</a><a href='http://elsewhere.lan:{self.server.server_address[1]}/'>e</a></body></html>".encode()  # fmt: skip
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "session=1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@unittest.skipUnless(ZAP, "needs a running ZAP in NAZAR_REAL_ZAP")
class RealZap(unittest.TestCase):
    def setUp(self):
        Shop.seen = []
        self.site = ThreadingHTTPServer(("127.0.0.1", 0), Shop)
        threading.Thread(target=self.site.serve_forever, daemon=True).start()
        self.addCleanup(self.site.server_close)
        self.addCleanup(self.site.shutdown)
        # The name exists nowhere: only the gate knows where it leads.
        self.url = f"http://pinned.lan:{self.site.server_address[1]}/"
        with self.assertRaises(OSError):
            socket.getaddrinfo("pinned.lan", 80)
        self.zap = webscan_worker.Zap(ZAP, os.environ["ZAP_API_KEY"])

    def test_the_crawl_goes_through_the_gate_and_nowhere_else(self):
        with egress.Gate(self.url, ["127.0.0.1"]) as gate:
            alerts, pages = webscan_worker.run(self.zap, self.url, 5, gate=gate)
            self.assertGreater(gate.allowed, 3)
        self.assertGreater(pages, 3)
        self.assertEqual({host for _, host, _ in Shop.seen}, {self.url[7:-1]})
        names = {f["name"] for f in webscan.group_alerts(alerts)}
        self.assertTrue(any("Content Security Policy" in n for n in names), names)

    def test_the_crawl_stops_within_seconds_of_the_end_of_the_authorization(self):
        asked = []

        def guard():
            asked.append(time.monotonic())
            if len(asked) == 2:
                raise webscan.Refused("revoked")

        with egress.Gate(self.url, ["127.0.0.1"]) as gate:
            with self.assertRaises(webscan.Refused):
                webscan_worker.run(self.zap, self.url, 1, gate=gate, guard=guard)
        time.sleep(4)
        self.assertGreater(len(Shop.seen), 0)
        self.assertLess(max(at for at, _, _ in Shop.seen) - asked[-1], 0.5)


if __name__ == "__main__":
    unittest.main()
