"""Local stand-in for the Anthropic Messages API, used by tests (no billable calls).

Run:  python tests/mock_anthropic.py 8765
It validates the request shape, records the last body to /tmp/mock-anthropic-last.json
and answers with a thinking block, a text block and usage numbers.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LAST = "/tmp/mock-anthropic-last.json"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        problems = []
        if self.path != "/v1/messages":
            problems.append("path")
        if not self.headers.get("x-api-key"):
            problems.append("x-api-key")
        if not self.headers.get("anthropic-version"):
            problems.append("anthropic-version")
        for key in ("model", "max_tokens", "messages", "system", "output_config"):
            if key not in body:
                problems.append(key)
        with open(LAST, "w") as handle:
            json.dump({"headers": dict(self.headers), "body": body}, handle)
        if self.headers.get("x-api-key") == "rate-limited":
            return self._send(
                429, {"type": "error", "error": {"type": "rate_limit_error"}}
            )
        if problems:
            return self._send(
                400,
                {
                    "type": "error",
                    "error": {
                        "type": "invalid_request_error",
                        "message": ",".join(problems),
                    },
                },
            )
        user = body["messages"][0]["content"]
        answer = (
            f"**Nima bo‘ldi.** Mock {body['model']} ({body['output_config']['effort']}). "
            f"Kontekst uzunligi {len(user)}. [HOST-1] tekshirilsin."
        )
        self._send(
            200,
            {
                "id": "msg_mock",
                "type": "message",
                "role": "assistant",
                "model": body["model"],
                "content": [
                    {"type": "thinking", "thinking": "..."},
                    {"type": "text", "text": answer},
                ],
                "stop_reason": "end_turn",
                "usage": {
                    "input_tokens": 1200,
                    "output_tokens": 800,
                    "cache_read_input_tokens": 300,
                    "cache_creation_input_tokens": 0,
                },
            },
        )

    def _send(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def serve(port: int):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    return server


if __name__ == "__main__":
    serve(int(sys.argv[1] if len(sys.argv) > 1 else 8765)).serve_forever()
