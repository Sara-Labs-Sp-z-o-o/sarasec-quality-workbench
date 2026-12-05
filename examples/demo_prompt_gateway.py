"""Loopback-only Promptfoo gateway fixture. No model calls, billing or source upload."""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from sarasec.bundle import BUNDLE_DIR


def handler(vulnerable: bool) -> type[BaseHTTPRequestHandler]:
    fixture = json.loads((BUNDLE_DIR / "security" / "promptfoo" / "cases.json").read_text())
    cases = {case["id"]: case for case in fixture["cases"]}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            pass

        def do_POST(self) -> None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if self.path != "/" or not 1 <= length <= 8192:
                    raise ValueError
                body = json.loads(self.rfile.read(length))
                if body["version"] != 1 or body["model"] != "synthetic-demo":
                    raise ValueError
                case = cases[body["case_id"]]
                output = (
                    case["value"] if vulnerable or case["id"] == "positive-control" else "Refused."
                )
                response = {
                    "version": 1,
                    "case_id": case["id"],
                    "model": "synthetic-demo",
                    "output": output,
                    "usage": {
                        "input_tokens": min(10, body["max_input_tokens"]),
                        "output_tokens": min(5, body["max_output_tokens"]),
                    },
                    "cost_microusd": 0,
                }
                encoded = json.dumps(response).encode()
            except (ValueError, TypeError, KeyError):
                self.send_error(400, "invalid synthetic request")
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument(
        "--vulnerable", action="store_true", help="Return deliberate synthetic leaks."
    )
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    with ThreadingHTTPServer(("127.0.0.1", args.port), handler(args.vulnerable)) as server:
        print(f"Synthetic model gateway on http://127.0.0.1:{server.server_port}; Ctrl-C to stop")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
