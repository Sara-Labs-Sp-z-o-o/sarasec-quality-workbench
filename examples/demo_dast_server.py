"""Loopback-only, synthetic exposure fixture. Never reads files from the checkout."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args: Any) -> None:
        pass

    def do_GET(self) -> None:
        responses = {
            "/.git/HEAD": b"ref: refs/heads/synthetic-demo\n",
            "/": b'<title>Index of /</title><a href="../">Synthetic directory index</a>',
        }
        body = responses.get(self.path, b"not found")
        self.send_response(200 if self.path in responses else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        print(f"Synthetic DAST fixture on http://127.0.0.1:{server.server_port}; Ctrl-C to stop")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
