"""Synthetic Ollama-like loopback fixture. No model, downloads, account or inference."""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MODEL = "synthetic-local:latest"
DIGEST = "a" * 64


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_: Any) -> None:
        pass

    def reply(self, status: int, data: dict[str, Any]) -> None:
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path != "/api/tags":
            return self.reply(404, {})
        self.reply(
            200,
            {
                "models": [
                    {"name": MODEL, "digest": DIGEST, "size": 1024, "details": {"format": "gguf"}}
                ]
            },
        )

    def do_POST(self) -> None:
        try:
            count = int(self.headers.get("Content-Length", "0"))
            if not 1 <= count <= 16384:
                raise ValueError
            data = json.loads(self.rfile.read(count))
            if data.get("model") != MODEL:
                raise ValueError
            if self.path == "/api/show":
                return self.reply(
                    200, {"details": {"format": "gguf"}, "capabilities": ["completion"]}
                )
            if self.path != "/api/chat":
                return self.reply(404, {})
            diagnostics = json.loads(data["messages"][1]["content"])["diagnostics"]
            suggestions = [
                {
                    "ref": row["ref"],
                    "advice": "Synthetic fixture: verify the diagnostic "
                    "against the source report before making any change.",
                }
                for row in diagnostics
            ]
            self.reply(
                200,
                {
                    "model": MODEL,
                    "done": True,
                    "done_reason": "stop",
                    "prompt_eval_count": 256,
                    "eval_count": 32,
                    "message": {
                        "role": "assistant",
                        "content": json.dumps({"suggestions": suggestions}),
                    },
                },
            )
        except (ValueError, KeyError, TypeError):
            self.reply(400, {"error": "invalid synthetic fixture request"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=11435)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Synthetic Ollama fixture on 127.0.0.1:{args.port}; no real model calls", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
