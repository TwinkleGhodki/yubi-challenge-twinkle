"""Minimal ingestion service: POST /audit, GET / (dashboard), GET /healthz."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from voiceaudit.engine import MAX_LINE, Engine
from voiceaudit.report import render
from voiceaudit.store import Store


def make_server(db_path: str, host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    engine = Engine()
    Store(db_path).close()

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def _send(self, status: int, body: str, kind: str = "application/json") -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", f"{kind}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            if self.path == "/healthz":
                return self._send(200, '{"ok": true}')
            if self.path != "/":
                return self._send(404, '{"error": "not found"}')
            store = Store(db_path)
            try:
                self._send(200, render(store.records(), store.verify_chain(), store.head()), "text/html")
            finally:
                store.close()

        def do_POST(self):  # noqa: N802
            if self.path != "/audit":
                return self._send(404, '{"error": "not found"}')
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._send(411, '{"error": "length required"}')
            if not 0 < length <= MAX_LINE:
                return self._send(413, '{"error": "bad size"}')
            result = engine.audit_line(self.rfile.read(length).decode("utf-8", "replace"))
            store = Store(db_path)  # one connection per request thread
            try:
                added = store.add_many([result])
            finally:
                store.close()
            self._send(200, json.dumps({**result.to_dict(), "duplicate": added == 0}))

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer((host, port), Handler)
