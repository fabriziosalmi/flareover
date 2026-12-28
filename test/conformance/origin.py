# SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
# SPDX-License-Identifier: AGPL-3.0-only
"""Stub origin for the conformance suite: answers 200 to every method and path,
so any non-200 the client sees was decided by the edge, not by the origin."""
import http.server


class Handler(http.server.BaseHTTPRequestHandler):
    def _answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        body = f"origin {self.command} {self.path}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _answer

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
