"""Small builders for test data shaped like OpenRouter's public API answers."""
import contextlib
import io
import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def zdr(provider, model, tag, safety=False, tier=None):
    return {"provider_name": provider, "model_id": model, "tag": tag, "safety_retention": safety,
            "service_tier": tier, "name": f"{provider} | {model}"}


def endpoint(provider, tag):
    return {"provider_name": provider, "tag": tag}


class TempDir:
    def __enter__(self):
        self._td = tempfile.TemporaryDirectory()
        return self._td.name

    def __exit__(self, *exc):
        self._td.cleanup()


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)


def run_cli(argv):
    from tripwire import cli
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class FakeServer:
    """A local HTTP server answering from a routes dict: {(method, path): (status, body_bytes_or_obj, headers)}.
    Every request is recorded as (method, path, headers, body)."""

    def __init__(self, routes):
        self.routes = routes
        self.requests = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _go(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                outer.requests.append((self.command, self.path, dict(self.headers), body))
                route = outer.routes.get((self.command, self.path))
                if callable(route):
                    route = route(len([r for r in outer.requests if r[1] == self.path]))
                status, payload, headers = route if route else (404, {"error": {"message": "not found"}}, {})
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _go

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
