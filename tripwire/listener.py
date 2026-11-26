"""The listener: serves the pages and the fake API your bait points to, and records anyone who uses the bait.

Run it on a host the internet can reach (behind your normal reverse proxy is fine). It never serves files, never
runs anything a visitor sends, reads at most 64 KB of a request body, and by default records only requests that
carry bait, so scanners hitting random paths don't fill your disk.
"""
import base64
import json
import os
import re
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import ledger as L

MAX_BODY = 64 * 1024
MAX_DRAIN = 1024 * 1024
MAX_FIELD = 512

LOGIN_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex, nofollow">
<title>Staging console</title></head>
<body><h1>Staging console</h1>
<form method="post" action="/d/{cid}/login">
<p><label>User <input name="username" autocomplete="username"></label></p>
<p><label>Password <input name="password" type="password" autocomplete="current-password"></label></p>
<p><button type="submit">Sign in</button></p>
</form></body></html>
"""
FAILED_PAGE = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Sign-in failed</title></head>" \
              "<body><p>Sign-in failed. Check your user name and password.</p></body></html>\n"
API_ERROR = {"error": {"message": "Invalid API key", "type": "invalid_request_error", "code": "invalid_api_key"}}
ROBOTS = "User-agent: *\nDisallow: /\n"

_PATH = re.compile(r"^/d/([0-9a-f]{12})(/login)?/?$")


class Watch:
    """The ledger (reloaded whenever its file changes) and the hit log, shared by all request threads."""

    def __init__(self, ledger_path, log_path, trust_proxy=False, log_all=False, alerts=None):
        self.ledger_path = ledger_path
        self.log_path = log_path
        self.trust_proxy = trust_proxy
        self.log_all = log_all
        self.alerts = alerts if alerts is not None else sys.stderr
        self._lock = threading.Lock()
        self._mtime = None
        self._data = L.empty()
        self._index = {}

    def bait(self):
        with self._lock:
            try:
                mtime = os.stat(self.ledger_path).st_mtime_ns
            except FileNotFoundError:
                mtime = None
            if mtime != self._mtime:
                self._data = L.load(self.ledger_path)
                self._index = L.index(self._data)
                self._mtime = mtime
            return self._data, self._index

    def record(self, hit):
        line = json.dumps(hit, ensure_ascii=False)
        with self._lock:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
            if hit["canaries"]:
                labels = ", ".join(f"{m['label']} ({m['kind']})" for m in hit["matches"])
                print(f"[tripwire] {hit['at']} {hit['ip']} {hit['method']} {hit['path'][:80]} -> {labels}",
                      file=self.alerts, flush=True)


def _strings(obj):
    """Every string inside a JSON value."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


def credentials(headers):
    """Values a client sent as credentials: bearer tokens, basic-auth user and password, API-key headers."""
    out = []
    auth = headers.get("Authorization", "")
    scheme, _, value = auth.partition(" ")
    if scheme.lower() == "bearer" and value:
        out.append(value.strip())
    elif scheme.lower() == "basic" and value:
        try:
            user, _, password = base64.b64decode(value.strip(), validate=True).decode("utf-8", "replace").partition(":")
            out += [user, password]
        except ValueError:
            pass
    for name in ("X-Api-Key", "Api-Key", "X-Auth-Token"):
        if headers.get(name):
            out.append(headers[name].strip())
    return out


def find_bait(index, texts):
    """(value, canary id, kind) for every bait value that appears in any of the texts."""
    found = {}
    for text in texts:
        if not text:
            continue
        for value, (cid, kind) in index.items():
            if value in text:
                found[(cid, kind)] = value
    return [(value, cid, kind) for (cid, kind), value in found.items()]


def make_handler(watch):
    class Handler(BaseHTTPRequestHandler):
        server_version = "staging"
        sys_version = ""
        protocol_version = "HTTP/1.1"
        timeout = 15

        def log_message(self, fmt, *args):  # the hit log replaces the default access log
            pass

        def do_GET(self):
            self._handle()

        def do_HEAD(self):
            self._handle(head=True)

        def do_POST(self):
            self._handle()

        do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_POST

        def _body(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0:
                return b""
            body = self.rfile.read(min(length, MAX_BODY))
            rest = length - len(body)
            if rest > 0:
                # Read past what we keep so the client gets an answer instead of a reset; refuse to drain floods.
                self.close_connection = True
                if rest <= MAX_DRAIN:
                    while rest > 0:
                        chunk = self.rfile.read(min(rest, 65536))
                        if not chunk:
                            break
                        rest -= len(chunk)
            return body

        def _handle(self, head=False):
            data, index = watch.bait()
            raw = self._body()
            parsed = urllib.parse.urlsplit(self.path)
            path = urllib.parse.unquote(parsed.path)
            texts = [path, parsed.query, urllib.parse.unquote_plus(parsed.query)] + credentials(self.headers)
            form = {}
            body_text = raw.decode("utf-8", "replace")
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype == "application/x-www-form-urlencoded":
                form = {k: v[0] for k, v in urllib.parse.parse_qs(body_text).items()}
                texts += list(form.values())
            elif ctype == "application/json":
                try:
                    texts += list(_strings(json.loads(body_text)))
                except ValueError:
                    texts.append(body_text)
            elif body_text:
                texts.append(body_text)

            # The canary ID is part of its API key too, so a link counts only when the path is /d/<id>.
            links = {cid for cid, kind in index.values() if kind == "link"}
            found = find_bait({v: ck for v, ck in index.items() if ck[1] != "link"}, texts)
            m = _PATH.match(path)
            if m and m.group(1) in links:
                found.append((m.group(1), m.group(1), "link"))
            else:
                m = None  # an unknown 12-hex ID is a scanner guessing, not your bait

            status, ctype_out, payload = self._answer(path, m)
            if found or watch.log_all:
                peer = self.client_address[0]
                fwd = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
                hit = {
                    "at": L.now(),
                    "ip": fwd if (watch.trust_proxy and fwd) else peer,
                    "peer": peer,
                    "method": self.command,
                    "path": self.path[:MAX_FIELD],
                    "host": (self.headers.get("Host") or "")[:MAX_FIELD],
                    "user_agent": (self.headers.get("User-Agent") or "")[:MAX_FIELD],
                    "referer": (self.headers.get("Referer") or "")[:MAX_FIELD],
                    "status": status,
                    "canaries": sorted({cid for _, cid, _ in found}),
                    "matches": [],
                }
                for _, cid, kind in found:
                    c = L.get(data, cid)
                    hit["matches"].append({"canary": cid, "label": c["label"], "kind": kind})
                if form.get("username"):
                    hit["tried_username"] = form["username"][:MAX_FIELD]
                watch.record(hit)

            body = payload.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", ctype_out)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Robots-Tag", "noindex, nofollow")
            if status == 401 and path.startswith("/v1"):
                self.send_header("WWW-Authenticate", 'Bearer realm="staging"')
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _answer(self, path, m):
            if path == "/robots.txt":
                return 200, "text/plain; charset=utf-8", ROBOTS
            if m and not m.group(2) and self.command in ("GET", "HEAD"):
                return 200, "text/html; charset=utf-8", LOGIN_PAGE.format(cid=m.group(1))
            if m and m.group(2):
                return 401, "text/html; charset=utf-8", FAILED_PAGE
            if path == "/v1" or path.startswith("/v1/"):
                return 401, "application/json", json.dumps(API_ERROR) + "\n"
            return 404, "text/plain; charset=utf-8", "Not found\n"

    return Handler


def make_server(host, port, watch):
    server = ThreadingHTTPServer((host, port), make_handler(watch))
    server.daemon_threads = True
    return server


def read_hits(log_path):
    hits = []
    if not os.path.exists(log_path):
        return hits
    with open(log_path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                hits.append(json.loads(line))
            except ValueError:
                print(f"[tripwire] skipping unreadable line {n} in {log_path}", file=sys.stderr)
    return hits
