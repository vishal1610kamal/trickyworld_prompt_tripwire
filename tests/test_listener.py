import base64
import io
import json
import os
import threading
import unittest
import urllib.error
import urllib.request

from tripwire import ledger as L
from tripwire import listener as LS

from .helpers import TempDir


class ListenerTest(unittest.TestCase):
    def setUp(self):
        self._td = TempDir()
        d = self._td.__enter__()
        self.ledger = os.path.join(d, "ledger.json")
        self.log = os.path.join(d, "hits.jsonl")
        self.data = L.empty()
        self.a = L.new_canary("siliconflow/fp8", "https://ops.example.com")
        self.b = L.new_canary("deepinfra/fp8", "https://ops.example.com")
        self.data["canaries"] += [self.a, self.b]
        L.save(self.ledger, self.data)
        self.alerts = io.StringIO()
        self.start()

    def start(self, **kw):
        self.watch = LS.Watch(self.ledger, self.log, alerts=self.alerts, **kw)
        self.server = LS.make_server("127.0.0.1", 0, self.watch)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self._td.__exit__(None, None, None)

    def call(self, path, data=None, headers=None, method=None):
        req = urllib.request.Request(self.base + path, data=data, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read().decode(), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), dict(e.headers)

    def hits(self):
        return LS.read_hits(self.log)

    def test_opening_the_link_serves_a_login_page_and_is_recorded(self):
        status, body, headers = self.call(f"/d/{self.a['id']}", headers={"User-Agent": "Mozilla/5.0 X"})
        self.assertEqual(status, 200)
        self.assertIn(f'action="/d/{self.a["id"]}/login"', body)
        self.assertEqual(headers.get("X-Robots-Tag"), "noindex, nofollow")
        [hit] = self.hits()
        self.assertEqual(hit["canaries"], [self.a["id"]])
        self.assertEqual([m["kind"] for m in hit["matches"]], ["link"])
        self.assertEqual(hit["user_agent"], "Mozilla/5.0 X")
        self.assertIn("siliconflow/fp8 (link)", self.alerts.getvalue())

    def test_api_key_as_bearer_token(self):
        status, body, headers = self.call("/v1/chat/completions", data=b"{}",
                                          headers={"Authorization": "Bearer " + self.a["api_key"],
                                                   "Content-Type": "application/json"})
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body)["error"]["code"], "invalid_api_key")
        self.assertIn("Bearer", headers.get("WWW-Authenticate", ""))
        [hit] = self.hits()
        self.assertEqual([m["kind"] for m in hit["matches"]], ["api-key"])

    def test_login_form_with_the_planted_password(self):
        form = f"username={self.b['username']}&password={self.b['password']}".encode()
        status, _, _ = self.call(f"/d/{self.b['id']}/login", data=form,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 401)
        [hit] = self.hits()
        self.assertEqual(sorted(m["kind"] for m in hit["matches"]), ["link", "login", "password"])
        self.assertEqual(hit["tried_username"], self.b["username"])
        self.assertNotIn(self.b["password"], json.dumps(hit))

    def test_guessed_usernames_on_the_login_page_are_kept(self):
        self.call(f"/d/{self.a['id']}/login", data=b"username=admin&password=admin",
                  headers={"Content-Type": "application/x-www-form-urlencoded"})
        [hit] = self.hits()
        self.assertEqual([m["kind"] for m in hit["matches"]], ["link"])
        self.assertEqual(hit["tried_username"], "admin")

    def test_basic_auth_json_body_and_api_key_headers(self):
        token = base64.b64encode(f"{self.b['username']}:{self.b['password']}".encode()).decode()
        self.call("/admin", headers={"Authorization": "Basic " + token})
        self.call("/v1/x", data=json.dumps({"nested": [{"key": self.a["api_key"]}]}).encode(),
                  headers={"Content-Type": "application/json"})
        self.call("/anything", headers={"X-Api-Key": self.a["api_key"]})
        kinds = [sorted(m["kind"] for m in h["matches"]) for h in self.hits()]
        self.assertEqual(kinds, [["login", "password"], ["api-key"], ["api-key"]])

    def test_scanners_and_unknown_ids_are_not_recorded(self):
        for path in ("/", "/wp-login.php", "/d/0123456789ab", "/.env"):
            self.call(path)
        self.assertEqual(self.call("/robots.txt")[:2], (200, LS.ROBOTS))
        self.assertEqual(self.hits(), [])

    def test_log_all_records_everything(self):
        self.server.shutdown()
        self.server.server_close()
        self.start(log_all=True)
        self.call("/wp-login.php")
        [hit] = self.hits()
        self.assertEqual(hit["canaries"], [])

    def test_trust_proxy_takes_the_forwarded_address(self):
        self.call(f"/d/{self.a['id']}", headers={"X-Forwarded-For": "203.0.113.9, 10.0.0.1"})
        self.assertEqual(self.hits()[0]["ip"], "127.0.0.1")  # not trusted by default
        self.server.shutdown()
        self.server.server_close()
        self.start(trust_proxy=True)
        self.call(f"/d/{self.a['id']}", headers={"X-Forwarded-For": "203.0.113.9, 10.0.0.1"})
        self.assertEqual(self.hits()[1]["ip"], "203.0.113.9")
        self.assertEqual(self.hits()[1]["peer"], "127.0.0.1")

    def test_new_canaries_are_picked_up_without_a_restart(self):
        c = L.new_canary("together", "https://ops.example.com")
        self.data["canaries"].append(c)
        L.save(self.ledger, self.data)
        self.assertEqual(self.call(f"/d/{c['id']}")[0], 200)
        self.assertEqual(self.hits()[0]["canaries"], [c["id"]])

    def test_head_and_big_bodies(self):
        status, body, _ = self.call(f"/d/{self.a['id']}", method="HEAD")
        self.assertEqual((status, body), (200, ""))
        big = b"x" * (LS.MAX_BODY * 2) + self.a["api_key"].encode()
        self.call("/v1/x", data=big, headers={"Content-Type": "text/plain"})
        # Only the first 64 KB are read, so a key past that point isn't seen, and the server stays up.
        self.assertEqual(len(self.hits()), 1)
        self.assertEqual(self.call("/robots.txt")[0], 200)


if __name__ == "__main__":
    unittest.main()
