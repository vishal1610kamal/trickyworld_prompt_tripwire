import os
import stat
import unittest

from tripwire import ledger as L

from .helpers import TempDir


class CanaryTest(unittest.TestCase):
    def test_every_bait_value_is_unique(self):
        cs = [L.new_canary(f"p{i}", "https://ops.example.com/") for i in range(200)]
        for field in ("id", "api_key", "username", "password", "url"):
            values = [c[field] for c in cs]
            self.assertEqual(len(values), len(set(values)), field)

    def test_bait_points_at_the_listener(self):
        c = L.new_canary("deepinfra/fp8", "https://ops.example.com/")
        self.assertEqual(c["url"], f"https://ops.example.com/d/{c['id']}")
        self.assertEqual(c["api_base"], "https://ops.example.com/v1")
        self.assertRegex(c["id"], r"^[0-9a-f]{12}$")
        self.assertTrue(c["api_key"].startswith(f"stg_{c['id']}_"))

    def test_seed_text_carries_all_bait(self):
        c = L.new_canary("x", "https://ops.example.com", aws_key_id="AKIA" + "Q" * 16, aws_secret="s" * 40)
        text = L.seed_text(c)
        for field in ("url", "api_base", "api_key", "username", "password", "aws_key_id", "aws_secret"):
            self.assertIn(c[field], text)
        self.assertNotIn("aws_access_key_id", L.seed_text(L.new_canary("y", "https://ops.example.com")))

    def test_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            L.new_canary("x", "ops.example.com")
        with self.assertRaises(ValueError):
            L.new_canary("x", "https://ops.example.com", aws_key_id="AKIA" + "Q" * 16)


class StoreTest(unittest.TestCase):
    def test_round_trip_and_private_file(self):
        with TempDir() as d:
            path = os.path.join(d, "ledger.json")
            self.assertEqual(L.load(path), L.empty())
            data = L.empty()
            data["canaries"].append(L.new_canary("a", "https://ops.example.com"))
            L.save(path, data)
            self.assertEqual(L.load(path), data)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual([f for f in os.listdir(d) if f.startswith(".ledger-")], [])

    def test_refuses_foreign_json(self):
        with TempDir() as d:
            path = os.path.join(d, "x.json")
            with open(path, "w") as f:
                f.write('{"hello": 1}')
            with self.assertRaises(ValueError):
                L.load(path)


class WhoisTest(unittest.TestCase):
    def setUp(self):
        self.data = L.empty()
        self.a = L.new_canary("siliconflow/fp8", "https://ops.example.com")
        self.b = L.new_canary("together", "https://ops.example.com", aws_key_id="AKIA" + "Z" * 16, aws_secret="k" * 40)
        self.data["canaries"] += [self.a, self.b]

    def test_api_key_is_not_also_reported_as_the_link(self):
        found = L.whois(self.data, "Authorization: Bearer " + self.a["api_key"])
        self.assertEqual([(c["id"], k) for c, k in found], [(self.a["id"], "api-key")])

    def test_link_password_and_aws_key(self):
        self.assertEqual([k for _, k in L.whois(self.data, self.a["url"])], ["link"])
        self.assertEqual([k for _, k in L.whois(self.data, "pw " + self.b["password"])], ["password"])
        self.assertEqual([c["label"] for c, _ in L.whois(self.data, self.b["aws_key_id"])], ["together"])

    def test_unknown_value(self):
        self.assertEqual(L.whois(self.data, "stg_000000000000_deadbeef"), [])


if __name__ == "__main__":
    unittest.main()
