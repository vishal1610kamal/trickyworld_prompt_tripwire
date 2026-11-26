import unittest

from tripwire import ledger as L
from tripwire import report as R


def hit(at, cid, kind, ip="198.51.100.7", ua="Mozilla/5.0"):
    return {"at": at, "ip": ip, "user_agent": ua, "canaries": [cid],
            "matches": [{"canary": cid, "label": "x", "kind": kind}]}


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.data = L.empty()
        self.a = L.new_canary("siliconflow/fp8", "https://ops.example.com")
        self.b = L.new_canary("deepinfra/fp8", "https://ops.example.com")
        self.a["sends"] = [{"at": "2026-11-20T10:00:00Z", "provider_name": "SiliconFlow"}]
        self.b["sends"] = [{"at": "2026-11-20T10:00:00Z", "provider_name": "DeepInfra"}]
        self.data["canaries"] += [self.a, self.b]

    def test_hours_from_send_to_first_use(self):
        hits = [hit("2026-11-23T08:30:00Z", self.a["id"], "link"),
                hit("2026-11-22T22:00:00Z", self.a["id"], "api-key", ip="203.0.113.5", ua="Boto3/1.40")]
        rows = R.summarize(self.data, hits)
        a, b = rows
        self.assertEqual(a["hits"], 2)
        self.assertEqual(a["first_hit"], "2026-11-22T22:00:00Z")
        self.assertEqual(a["hours_to_first_hit"], 60.0)
        self.assertEqual(a["kinds"], {"api-key": 1, "link": 1})
        self.assertEqual(a["sources"], ["198.51.100.7", "203.0.113.5"])
        self.assertEqual(a["providers_seen"], ["SiliconFlow"])
        self.assertFalse(a["before_send"])
        self.assertEqual(b["hits"], 0)

    def test_use_before_the_send_means_it_leaked_elsewhere(self):
        rows = R.summarize(self.data, [hit("2026-11-19T00:00:00Z", self.b["id"], "link")])
        self.assertTrue(rows[1]["before_send"])
        self.assertIn("leaked somewhere else", R.render(rows))

    def test_render(self):
        text = R.render(R.summarize(self.data, [hit("2026-11-21T10:00:00Z", self.a["id"], "password")]))
        self.assertIn("USED  siliconflow/fp8", text)
        self.assertIn("24.0 h after sending", text)
        self.assertIn("OK    deepinfra/fp8", text)
        self.assertIn("1 of 2 canaries used", text)
        self.assertIn("No canaries", R.render([]))


if __name__ == "__main__":
    unittest.main()
