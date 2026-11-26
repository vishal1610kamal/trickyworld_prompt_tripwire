"""Live checks against OpenRouter's public API and the Internet Archive (no API key needed).

Off by default: TRIPWIRE_LIVE=1 python3 -m unittest tests.test_live_openrouter -v
They confirm the fields the tool relies on still exist, so a change on OpenRouter's side shows up here first.
"""
import os
import unittest

from tripwire import openrouter as OR
from tripwire import zdrdiff as Z

LIVE = os.environ.get("TRIPWIRE_LIVE") == "1"


@unittest.skipUnless(LIVE, "set TRIPWIRE_LIVE=1")
class PublicApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.zdr = OR.zdr_endpoints()

    def test_zdr_list_has_the_fields_we_use(self):
        self.assertGreater(len(self.zdr), 100)
        for e in self.zdr[:50]:
            for field in ("provider_name", "model_id", "tag", "safety_retention", "service_tier"):
                self.assertIn(field, e)

    def test_lock_a_model_that_has_zdr_endpoints(self):
        model = max({e["model_id"] for e in self.zdr}, key=lambda m: sum(e["model_id"] == m for e in self.zdr))
        block = OR.strict_provider(model, self.zdr)
        self.assertTrue(block["zdr"])
        self.assertTrue(block["only"])
        live_tags = {e["tag"] for e in OR.model_endpoints(model)}
        self.assertTrue(set(block["only"]) <= live_tags, set(block["only"]) - live_tags)

    def test_archive_copy_of_19_november(self):
        old = Z.load("20261119210428")
        self.assertEqual(len(old), 1053)
        self.assertIn(("SiliconFlow", "qwen/qwen3.8-27b", "siliconflow/fp8"), {Z.key(e) for e in old})


if __name__ == "__main__":
    unittest.main()
