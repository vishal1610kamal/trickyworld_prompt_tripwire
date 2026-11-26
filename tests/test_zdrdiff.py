import gzip
import json
import os
import unittest
from unittest import mock

from tripwire import openrouter as OR
from tripwire import zdrdiff as Z

from .helpers import FakeServer, TempDir, zdr

OLD = [
    zdr("SiliconFlow", "qwen/qwen3.8-27b", "siliconflow/fp8"),
    zdr("SiliconFlow", "deepseek/deepseek-v4.1-flash", "siliconflow/fp8"),
    zdr("Novita", "minimax/minimax-m3", "novita/fp8"),
    zdr("Cloudflare", "meta-llama/llama-3.2-1b-instruct", "cloudflare"),
    zdr("Liquid", "liquid/lfm-3-1.7b", "liquid/fp8"),
    zdr("DeepInfra", "qwen/qwen3.8-27b", "deepinfra/fp8"),
]
NEW = [
    zdr("Cloudflare", "other/model", "cloudflare"),
    zdr("Liquid", "liquid/lfm-3-1.7b", "liquid/bf16"),
    zdr("DeepInfra", "qwen/qwen3.8-27b", "deepinfra/fp8"),
]
LIVE = {
    "qwen/qwen3.8-27b": [("SiliconFlow", "siliconflow/fp8"), ("DeepInfra", "deepinfra/fp8")],
    "deepseek/deepseek-v4.1-flash": [("SiliconFlow", "siliconflow/bf16")],
    "minimax/minimax-m3": [],
    "meta-llama/llama-3.2-1b-instruct": [],
    "liquid/lfm-3-1.7b": [("Liquid", "liquid/bf16")],
}


class DiffTest(unittest.TestCase):
    def test_removed_added_and_emptied(self):
        removed, added = Z.diff(OLD, NEW)
        self.assertEqual(len(removed), 5)
        self.assertIn(("Liquid", "liquid/lfm-3-1.7b", "liquid/bf16"), added)
        self.assertEqual(Z.emptied(OLD, NEW), {"SiliconFlow": 2, "Novita": 1})

    def test_each_removed_endpoint_gets_a_status(self):
        removed, _ = Z.diff(OLD, NEW)
        rows = {(r["provider"], r["model"]): r["status"] for r in Z.classify(removed, LIVE, NEW)}
        self.assertEqual(rows[("SiliconFlow", "qwen/qwen3.8-27b")], Z.SERVED)
        self.assertEqual(rows[("SiliconFlow", "deepseek/deepseek-v4.1-flash")], Z.SERVED_RETAGGED)
        self.assertEqual(rows[("Novita", "minimax/minimax-m3")], Z.GONE)
        self.assertEqual(rows[("Cloudflare", "meta-llama/llama-3.2-1b-instruct")], Z.GONE)
        self.assertEqual(rows[("Liquid", "liquid/lfm-3-1.7b")], Z.BACK)

    def test_summary_counts_only_providers_that_lost_everything(self):
        removed, _ = Z.diff(OLD, NEW)
        s = Z.summary(OLD, NEW, Z.classify(removed, LIVE, NEW))
        self.assertEqual(s["removed"], 5)
        self.assertEqual(s["lost_all_providers"], ["SiliconFlow", "Novita"])
        self.assertEqual(s["lost_all_endpoints"], 3)
        self.assertEqual(s["lost_all_still_served"], 2)
        self.assertEqual(s["lost_all_still_served_models"], 2)
        md = Z.markdown(s, "old", "new")
        self.assertIn("| SiliconFlow | 2 | 1 | 1 | 0 | 0 | yes |", md)
        self.assertIn("| Cloudflare | 1 | 0 | 0 | 0 | 1 | no |", md)


class FetchTest(unittest.TestCase):
    def test_load_a_saved_file(self):
        with TempDir() as d:
            path = os.path.join(d, "zdr.json")
            with open(path, "w") as f:
                json.dump({"data": OLD}, f)
            self.assertEqual(Z.load(path), OLD)

    def test_archive_copies_arrive_gzipped(self):
        body = gzip.compress(json.dumps({"data": NEW}).encode())
        with FakeServer({("GET", "/zdr"): (200, body, {"Content-Type": "application/json"})}) as fake:
            self.assertEqual(Z._get(fake.url + "/zdr")["data"], NEW)

    def test_live_lookup_treats_404_as_gone(self):
        def fetch(model):
            if model == "gone/model":
                raise OR.ApiError(404, "Model not found")
            return [{"provider_name": "DeepInfra", "tag": "deepinfra/fp8"}]
        out = Z.live_endpoints({"gone/model", "qwen/qwen3.8-27b"}, fetch=fetch, delay=0)
        self.assertEqual(out, {"gone/model": [], "qwen/qwen3.8-27b": [("DeepInfra", "deepinfra/fp8")]})

    def test_snapshot_listing(self):
        rows = [["timestamp", "statuscode"], ["20261119210428", "200"], ["20261121211537", "200"]]
        with mock.patch.object(Z, "_get", return_value=rows) as get:
            self.assertEqual(Z.snapshots("20261101"), [("20261119210428", "200"), ("20261121211537", "200")])
            self.assertIn("url=openrouter.ai%2Fapi%2Fv1%2Fendpoints%2Fzdr", get.call_args[0][0])


if __name__ == "__main__":
    unittest.main()
