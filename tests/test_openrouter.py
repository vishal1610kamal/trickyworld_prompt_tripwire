import json
import unittest
from unittest import mock

from tripwire import openrouter as OR

from .helpers import FakeServer, endpoint, zdr

M = "deepseek/deepseek-v4.1-flash"
ZDR = [
    zdr("DeepInfra", M, "deepinfra/fp8"),
    zdr("DeepInfra", M, "deepinfra/fp8/priority", tier="priority"),
    zdr("Together", M, "together"),
    zdr("Google", M, "google-vertex/global", safety=True),
    zdr("DeepInfra", "other/model", "deepinfra/bf16"),
]


class StrictProviderTest(unittest.TestCase):
    def test_only_strict_zdr_endpoints_of_the_model(self):
        self.assertEqual(OR.strict_provider(M, ZDR),
                         {"zdr": True, "data_collection": "deny", "only": ["deepinfra/fp8", "together"]})

    def test_options(self):
        self.assertIn("google-vertex/global", OR.strict_provider(M, ZDR, allow_safety_retention=True)["only"])
        self.assertIn("deepinfra/fp8/priority", OR.strict_provider(M, ZDR, tiers=True)["only"])
        # A base slug leaves out every endpoint of that provider.
        self.assertEqual(OR.strict_provider(M, ZDR, ignore=["deepinfra"])["only"], ["together"])

    def test_no_private_route(self):
        with self.assertRaises(OR.NoPrivateRoute):
            OR.strict_provider("moonshotai/kimi-k3.1-pro", ZDR)
        with self.assertRaises(OR.NoPrivateRoute):
            OR.strict_provider(M, [zdr("Google", M, "google-vertex/global", safety=True)])


class CheckModelTest(unittest.TestCase):
    def test_statuses_and_the_november_removals(self):
        eps = [endpoint("DeepInfra", "deepinfra/fp8"), endpoint("Google", "google-vertex/global"),
               endpoint("SiliconFlow", "siliconflow/fp8"), endpoint("Alibaba", "alibaba")]
        lost = [["SiliconFlow", M, "siliconflow/fp8", "still served, no ZDR"]]
        rows = {r["tag"]: r for r in OR.check_model(M, ZDR, eps, lost)}
        self.assertEqual(rows["deepinfra/fp8"]["status"], "ZDR")
        self.assertEqual(rows["google-vertex/global"]["status"], "ZDR with Safety Retention")
        self.assertEqual(rows["siliconflow/fp8"]["status"], "not ZDR")
        self.assertTrue(rows["siliconflow/fp8"]["lost_zdr_2026_11"])
        self.assertFalse(rows["alibaba"]["lost_zdr_2026_11"])
        self.assertEqual(OR.check_model(M, ZDR, eps, lost)[0]["status"], "ZDR")


class AccountTest(unittest.TestCase):
    def test_models_without_a_zdr_endpoint(self):
        users = [{"id": M}, {"id": "moonshotai/kimi-k3.1-pro"}, {"id": "other/model"}]
        self.assertEqual(OR.account_gaps(users, ZDR), ["moonshotai/kimi-k3.1-pro"])
        self.assertEqual(OR.account_gaps([{"id": M}], ZDR), [])


class ServingTest(unittest.TestCase):
    def test_counts_live_endpoints_and_skips_retired_models(self):
        def fetch(model):
            if model == "retired/model":
                raise OR.ApiError(404, "not found")
            return [endpoint("Together", "together"), endpoint("Novita", "novita/fp8")][: 1 if model == "a/b" else 2]
        counts = OR.endpoints_per_provider({"a/b", "c/d", "retired/model"}, fetch=fetch, delay=0)
        self.assertEqual(counts, {"Together": 2, "Novita": 1})
        with self.assertRaises(OR.ApiError):
            OR.endpoints_per_provider({"x/y"}, fetch=lambda m: (_ for _ in ()).throw(OR.ApiError(500, "down")),
                                      delay=0)


class SendSeedTest(unittest.TestCase):
    def run_send(self, routes, **kw):
        with FakeServer(routes) as fake, mock.patch.object(OR, "API", fake.url + "/api/v1"):
            out = OR.send_seed("sk-or-test", M, "deepinfra/fp8", "SEED TEXT", wait=0, **kw)
            return out, fake.requests

    def test_request_is_pinned_to_one_endpoint(self):
        gen = lambda n: (404, {"error": {"message": "not yet"}}, {}) if n == 1 else \
            (200, {"data": {"id": "gen-1", "provider_name": "DeepInfra"}}, {})
        out, reqs = self.run_send({
            ("POST", "/api/v1/chat/completions"): (200, {"id": "gen-1", "choices": []}, {}),
            ("GET", "/api/v1/generation?id=gen-1"): gen,
        })
        method, path, headers, body = reqs[0]
        sent = json.loads(body)
        self.assertEqual(sent["provider"], {"only": ["deepinfra/fp8"], "allow_fallbacks": False, "zdr": True})
        self.assertEqual(sent["model"], M)
        self.assertTrue(sent["messages"][0]["content"].endswith("SEED TEXT"))
        self.assertEqual(headers["Authorization"], "Bearer sk-or-test")
        self.assertEqual(out["provider_name"], "DeepInfra")
        self.assertEqual(out["generation_id"], "gen-1")
        self.assertEqual(len([r for r in reqs if r[1].startswith("/api/v1/generation")]), 2)

    def test_without_zdr_and_without_a_generation_id(self):
        out, reqs = self.run_send({("POST", "/api/v1/chat/completions"):
                                   (200, {"id": "chatcmpl-1", "provider": "Novita"}, {})}, zdr=False)
        self.assertNotIn("zdr", json.loads(reqs[0][3])["provider"])
        self.assertEqual(out["provider_name"], "Novita")
        self.assertEqual(len(reqs), 1)

    def test_errors_carry_openrouters_message(self):
        with self.assertRaises(OR.ApiError) as cm:
            self.run_send({("POST", "/api/v1/chat/completions"):
                           (404, {"error": {"message": "No endpoints found matching your data policy"}}, {})})
        self.assertEqual(cm.exception.status, 404)
        self.assertIn("data policy", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
