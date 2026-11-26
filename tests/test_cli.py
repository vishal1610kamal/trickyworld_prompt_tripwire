import json
import os
import unittest
from unittest import mock

from tripwire import ledger as L
from tripwire import openrouter as OR

from .helpers import TempDir, endpoint, run_cli, zdr


class LedgerCommandsTest(unittest.TestCase):
    def test_plant_seed_whois_report(self):
        with TempDir() as d:
            ledger, log = os.path.join(d, "l.json"), os.path.join(d, "h.jsonl")
            code, out, _ = run_cli(["plant", "siliconflow/fp8", "together", "--base-url", "https://ops.example.com",
                                    "--ledger", ledger])
            self.assertEqual(code, 0)
            data = L.load(ledger)
            self.assertEqual([c["label"] for c in data["canaries"]], ["siliconflow/fp8", "together"])
            first = data["canaries"][0]
            self.assertIn(first["api_key"], out)

            code, out, _ = run_cli(["seed", first["id"], "--ledger", ledger])
            self.assertEqual(out.strip(), L.seed_text(first))

            code, out, _ = run_cli(["whois", first["password"], "--ledger", ledger])
            self.assertEqual(code, 0)
            self.assertIn("password: siliconflow/fp8", out)
            self.assertEqual(run_cli(["whois", "nothing", "--ledger", ledger])[0], 1)

            self.assertEqual(run_cli(["report", "--ledger", ledger, "--log", log])[0], 0)
            with open(log, "w") as f:
                f.write(json.dumps({"at": L.now(), "ip": "198.51.100.7", "canaries": [first["id"]],
                                    "matches": [{"canary": first["id"], "label": "siliconflow/fp8",
                                                 "kind": "link"}]}) + "\n")
            code, out, _ = run_cli(["report", "--ledger", ledger, "--log", log])
            self.assertEqual(code, 1)
            self.assertIn("USED  siliconflow/fp8", out)

    def test_one_aws_key_per_label(self):
        with TempDir() as d:
            code, _, err = run_cli(["plant", "a", "b", "--base-url", "https://ops.example.com", "--aws-key-id",
                                    "AKIA" + "Q" * 16, "--aws-secret", "x" * 40, "--ledger", os.path.join(d, "l")])
            self.assertEqual(code, 3)
            self.assertIn("one AWS canary key per label", err)

    def test_send_needs_a_key_in_the_environment(self):
        with mock.patch.dict(os.environ, {}, clear=True), self.assertRaises(SystemExit):
            run_cli(["send", "--model", "m", "--endpoint", "e", "--canary", "c"])


class OpenRouterCommandsTest(unittest.TestCase):
    M = "moonshotai/kimi-k3.1-pro"

    def test_lock_prints_the_block_and_flags_november_removals(self):
        zl = [zdr("Together", self.M, "together"), zdr("Fireworks", self.M, "fireworks")]
        eps = [endpoint("Together", "together"), endpoint("Fireworks", "fireworks"),
               endpoint("Moonshot AI", "moonshotai/mxfp4")]
        with mock.patch.object(OR, "zdr_endpoints", return_value=zl), \
                mock.patch.object(OR, "model_endpoints", return_value=eps):
            code, out, _ = run_cli(["lock", "--model", self.M])
            self.assertEqual(code, 0)
            self.assertIn('"only": [\n      "fireworks",\n      "together"\n    ]', out)
            self.assertIn("moonshotai/mxfp4  (left the ZDR list 19-21 Nov 2026)", out)
            code, out, _ = run_cli(["lock", "--model", self.M, "--json"])
            self.assertEqual(json.loads(out)["provider"]["only"], ["fireworks", "together"])

    def test_lock_without_a_private_route(self):
        with mock.patch.object(OR, "zdr_endpoints", return_value=[]), \
                mock.patch.object(OR, "model_endpoints", return_value=[endpoint("Moonshot AI", "moonshotai")]):
            code, out, _ = run_cli(["lock", "--model", self.M])
            self.assertEqual(code, 1)
            self.assertIn("No private route", out)

    def test_account_check(self):
        users = {"data": [{"id": self.M}, {"id": "x/y"}]}
        with mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": "sk-or-test"}), \
                mock.patch.object(OR, "zdr_endpoints", return_value=[zdr("Together", "x/y", "together")]), \
                mock.patch.object(OR, "_request", return_value=users) as req:
            code, out, _ = run_cli(["account"])
            self.assertEqual(code, 1)
            self.assertIn(self.M, out)
            self.assertEqual(req.call_args.kwargs["key"], "sk-or-test")

    def test_send_records_the_endpoint_that_served_it(self):
        with TempDir() as d:
            ledger = os.path.join(d, "l.json")
            run_cli(["plant", "together", "--base-url", "https://ops.example.com", "--ledger", ledger])
            cid = L.load(ledger)["canaries"][0]["id"]
            sent = {"at": "2026-11-26T09:00:00Z", "model": self.M, "endpoint": "together", "zdr": True,
                    "generation_id": "gen-9", "provider_name": "Together"}
            with mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": "sk-or-test"}), \
                    mock.patch.object(OR, "send_seed", return_value=sent) as send:
                code, out, _ = run_cli(["send", "--model", self.M, "--endpoint", "together", "--canary", cid,
                                        "--ledger", ledger])
            self.assertEqual(code, 0)
            self.assertIn("served by Together", out)
            self.assertEqual(send.call_args.args[3], L.seed_text(L.load(ledger)["canaries"][0]))
            self.assertEqual(L.load(ledger)["canaries"][0]["sends"], [sent])

    def test_serving(self):
        from collections import Counter
        with mock.patch.object(OR, "providers", return_value=[{"name": "Phala"}, {"name": "Together"}]), \
                mock.patch.object(OR, "all_models", return_value=[{"id": "a/b"}]), \
                mock.patch.object(OR, "endpoints_per_provider", return_value=Counter({"Together": 37})):
            code, out, _ = run_cli(["serving", "--provider", "Phala", "--provider", "Together"])
        self.assertEqual(code, 0)
        self.assertIn("Together    37 endpoint(s)", out)
        self.assertIn("1 of 2 listed providers serve no model right now: Phala", out)

    def test_zdr_diff_on_saved_files(self):
        with TempDir() as d:
            old, new = os.path.join(d, "old.json"), os.path.join(d, "new.json")
            with open(old, "w") as f:
                json.dump({"data": [zdr("SiliconFlow", "a/b", "siliconflow/fp8"), zdr("Fireworks", "a/b", "fireworks")]}, f)
            with open(new, "w") as f:
                json.dump({"data": [zdr("Fireworks", "a/b", "fireworks")]}, f)
            code, out, _ = run_cli(["zdr-diff", old, new, "--out", os.path.join(d, "out")])
            self.assertEqual(code, 0)
            self.assertIn("1 endpoints left the list", out)
            self.assertIn("SiliconFlow (1)", out)
            with open(os.path.join(d, "out", "removed.csv")) as f:
                self.assertEqual(f.read().splitlines()[1], "SiliconFlow,a/b,siliconflow/fp8,not checked (add --live)")


if __name__ == "__main__":
    unittest.main()
