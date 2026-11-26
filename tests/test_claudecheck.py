import os
import unittest
from unittest import mock

from tripwire import claudecheck as CC

from .helpers import TempDir, write_json

P, H = "/work/app", "/home/dev"
USER = "/home/dev/.claude"


def m(pattern, path, anchor=P):
    return CC.rule_matches(pattern, path, P, H, anchor)[0]


class RuleMatchTest(unittest.TestCase):
    """Cases from the path-pattern tables in Claude Code's permission docs."""

    def test_bare_name_matches_at_any_depth_under_the_working_directory(self):
        self.assertTrue(m(".env", "/work/app/.env"))
        self.assertTrue(m(".env", "/work/app/config/.env"))
        self.assertEqual(m(".env", "/work/app/.env"), m("**/.env", "/work/app/.env"))
        self.assertFalse(m(".env", "/work/other/.env"))
        self.assertFalse(m(".env", "/work/.env"))

    def test_dot_slash_is_the_top_level_only(self):
        self.assertTrue(m("./.env", "/work/app/.env"))
        self.assertFalse(m("./.env", "/work/app/config/.env"))

    def test_absolute_home_and_settings_source_anchors(self):
        self.assertTrue(m("//**/.env", "/srv/site/.env"))
        self.assertTrue(m("~/.aws/**", "/home/dev/.aws/credentials"))
        # In user settings, /secrets/** means ~/.claude/secrets, not the project's secrets folder.
        self.assertTrue(m("/secrets/**", "/home/dev/.claude/secrets/a", anchor=USER))
        self.assertFalse(m("/secrets/**", "/work/app/secrets/a", anchor=USER))

    def test_wildcards_and_folder_rules(self):
        self.assertTrue(m(".env.*", "/work/app/apps/api/.env.staging"))
        self.assertFalse(m(".env.*", "/work/app/.env"))
        self.assertTrue(m("*.env", "/work/app/sample.env"))
        self.assertTrue(m("*.env", "/work/app/.env"))
        self.assertTrue(m("secrets/**", "/work/app/vendor/secrets/key.pem"))  # single folder: any depth for deny
        self.assertFalse(m("src/components/**", "/work/app/vendor/src/components/a.ts"))

    def test_negation_carves_out_within_one_file_only(self):
        same = [("*.env", P, "project"), ("!sample.env", P, "project")]
        self.assertFalse(CC.denied(same, "/work/app/sample.env", P, H))
        self.assertTrue(CC.denied(same, "/work/app/prod.env", P, H))
        other = [("*.env", P, "managed"), ("!sample.env", P, "project")]
        self.assertTrue(CC.denied(other, "/work/app/sample.env", P, H))
        first = [("!sample.env", P, "project"), ("*.env", P, "project")]
        self.assertTrue(CC.denied(first, "/work/app/sample.env", P, H))


class SandboxPathTest(unittest.TestCase):
    def test_prefixes(self):
        self.assertEqual(CC.sandbox_path("./out", H, USER), "/home/dev/.claude/out")
        self.assertEqual(CC.sandbox_path("out", H, P), "/work/app/out")
        self.assertEqual(CC.sandbox_path("~/.aws", H, P), "/home/dev/.aws")
        self.assertEqual(CC.sandbox_path("/tmp/build", H, P), "/tmp/build")
        self.assertEqual(CC.sandbox_path("//tmp/build", H, P), "/tmp/build")

    def test_coverage(self):
        self.assertTrue(CC.sandbox_covers(["/home/dev/**/.env"], "/home/dev/site/.env"))
        self.assertFalse(CC.sandbox_covers(["/home/dev/**/.env"], "/var/www/site/.env"))
        self.assertTrue(CC.sandbox_covers(["/home/dev/.aws"], "/home/dev/.aws/credentials"))


@mock.patch.object(CC, "MANAGED", {})
class CheckTest(unittest.TestCase):
    def setUp(self):
        self._h, self._p = TempDir(), TempDir()
        self.home, self.project = self._h.__enter__(), self._p.__enter__()
        for rel in (".env", "config/.env.local"):
            os.makedirs(os.path.dirname(os.path.join(self.project, rel)), exist_ok=True)
            open(os.path.join(self.project, rel), "w").close()

    def tearDown(self):
        self._h.__exit__(None, None, None)
        self._p.__exit__(None, None, None)

    def run_check(self, environ=None, tools=("bwrap", "socat")):
        return CC.check(self.project, home=self.home, environ=environ or {},
                        which=lambda t: f"/usr/bin/{t}" if t in tools else None)

    def levels(self, result):
        return [(level, text.split(":")[0].split(" (")[0]) for level, text in result["findings"]]

    def user(self, data):
        write_json(os.path.join(self.home, ".claude", "settings.json"), data)

    def test_no_settings(self):
        r = self.run_check()
        self.assertFalse(r["ok"])
        self.assertEqual(r["findings"][0][0], "FAIL")
        self.assertIn("Sandbox is off", r["findings"][1][1])
        self.assertIn('"Read(.env)"', CC.render(r))

    def test_top_level_rule_misses_nested_env_files(self):
        self.user({"permissions": {"deny": ["Read(./.env)", "Read(./.env.*)"]}})
        r = self.run_check()
        self.assertFalse(r["ok"])
        self.assertIn("config/.env.local", r["findings"][0][1])
        self.assertIn("(real files)", r["findings"][0][1])

    def test_recommended_settings_and_projects_outside_home(self):
        self.user(CC.RECOMMENDED_USER)
        r = self.run_check()
        self.assertTrue(r["ok"])
        self.assertEqual(r["findings"][0][0], "OK")
        # ~/**/.env doesn't reach a project that lives outside the home folder ...
        self.assertTrue(any(level == "WARN" and "denyRead doesn't cover" in t for level, t in r["findings"]))
        # ... the project-level block fixes that.
        write_json(os.path.join(self.project, ".claude", "settings.json"), CC.RECOMMENDED_PROJECT)
        r = self.run_check()
        self.assertEqual([lv for lv, _ in r["findings"]], ["OK", "OK"])

    def test_sandbox_warnings(self):
        self.user({"permissions": {"deny": ["Read(.env)", "Read(.env.*)"]},
                   "sandbox": {"enabled": True, "filesystem": {"denyRead": ["//**/.env", "//**/.env.*"]}}})
        r = self.run_check(tools=("bwrap",))
        texts = " ".join(t for _, t in r["findings"])
        self.assertIn("allowUnsandboxedCommands isn't false", texts)
        self.assertIn("needs socat", texts)
        self.assertIn("Sandbox denyRead covers", texts)

    def test_a_false_in_user_settings_holds_over_a_project_true(self):
        self.user(CC.RECOMMENDED_USER)
        write_json(os.path.join(self.project, ".claude", "settings.json"),
                   {"sandbox": {"allowUnsandboxedCommands": True, **CC.RECOMMENDED_PROJECT["sandbox"]}})
        texts = " ".join(t for _, t in self.run_check()["findings"])
        self.assertNotIn("allowUnsandboxedCommands", texts)

    def test_where_prompts_go(self):
        self.user({"permissions": {"deny": ["Read(.env)", "Read(.env.*)"]},
                   "env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:8082"}})
        texts = " ".join(t for _, t in self.run_check()["findings"])
        self.assertIn("ANTHROPIC_BASE_URL (user settings) sends every prompt", texts)
        self.assertIn("to 127.0.0.1", texts)
        texts = " ".join(t for _, t in self.run_check({"ANTHROPIC_BASE_URL": "https://free-router.example/v1"})["findings"])
        self.assertIn("(environment)", texts)
        texts = " ".join(t for _, t in self.run_check({"ANTHROPIC_BASE_URL": "https://api.anthropic.com"})["findings"])
        self.assertNotIn("ANTHROPIC_BASE_URL", texts)

    def test_claudeignore_and_broken_json(self):
        open(os.path.join(self.project, ".claudeignore"), "w").close()
        os.makedirs(os.path.join(self.project, ".claude"))
        with open(os.path.join(self.project, ".claude", "settings.local.json"), "w") as f:
            f.write('{"permissions": {"deny": ["Read(.env)"],}}')  # trailing comma: strict JSON says no
        r = self.run_check()
        texts = " ".join(t for _, t in r["findings"])
        self.assertIn(".claudeignore has no effect", texts)
        self.assertIn("settings.local.json", r["findings"][0][1])
        self.assertEqual(r["findings"][0][0], "FAIL")


if __name__ == "__main__":
    unittest.main()
