"""Commands from docs/manual.md, run in a real shell with stubs for claude and python3: what reaches
the agent is checked, not how the text looks. python3 -B -m unittest discover -s skills/argus-incident"""
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

MANUAL = Path(__file__).resolve().parents[2] / "docs/manual.md"
STUB = """#!/bin/sh
{ pwd; ls -A | wc -l | tr -d ' '; for a in "$@"; do printf '%s\\n' "$a"; done; } > "$HOME/$(basename "$0").argv"
"""


def options(argv):
    """Flag -> its values, the way the CLI groups them."""
    out, key = {}, None
    for a in argv:
        if a.startswith("--"):
            key = a
            out[key] = []
        elif key:
            out[key].append(a)
    return out


@unittest.skipUnless(MANUAL.is_file(), "the skill is installed without the manual")
class Commands(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        for name in ("claude", "python3"):
            (self.home / "stub").mkdir(exist_ok=True)
            (self.home / "stub" / name).write_text(STUB)
            (self.home / "stub" / name).chmod(0o700)
        self.blocks = re.findall(r"```sh\n(.*?)```", MANUAL.read_text(encoding="utf-8"), re.S)

    def sh(self, block):
        env = {"HOME": str(self.home), "PATH": f"{self.home / 'stub'}:{os.environ['PATH']}"}
        subprocess.run(["bash", "-ec", block], env=env, cwd=self.home, check=True, stdin=subprocess.DEVNULL)

    def one(self, *words):
        found = [b for b in self.blocks if all(w in b for w in words)]
        self.assertEqual(len(found), 1, words)
        return found[0]

    def argv(self, name):
        cwd, files, *argv = (self.home / f"{name}.argv").read_text(encoding="utf-8").splitlines()
        return cwd, int(files), argv

    def check_isolated(self, opts, config):
        self.assertIn("--restricted", opts)
        self.assertIn("--strict-mcp-config", opts)
        self.assertIn("--no-session-persistence", opts)
        self.assertEqual(opts["--permission-mode"], ["dontAsk"])
        self.assertEqual(opts["--mcp-config"], [str(config)])
        return json.loads(config.read_text())["mcpServers"]

    def test_trial(self):
        self.sh(self.one("argus-trial/mcp.json <<"))
        self.sh(self.one("claude -p", "trial_queue"))
        cwd, files, argv = self.argv("claude")
        self.assertEqual((cwd, files), (str(self.home / "argus-trial/empty"), 0))
        opts = options(argv)
        servers = self.check_isolated(opts, self.home / "argus-trial/mcp.json")
        self.assertEqual(opts["--tools"], [""])
        self.assertEqual(opts["--allowedTools"], ["mcp__argus-trial"])
        self.assertEqual(list(servers), ["argus-trial"])
        env = servers["argus-trial"]["env"]
        self.assertEqual((env["ARGUS_MCP_TRIAL"], env["ARGUS_API_TOKEN"], env["ARGUS_AGENT_TOKEN"]),
                         ("1", "${ARGUS_API_TOKEN}", "${ARGUS_AGENT_TOKEN}"))

    def test_webhook(self):
        self.sh(self.one("argus-agent/mcp.json <<"))
        self.sh(self.one("webhook.py", "claude -p"))
        argv = self.argv("python3")[2]
        agent = argv[argv.index("--") + 1:]
        self.assertEqual(agent[:2], ["claude", "-p"])
        self.assertIn("{id}", agent[2])
        opts = options(agent)
        servers = self.check_isolated(opts, self.home / "argus-agent/mcp.json")
        self.assertEqual(opts["--tools"], ["Skill,Write"])
        self.assertEqual(opts["--allowedTools"], ["mcp__argus", "Skill(argus-incident:argus-incident)", "Edit(/report.json)"])
        self.assertEqual(opts["--plugin-dir"], [str(self.home / ".claude/skills/argus-incident")])
        self.assertEqual(servers["argus"]["headers"], {"Authorization": "Bearer ${ARGUS_MCP_TOKEN}"})


if __name__ == "__main__":
    unittest.main()
