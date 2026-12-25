"""Commands from docs/manual.md, run in a real shell with stubs for claude and python3: what reaches
the agent is checked, not how the text looks. python3 -B -m unittest discover -s skills/argus-incident"""
import contextlib
import json
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_webhook import hook, post, until
from webhook import claude_problems

MANUAL = Path(__file__).resolve().parents[2] / "docs/manual.md"
SECRET = "s" * 32
# The command from the rc48 manual, word for word; only the placeholder of the secret is filled in.
RC48 = f"""mkdir -p ~/argus-agent && cd ~/argus-agent
export ARGUS_WEBHOOK_SECRET={SECRET}      # тот же, что в .env ARGUS
python3 ~/.claude/skills/argus-incident/webhook.py --listen 0.0.0.0:8787 --cert /etc/argus-agent/agent.crt \\
  --key /etc/argus-agent/agent.key -- \\
  claude -p "Разбери {{id}} скиллом argus-incident и запиши вывод" \\
  --permission-mode dontAsk --tools "Skill,Read,Write,Edit" \\
  --allowedTools "mcp__argus,Skill,Edit(/argus-reports/**)"
"""
GOOD = ["claude", "-p", "look at {id}", "--restricted", "--strict-mcp-config", "--tools", "Skill,Write"]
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

    def real_receiver(self, block, **env):
        """Runs the block with the real webhook.py; only the certificate and the address are changed."""
        with socket.create_server(("127.0.0.1", 0)) as s:
            self.addr = s.getsockname()
        block = re.sub(r"--(cert|key) /etc/argus-agent/agent\.(crt|key)", "", block).replace("0.0.0.0:8787", "%s:%d" % self.addr)
        (self.home / "stub/python3").write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -B "$@"\n')
        skills = self.home / ".claude/skills"
        skills.mkdir(parents=True)
        (skills / "argus-incident").symlink_to(Path(__file__).resolve().parent)
        self.output = self.home / "output"
        with open(self.output, "wb") as out:
            p = subprocess.Popen(["bash", "-ec", block], cwd=self.home, stdin=subprocess.DEVNULL, stdout=out, stderr=out, start_new_session=True,
                                 env={"HOME": str(self.home), "PATH": f"{self.home / 'stub'}:{os.environ['PATH']}", "ARGUS_WEBHOOK_SECRET": SECRET, "ARGUS_MCP_TOKEN": "t", **env})

        def stop():
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(p.pid, signal.SIGTERM)
            p.wait(20)
        self.addCleanup(stop)
        return p

    def said(self, text):
        return until(lambda: text in (t := self.output.read_text(encoding="utf-8")) and t)

    def test_receiver_accepts_the_command_from_the_manual(self):
        self.sh(self.one("argus-agent/mcp.json <<"))
        self.real_receiver(self.one("webhook.py", "claude -p"))
        self.said("listening on")
        self.assertEqual(post(self.addr, hook()), 202)  # the stub agent leaves nothing
        self.assertNotIn("WARNING", self.said("the agent left no report.json"))

    def test_receiver_refuses_the_rc48_command(self):
        self.assertNotEqual(self.real_receiver(RC48).wait(20), 0)
        text = self.output.read_text(encoding="utf-8")
        for part in ("--restricted", "--strict-mcp-config", "docs/manual.md", "приёмник вебхука", "ARGUS_ALLOW_UNSAFE_AGENT_COMMAND"):
            self.assertIn(part, text)
        for part in ("Разбери", "mcp__argus", "Traceback", "listening"):
            self.assertNotIn(part, text)

    def test_rc48_command_with_the_opt_out(self):
        # The stub does what an rc48 agent did: the report goes to argus-reports/ of its directory.
        (self.home / "stub/claude").write_text("#!/bin/sh\nmkdir -p argus-reports/INC-7 && echo '{}' > argus-reports/INC-7/report.json\n")
        self.real_receiver(RC48, ARGUS_ALLOW_UNSAFE_AGENT_COMMAND="1")
        text = self.said("listening on")
        self.assertIn("WARNING", text)
        self.assertIn("no --restricted; no --strict-mcp-config", text)
        self.assertEqual(post(self.addr, hook()), 202)
        self.assertIn("docs/manual.md", self.said("the agent left no report.json").split("the agent left")[1])
        status = self.home / "argus-agent/argus-reports/INC-7/current/STATUS.txt"
        until(lambda: status.exists() and "docs/manual.md" in status.read_text(encoding="utf-8"))

    def test_opt_out_needs_the_exact_value(self):
        self.assertNotEqual(self.real_receiver(RC48, ARGUS_ALLOW_UNSAFE_AGENT_COMMAND="0").wait(20), 0)


class Guard(unittest.TestCase):
    def test_accepted(self):
        for command in (GOOD, ["/opt/bin/claude", *GOOD[1:]], [*GOOD[:-2], "--tools="], [*GOOD[:-2], "--tools", ""], [*GOOD[:-2], "--tools=Skill,Write"],
                        ["./agent.sh", "{id}"], ["codex", "--dangerously-skip-permissions"]):
            self.assertEqual(claude_problems(command), [], command)

    def test_refused(self):
        for drop, name in (("--restricted", "--restricted"), ("--strict-mcp-config", "--strict-mcp-config")):
            self.assertEqual(claude_problems([a for a in GOOD if a != drop]), [f"no {name}"])
        for tools in ([], ["--tools"], ["--tools", "default"], ["--tools=default"], ["--tools", "Skill,default"], ["--tools", "--verbose"]):
            self.assertEqual(claude_problems(GOOD[:-2] + tools), ["no --tools with a list of tools"], tools)
        for bypass in (["--dangerously-skip-permissions"], ["--allow-dangerously-skip-permissions"], ["--dangerously-skip-permissions=true"],
                       ["--permission-mode", "bypassPermissions"], ["--permission-mode=bypassPermissions"],
                       ["--permission-mode", "dontAsk", "--permission-mode=bypassPermissions"]):
            self.assertEqual(claude_problems(GOOD + bypass), ["permission checks are bypassed"], bypass)
        # After -- everything is text for the agent, not flags.
        self.assertEqual(len(claude_problems(["claude", "-p", "--", *GOOD[3:]])), 3)


if __name__ == "__main__":
    unittest.main()
