"""python3 -B -m unittest discover -s skills/argus-incident"""
import contextlib
import copy
import io
import json
import os
import pty
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from html.parser import HTMLParser
from pathlib import Path

import blind
import render
from fake_argus import FakeArgus

HERE = Path(__file__).parent
EXAMPLE = json.loads(re.search(r"```json\n(.*?)```", (HERE / "SKILL.md").read_text(encoding="utf-8"), re.S)[1])
EVIL = "<script>alert(1)</script>\"' onload=x\n# h\n| a | [x](javascript:1) ![i](http://evil.example/p) `c` \u202e"


def both(d):
    r = render.load(copy.deepcopy(d))
    return render.to_html(r), render.to_md(r)


class Tags(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.seen, self.attrs = set(), set()
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.seen.add(tag)
        self.attrs.update(k for k, _ in attrs)


class Render(unittest.TestCase):
    def test_example_from_skill(self):
        page, md = both(EXAMPLE)
        for s in ("WKS-2214", "T1021.001", "INC-2, INC-3", "9 min 45 s"):
            self.assertIn(s, page)
            self.assertIn(s.replace("_", r"\_"), md)
        self.assertIn("unassigned", md)
        self.assertIn("Not established.", md)

    def test_log_text_is_inert(self):
        d = copy.deepcopy(EXAMPLE)

        def poison(v, key=""):
            if isinstance(v, dict):
                return {k: poison(x, k) for k, x in v.items()}
            if isinstance(v, list):
                return [poison(x, key) for x in v]
            if key in ("title", "summary", "impact", "label", "note", "detail", "text", "source", "check",
                       "finding", "missing", "worked", "failed", "owner"):
                return EVIL[:90]
            if key == "technique":
                return "T1021 " + EVIL[:90]
            if key in ("due", "agent"):
                return EVIL[:40]
            return v
        # Every optional field is filled, so that each one is checked.
        d["steps"][0]["to"] = d["steps"][0]["from"]
        d["root_cause"] = {"text": EVIL, "status": "confirmed"}
        d["actions"][0].update(owner="x", due="x")
        d = poison(d)
        d["missing"] = [EVIL]
        plain = copy.deepcopy(EXAMPLE)
        plain["root_cause"]["text"] = "x"
        clean_page, _ = both(plain)
        page, md = both(d)
        want, got = Tags(clean_page), Tags(page)
        self.assertEqual(want.seen, got.seen)
        self.assertEqual(want.attrs, got.attrs)
        self.assertNotIn("<script", md)
        self.assertNotIn("http://", md)
        self.assertEqual(render.m("_http://a ftp://b @org"), r"\_http\[:\]//a ftp\[:\]//b @<!-- -->org")
        self.assertEqual([render.m(x) for x in ("1. a", "2) a", "- a", "10.0.0.1")], [r"1\. a", r"2\) a", r"\- a", r"10\.0.0.1"])
        self.assertNotIn("\ud800", render.clean("\ud800"))
        self.assertNotIn("\u202e", page + md)
        self.assertNotRegex(md, r"(?<!\\)\]\(")
        rows = [x for x in md.splitlines() if x.startswith("| 2026")]
        self.assertEqual(len(rows), len(EXAMPLE["steps"]))
        for row in rows:
            self.assertEqual(len(re.findall(r"(?<!\\)\|", row)), 6)

    def test_page_loads_nothing(self):
        page, _ = both(EXAMPLE)
        self.assertIn("default-src 'none'", page)
        self.assertNotRegex(page, r"(src|href)=|url\((?!#)|@import")

    def test_rejects(self):
        def broken(change):
            d = copy.deepcopy(EXAMPLE)
            change(d)
            with self.assertRaises(render.Bad) as x:
                render.load(d)
            return str(x.exception)
        self.assertIn("without evidence", broken(lambda d: d["steps"][0].update(evidence=[])))
        self.assertIn("an id from entities", broken(lambda d: d["steps"][0].update(to="nope")))
        self.assertIn("with a zone", broken(lambda d: d["steps"][0].update(ts="2026-12-24T09:17:20")))
        self.assertIn("unknown field", broken(lambda d: d.update(extra=1)))
        self.assertIn("required field", broken(lambda d: d.pop("missing")))
        self.assertIn("at most 90", broken(lambda d: d["steps"][0].update(title="x" * 91)))
        self.assertIn("up to 12", broken(lambda d: d.update(entities=d["entities"] * 7)))
        self.assertIn("duplicate", broken(lambda d: d["entities"].append(d["entities"][0])))
        self.assertIn("ATT&CK", broken(lambda d: d["steps"][0].update(technique="RDP")))
        self.assertIn("INC-12", broken(lambda d: d.update(incidents=["7"])))
        self.assertIn("at least one", broken(lambda d: d.update(incidents=[])))
        self.assertIn("true or false", broken(lambda d: d["actions"][0].update(done="no")))
        for junk in (None, [], "x", {"steps": {}, "entities": [1], "verdict": []}):
            with self.assertRaises(render.Bad):
                render.load(junk)

    def test_assumed_unsorted_and_empty(self):
        d = copy.deepcopy(EXAMPLE)
        late = dict(d["steps"][0], ts="2026-12-24T12:00:00+03:00", title="Earlier", status="assumed")
        del late["evidence"]
        d["steps"].append(late)
        page, md = both(d)
        self.assertLess(md.index("Earlier"), md.index("RDP"))
        self.assertIn("stroke-dasharray", page)
        d["steps"] = []
        page, md = both(d)
        self.assertIn("No attack steps established.", page)
        self.assertIn("No attack steps established.", md)

    def test_time_with_any_fraction(self):
        for frac, micro in (("", 0), (".5", 500000), (".12", 120000), (".123", 123000), (".123456789", 123456)):
            t = render.parse_time(f"2026-12-24T09:17:20{frac}Z")
            self.assertEqual((t.second, t.microsecond), (20, micro))
        self.assertEqual(render.parse_time("2026-12-24T12:00:00.5+03:00").hour, 9)


class Files(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "it's here"
        self.dir.mkdir()
        self.src = self.dir / "report.json"
        self.argus = FakeArgus()
        self.addCleanup(self.argus.stop)
        self.config = self.argus.config(Path(tmp.name) / "mcp.json")

    def run_main(self, *args, **change):
        if change:
            self.src.write_text(json.dumps(dict(EXAMPLE, **change)), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            code = render.main(["render.py", "--mcp-config", str(self.config), *args, str(self.src)])
        self.output = out.getvalue() + err.getvalue()
        return code

    def runs(self):
        return sorted(x.name for x in self.dir.iterdir() if x.is_dir() and not x.is_symlink())

    def names(self):
        """What a person sees behind the link; every run is complete and nothing else is left."""
        self.assertEqual([x.name for x in self.dir.iterdir() if x.name.startswith(".")], [])
        self.assertEqual(os.readlink(self.dir / "current"), self.runs()[-1])
        return sorted(x.name for x in (self.dir / "current").iterdir())

    def test_blind_review_waits_for_the_human(self):
        self.argus.hidden = {"INC-3"}  # one of the two
        self.assertEqual(self.run_main(title="Secret title"), 3)
        self.assertEqual(self.names(), ["STATUS.txt", "report.json"])
        status = (self.dir / "current/STATUS.txt").read_text()
        self.assertIn("INC-3 is in blind review", status)
        for secret in ("true_positive", "Threat", "Secret title", EXAMPLE["summary"]):
            self.assertNotIn(secret, self.output + status)
        command = shlex.split(next(x for x in status.splitlines() if "render.py" in x))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(render.main(command[1:]), 3)  # the later command asks again
            self.assertEqual(len(self.runs()), 1)
            self.argus.hidden = set()
            for _ in range(2):  # and may be repeated
                self.assertEqual(render.main(command[1:]), 0)
        self.assertEqual(self.names(), ["incident.html", "postmortem.md", "report.json"])
        self.assertEqual((len(self.runs()), self.argus.asked[-2:]), (2, ["INC-2", "INC-3"]))

    def test_report_built_later_does_not_hide_a_newer_one(self):
        self.argus.hidden = {"INC-3"}
        self.assertEqual(self.run_main(title="First"), 3)
        command = shlex.split(next(x for x in (self.dir / "current/STATUS.txt").read_text().splitlines() if "render.py" in x))
        self.argus.hidden = set()
        self.assertEqual(self.run_main(title="Second"), 0)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(render.main(command[1:]), 0)
        self.assertEqual(len(self.runs()), 3)
        self.assertIn("Second", (self.dir / "current/incident.html").read_text(encoding="utf-8"))
        self.assertIn("First", (self.dir / self.runs()[1] / "incident.html").read_text(encoding="utf-8"))

    def test_incidents_named_only_in_the_text(self):
        self.argus.hidden = {"INC-40"}
        step = copy.deepcopy(EXAMPLE["steps"])
        for text in ("INC-40", "see inc-40.", "Inc-0040", "INC 40", "INC_40", "(INC\u201140)", "\uff29\uff2e\uff23-\uff14\uff10", "INC-\u200b40", "INC-4\u200b0", "INC-\n40", "INC-40\n7"):
            step[0]["evidence"][0]["text"] = text
            for change in ({"summary": text}, {"steps": copy.deepcopy(step)}, {"missing": [text]}, {"agent": text}):
                with self.subTest(text=text, where=list(change)):
                    self.assertEqual(self.run_main(**change), 3)
                    self.assertIn("INC-40 is in blind review", self.output)
        self.argus.hidden, self.argus.missing = set(), {"INC-41"}
        self.assertEqual(self.run_main(summary="INC-41 as well"), 3)  # an unknown number is not a certain answer
        self.assertEqual(self.run_main(summary="ZINC-41, INC-12345678901234, 41, principal 41"), 0)

    def test_publishing_never_goes_back(self):
        old, new = render.run_name(1), render.run_name(2)
        for run in (new, old):
            render.publish(self.dir, run, lambda: {"x": run.encode()})
        self.assertEqual((os.readlink(self.dir / "current"), self.runs()), (new, [old, new]))
        self.assertEqual([(self.dir / r / "x").read_text() for r in (old, new)], [old, new])
        render.publish(self.dir, new, lambda: self.fail("a finished run is not built again"))

    def test_publishing_survives_an_error_at_any_step(self):
        """Every system call of publish() fails once; the same call again finishes the work."""
        for i, name in enumerate(("rename", "symlink", "replace", "readlink", "write", *["fsync"] * 6)):
            with self.subTest(name, i=i):
                run, seen = render.run_name(i + 1), []
                if name == "write":
                    broken = mock.patch.object(render, "open", create=True, side_effect=OSError(28, "no space"))
                else:
                    real, skip = getattr(os, name), [max(i - 5, 0)]

                    def f(*args, **kw):
                        if skip[0] == 0:
                            skip[0] = -1
                            seen.append(1)
                            raise OSError(28, "no space")
                        skip[0] -= 1
                        return real(*args, **kw)
                    broken = mock.patch.object(render.os, name, f)
                before = os.readlink(self.dir / "current") if i else None
                with broken, self.assertRaises(OSError):
                    render.publish(self.dir, run, lambda: {"a": b"1", "b": b"2"})
                shown = os.readlink(self.dir / "current") if render.there(self.dir / "current") else None
                self.assertIn(shown, (before, run))
                if shown:
                    self.assertEqual(len(list((self.dir / shown).iterdir())), 2)
                render.publish(self.dir, run, lambda: {"a": b"1", "b": b"2"})
                self.assertEqual((os.readlink(self.dir / "current"), self.names()), (run, ["a", "b"]))

    def test_new_directory_is_synced_even_after_an_error(self):
        """The parent of every new directory is synced in the end, though the first sync of each has failed."""
        real, failed, synced = os.fsync, set(), set()

        def fsync(fd):
            n = os.fstat(fd).st_ino
            if n not in failed:
                failed.add(n)
                raise OSError(5, "I/O error")
            real(fd)
            synced.add(n)
        path = self.dir / "a/b/c"
        with mock.patch.object(os, "fsync", fsync):
            for _ in range(20):
                try:
                    render.make_dirs(path)
                    break
                except OSError:
                    pass
        self.assertLessEqual({x.stat().st_ino for x in list(path.parents)[:3]}, synced)

    def test_everything_is_synced_before_it_is_shown(self):
        order, real = [], os.fsync

        def note(name, f):
            return lambda *a, **kw: (order.append(name), f(*a, **kw))[1]
        out = self.dir / "new/INC-7"
        with mock.patch.object(render.os, "fsync", lambda fd: (order.append(os.fstat(fd).st_ino), real(fd))), \
                mock.patch.object(render.os, "rename", note("rename", os.rename)), mock.patch.object(render.os, "replace", note("replace", os.replace)):
            render.publish(out, render.run_name(1), lambda: {"a": b"1"})
        run = out / render.run_name(1)
        ids = {p.stat().st_ino: n for p, n in ((run / "a", "file"), (run, "run"), (out, "out"), (out.parent, "parent"), (self.dir, "top"))}
        order = [ids.get(x, x) for x in order]
        self.assertEqual((order[:2], order[2:]), (["top", "parent"], ["file", "run", "rename", "out", "replace", "out"]))

    def test_no_certain_answer_means_waiting(self):
        def closed():
            self.argus.config(self.config)
            self.config.write_text(self.config.read_text().replace(str(self.argus.server_address[1]), "1"))
        cases = {
            "no configuration": lambda: self.config.unlink(), "stdio": lambda: self.config.write_text('{"mcpServers": {"argus": {"command": "x"}}}'),
            "junk": lambda: self.config.write_text("["), "no variable": lambda: self.config.write_text(self.config.read_text().replace(":-t0ken", "")),
            "nobody listens": closed, "unauthorized": lambda: self.config.write_text(self.config.read_text().replace("t0ken", "other")),
            "redirect": lambda: setattr(self.argus, "status", 307), "error": lambda: setattr(self.argus, "status", 500),
            "unknown incident": lambda: self.argus.missing.add("INC-3"), "not an MCP answer": lambda: setattr(self.argus, "raw", b"data: <html>\n\n"),
            "no answer": lambda: setattr(self.argus, "raw", b": ping\n\n"), "another card": lambda: self.argus.card.update(incident={"incident_id": "INC-9", "status": "new"}),
            "no card": lambda: self.argus.card.update(incident=None), "strange flag": lambda: self.argus.card.update(verdict_hidden="no"),
            "null flag": lambda: self.argus.card.update(verdict_hidden=None),
            # rc47: the triage profile drops the flag, so its absence proves nothing. A trial run drops it as well.
            "old server": lambda: self.argus.tools.remove("get_instruction"), "trial server": lambda: self.argus.tools.append("trial_queue"),
        }
        for name, spoil in cases.items():
            with self.subTest(name):
                self.argus.config(self.config)
                self.argus.status = self.argus.raw = None
                self.argus.missing, self.argus.card, self.argus.tools = set(), {}, ["get_instruction", "get_incident"]
                self.assertEqual(self.run_main(title="x"), 0)
                spoil()
                self.assertEqual(self.run_main(), 3)
                self.assertEqual(self.names(), ["STATUS.txt", "report.json"])
                self.assertIn("cannot make sure", (self.dir / "current/STATUS.txt").read_text())

    def test_plain_json_answers(self):
        self.argus.sse = False
        self.assertEqual(self.run_main(title="x"), 0)
        self.argus.hidden = {"INC-2"}
        self.assertEqual(self.run_main(), 3)

    def test_slow_and_endless_answers(self):
        for change in ({"SECONDS": 0}, {"MAX_ANSWER": 100}):
            for sse in (True, False):
                self.argus.sse = sse
                with mock.patch.multiple(blind, **change):
                    self.assertEqual(self.run_main(title="x"), 3)

    def test_server_that_sends_a_byte_at_a_time(self):
        for drip in ("headers", "body"):
            for self.argus.sse in (True, False):  # an event line without an end, a JSON body without an end
                with self.subTest(drip, sse=self.argus.sse), mock.patch.object(blind, "SECONDS", 1):
                    self.argus.drip, dropped, start = drip, self.argus.dropped, time.monotonic()
                    self.assertEqual(self.run_main(title="x"), 3)
                    self.assertLess(time.monotonic() - start, 3)
                    self.assertIn("too slowly", self.output)
                    end = time.monotonic() + 5
                    while self.argus.dropped == dropped and time.monotonic() < end:
                        time.sleep(0.02)
                    self.assertEqual(self.argus.dropped, dropped + 1, "the connection is still open")

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl for a certificate")
    def test_https(self):
        cert, key = self.dir.parent / "crt", self.dir.parent / "key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost", "-keyout", str(key), "-out", str(cert)], check=True, stderr=subprocess.DEVNULL)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.argus.socket = ctx.wrap_socket(self.argus.socket, server_side=True)
        text = self.config.read_text()
        for host, trust, code in (("localhost", True, 0), ("localhost", False, 3), ("127.0.0.1", True, 3)):  # unknown authority, another name
            with self.subTest(host, trust=trust), mock.patch.dict(os.environ, {"NODE_EXTRA_CA_CERTS": str(cert) if trust else ""}):
                self.config.write_text(text.replace("http://127.0.0.1", f"https://{host}"))
                self.assertEqual(self.run_main(title="x"), code)
        # A server that takes the connection and never answers the handshake.
        with socket.create_server(("127.0.0.1", 0)) as silent, mock.patch.object(blind, "SECONDS", 1):
            self.config.write_text(json.dumps({"mcpServers": {"argus": {"url": "https://localhost:%d/" % silent.getsockname()[1]}}}))
            start = time.monotonic()
            self.assertEqual(self.run_main(), 3)
            self.assertLess(time.monotonic() - start, 3)

    def test_answer_after_the_deadline_is_refused(self):
        def late(client, incidents):
            client.deadline = 0
        with mock.patch.object(blind, "ask", late):
            self.assertEqual(self.run_main(title="x"), 3)

    def test_report_about_another_incident(self):
        self.assertEqual(self.run_main("--incident", "INC-7", title="x"), 1)
        self.assertEqual((self.names(), self.argus.asked), (["STATUS.txt", "report.json"], []))

    def test_without_server_only_a_person_in_a_terminal(self):
        self.src.write_text(json.dumps(EXAMPLE), encoding="utf-8")
        argv = [sys.executable, "-B", str(HERE / "render.py"), "--without-server", str(self.src)]
        r = subprocess.run(argv, input=b"yes\n", stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual((r.returncode, self.runs()), (2, []))
        for word, code in (("no", 2), ("yes", 0)):
            ours, theirs = pty.openpty()
            p = subprocess.Popen(argv, stdin=theirs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.write(ours, word.encode() + b"\n")
            self.assertEqual(p.wait(20), code)
            os.close(ours)
            os.close(theirs)
        self.assertEqual((self.argus.asked, "incident.html" in self.names()), ([], True))

    def test_rejected_rerun_does_not_look_like_the_old_report(self):
        self.assertEqual(self.run_main(title="First run"), 0)
        self.assertEqual(self.run_main(extra=1), 1)
        self.assertEqual(self.names(), ["STATUS.txt", "report.json"])
        self.assertIn("First run", (self.dir / self.runs()[0] / "incident.html").read_text(encoding="utf-8"))

    def test_error_in_the_rendering_is_a_rejection(self):
        with mock.patch.object(render, "to_md", side_effect=OverflowError):
            self.assertEqual(self.run_main(title="x"), 1)

    def test_missing_source_changes_nothing(self):
        self.assertEqual(self.run_main(title="x"), 0)
        self.src.unlink()
        self.assertEqual(self.run_main(), 4)
        self.assertEqual(len(self.runs()), 1)

    def test_huge_and_deep_files(self):
        self.src.write_text("[" * 200000)
        self.assertEqual(self.run_main(), 1)
        self.src.write_text('{"lang": ' + "9" * 3000000 + "}")  # minutes for int() before Python 3.11
        self.assertEqual(self.run_main(), 1)
        self.src.write_text(json.dumps(EXAMPLE) + " " * render.MAX_REPORT)
        self.assertEqual(self.run_main(), 1)
        self.assertIn("at most", self.output)


if __name__ == "__main__":
    unittest.main()
