"""python3 -B -m unittest discover -s skills/argus-incident"""
import contextlib
import copy
import io
import json
import re
import shlex
import tempfile
import unittest
from unittest import mock
from html.parser import HTMLParser
from pathlib import Path

import render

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
        self.assertIn("verdict_hidden", broken(lambda d: d.pop("verdict_hidden")))
        self.assertIn("verdict_hidden", broken(lambda d: d.update(verdict_hidden="false")))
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

    def run_main(self, *args, **change):
        if change:
            self.src.write_text(json.dumps(dict(EXAMPLE, **change)), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            code = render.main(["render.py", *args, str(self.src)])
        self.output = out.getvalue() + err.getvalue()
        return code

    def names(self):
        return sorted(x.name for x in self.dir.iterdir())

    def test_blind_review_waits_for_the_human(self):
        self.assertEqual(self.run_main(verdict_hidden=True), 3)
        self.assertEqual(self.names(), ["STATUS.txt", "report.json"])
        status = (self.dir / "STATUS.txt").read_text()
        self.assertIn("Waiting for the human decision", status)
        for secret in ("true_positive", "Threat", EXAMPLE["title"], EXAMPLE["summary"]):
            self.assertNotIn(secret, self.output + status)
        command = shlex.split(next(x for x in status.splitlines() if "--after-decision" in x))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(render.main(command[1:]), 0)
        self.assertEqual(self.names(), ["incident.html", "postmortem.md", "report.json"])

    def test_rejected_rerun_does_not_leave_the_old_report(self):
        self.assertEqual(self.run_main(title="First run"), 0)
        self.assertEqual(self.run_main(extra=1), 1)
        self.assertEqual(self.names(), ["previous", "report.json"])
        self.assertIn("First run", (self.dir / "previous/incident.html").read_text(encoding="utf-8"))

    def test_half_written_report_is_removed(self):
        real, calls = render.write, []

        def full_disk(path, body):
            calls.append(path.name)
            if path.name == "postmortem.md":
                raise OSError("no space")
            real(path, body)
        with mock.patch.object(render, "write", full_disk):
            self.assertEqual(self.run_main(title="x"), 1)
        self.assertEqual((calls, self.names()), (["incident.html", "postmortem.md"], ["report.json"]))

    def test_missing_source_changes_nothing(self):
        self.assertEqual(self.run_main(title="x"), 0)
        self.src.unlink()
        self.assertEqual(self.run_main(), 1)
        self.assertEqual(self.names(), ["incident.html", "postmortem.md"])

    def test_huge_and_deep_files(self):
        self.src.write_text("[" * 200000)
        self.assertEqual(self.run_main(), 1)
        self.src.write_text(json.dumps(EXAMPLE) + " " * render.MAX_REPORT)
        self.assertEqual(self.run_main(), 1)
        self.assertIn("at most", self.output)


if __name__ == "__main__":
    unittest.main()
