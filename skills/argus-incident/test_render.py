"""python3 -B -m unittest discover -s skills/argus-incident"""
import copy
import json
import re
import unittest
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
            return v
        d = poison(d)
        d["missing"] = [EVIL]
        clean_page, _ = both(EXAMPLE)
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


if __name__ == "__main__":
    unittest.main()
