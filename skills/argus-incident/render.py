#!/usr/bin/env python3
"""report.json → incident.html (отчёт об атаке) и postmortem.md.

    python3 render.py [--mcp-config mcp.json] report.json [каталог]
    python3 render.py --without-server report.json [каталог]

Каждый запуск создаёт в каталоге новый подкаталог с временем в имени и больше его не меняет, а ссылка
current указывает на самый новый. Прежние отчёты остаются как есть.

Перед сборкой спрашивает у ARGUS каждый инцидент, номер которого есть в отчёте: пока идёт слепой разбор
или ответа нет, вместо отчёта — STATUS.txt с командой на потом. --without-server — для человека в
терминале, у которого нет доступа к argus-mcp: он сам подтверждает, что инциденты закрыты.
Коды выхода: 0 — готово, 1 — report.json отклонён, 2 — неверный вызов, 3 — ждём, 4 — ошибка диска.

Только стандартная библиотека. Значения из журналов пишет в том числе атакующий,
поэтому любая строка экранируется здесь, а не там, где отчёт составляли.
"""
import argparse
import contextlib
import fcntl
import html
import json
import os
import re
import shlex
import shutil
import sys
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

import blind

VERDICTS = {"true_positive": ("Угроза", "Threat", "err"),
            "benign_true_positive": ("Разрешённая активность", "Authorised activity", "ok"),
            "false_positive": ("Ложное срабатывание", "False positive", "ok"),
            "undetermined": ("Данных не хватило", "Not enough data", "warn")}
CONFIDENCE = {"high": ("высокая", "high"), "medium": ("средняя", "medium"), "low": ("низкая", "low")}
SEVERITY = {"critical": ("критический", "critical", "err"), "high": ("высокий", "high", "high"),
            "medium": ("средний", "medium", "warn"), "low": ("низкий", "low", "fg2")}
STATUS = {"confirmed": ("подтверждено", "confirmed"), "assumed": ("предположение", "assumed")}
KINDS = {"contain": ("Остановить", "Contain"), "fix": ("Исправить", "Fix"),
         "prevent": ("Не допустить снова", "Prevent"), "detect": ("Замечать раньше", "Detect")}
ROLES = {"attacker": ("атакующий", "attacker", "err"), "pivot": ("точка перехода", "pivot", "high"),
         "account": ("учётная запись", "account", "new"), "target": ("цель", "target", "warn"),
         "other": ("участник", "involved", "info")}

L = {
    "report": ("Отчёт об инциденте", "Incident report"), "postmortem": ("Постмортем", "Postmortem"),
    "summary": ("Коротко", "Summary"), "impact": ("Последствия", "Impact"),
    "path": ("Путь атаки", "Attack path"), "steps": ("Шаги и доказательства", "Steps and evidence"),
    "entities": ("Участники", "Entities"), "checks": ("Что проверено", "Checks"),
    "missing": ("Чего не хватило", "Missing data"), "cause": ("Причина", "Root cause"),
    "detection": ("Обнаружение", "Detection"), "worked": ("Сработало", "What worked"),
    "failed": ("Не сработало", "What did not"), "actions": ("Что сделать", "Action items"),
    "timeline": ("Хронология", "Timeline"), "verdict": ("Вывод", "Verdict"),
    "confidence": ("уверенность", "confidence"), "severity": ("Уровень", "Severity"),
    "first": ("Первое событие", "First event"), "detected": ("Обнаружено", "Detected"),
    "ttd": ("До обнаружения", "Time to detect"), "span": ("Длительность", "Duration"),
    "time": ("Время, UTC", "Time, UTC"), "what": ("Что произошло", "What happened"),
    "source": ("Источник", "Source"), "status": ("Статус", "Status"), "owner": ("Ответственный", "Owner"),
    "due": ("Срок", "Due"), "nobody": ("не назначен", "unassigned"), "done": ("сделано", "done"),
    "todo": ("предложено", "proposed"), "unknown": ("неизвестно", "unknown"),
    "none": ("Не установлено.", "Not established."),
    "legend": ("сплошная линия — есть запись в журнале, пунктир — предположение",
               "solid line: backed by a log record; dashed: assumed"),
    "draft": ("Черновик агента {0}. Перед рассылкой его должен проверить человек.",
              "Draft by agent {0}. A person must review it before it is shared."),
    "nosteps": ("Шагов атаки не установлено.", "No attack steps established."),
}

CONTROL = re.compile("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]")


MAX_REPORT = 4 * 1024 * 1024
RUN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}\.[0-9]{9}(-pending|Z(\.built)?)")
# Номер инцидента в любом написании: inc-007, INC 7, INC_7, с любым тире.
MENTION = re.compile(r"(?<![^\W\d_])INC[\s_\-\u2010-\u2015\u2212]{0,3}0*([0-9]+)", re.I)


class Bad(Exception):
    pass


def parse_time(v):
    """ISO 8601 с зоной. До Python 3.11 fromisoformat не знает Z и доли секунды не из 3 или 6 цифр."""
    v = re.sub(r"[Zz]$", "+00:00", v)
    v = re.sub(r"\.([0-9]+)", lambda x: "." + x[1][:6].ljust(6, "0"), v, count=1)
    t = datetime.fromisoformat(v)
    if t.tzinfo is None:
        raise ValueError("no zone")
    return t.astimezone(timezone.utc)


# ---------------------------------------------------------------- проверка

class Check:
    """Схема report.json. Собирает все ошибки сразу, чтобы агент исправил их за один заход."""

    def __init__(self):
        self.problems = []

    def bad(self, path, why):
        self.problems.append(f"{path}: {why}")

    def obj(self, path, v, required, optional=()):
        if not isinstance(v, dict):
            self.bad(path, "expected an object")
            return {}
        for k in v:
            if k not in required and k not in optional:
                self.bad(f"{path}.{clean(k)[:40]}", "unknown field")
        for k in required:
            if k not in v:
                self.bad(f"{path}.{k}", "required field")
        return v

    def text(self, path, v, limit=2000, empty=False):
        if not isinstance(v, str) or (not v.strip() and not empty):
            self.bad(path, "expected text")
            return ""
        if len(v) > limit:
            self.bad(path, f"at most {limit} characters")
        return clean(v).strip()

    def enum(self, path, v, allowed):
        if not isinstance(v, str) or v not in allowed:
            self.bad(path, "one of " + ", ".join(allowed))
            return next(iter(allowed))
        return v

    def list(self, path, v, limit=60):
        if not isinstance(v, list) or len(v) > limit:
            self.bad(path, f"expected a list of up to {limit} items")
            return []
        return v

    def time(self, path, v):
        try:
            return parse_time(v)
        except (TypeError, ValueError, OverflowError):
            self.bad(path, "expected ISO 8601 time with a zone, e.g. 2026-12-24T09:13:57Z")
            return datetime(1970, 1, 1, tzinfo=timezone.utc)


def clean(s):
    """Переводы строк — в пробел; управляющие и меняющие направление письма — видимым кодом."""
    s = re.sub(r"[\r\n\t]+", " ", str(s))
    return CONTROL.sub(lambda m: f"\\u{ord(m[0]):04x}", s)


def load(raw):
    c = Check()
    d = c.obj("report", raw,
              ("lang", "incidents", "title", "severity", "agent", "verdict", "summary", "entities", "steps",
               "checks", "missing", "root_cause", "actions"),
              ("impact", "detected_at", "detection"))
    g = d.get
    r = {"lang": c.enum("lang", g("lang"), ("ru", "en")),
         "title": c.text("title", g("title"), 200), "agent": c.text("agent", g("agent"), 64),
         "severity": c.enum("severity", g("severity"), SEVERITY),
         "summary": c.text("summary", g("summary")), "impact": c.text("impact", g("impact", ""), empty=True)}
    r["incidents"] = [c.text(f"incidents[{i}]", x, 32) for i, x in enumerate(c.list("incidents", g("incidents"), 20))]
    for x in r["incidents"]:
        if not re.fullmatch(r"INC-[0-9]{1,12}", x):
            c.bad("incidents", "expected numbers like INC-12")
    if not r["incidents"]:
        c.bad("incidents", "at least one number is required")
    r["detected_at"] = c.time("detected_at", g("detected_at")) if g("detected_at") is not None else None

    v = c.obj("verdict", g("verdict"), ("decision", "confidence"))
    r["verdict"] = c.enum("verdict.decision", v.get("decision"), VERDICTS)
    r["confidence"] = c.enum("verdict.confidence", v.get("confidence"), CONFIDENCE)

    r["entities"], ids = [], set()
    for i, e in enumerate(c.list("entities", g("entities"), 12)):
        p = f"entities[{i}]"
        e = c.obj(p, e, ("id", "label", "role"), ("note",))
        x = {"id": c.text(p + ".id", e.get("id"), 40), "label": c.text(p + ".label", e.get("label"), 200),
             "role": c.enum(p + ".role", e.get("role"), ROLES), "note": c.text(p + ".note", e.get("note", ""), 500, True)}
        if x["id"] in ids:
            c.bad(p + ".id", "duplicate")
        ids.add(x["id"])
        r["entities"].append(x)

    r["steps"] = []
    for i, s in enumerate(c.list("steps", g("steps"))):
        p = f"steps[{i}]"
        s = c.obj(p, s, ("ts", "from", "to", "title", "status"), ("detail", "technique", "evidence"))
        x = {"ts": c.time(p + ".ts", s.get("ts")), "title": c.text(p + ".title", s.get("title"), 90),
             "detail": c.text(p + ".detail", s.get("detail", ""), 1000, True),
             "status": c.enum(p + ".status", s.get("status"), STATUS),
             "technique": c.text(p + ".technique", s.get("technique", ""), 120, True), "evidence": []}
        if x["technique"] and not re.match(r"T\d{4}(\.\d{3})?\b", x["technique"]):
            c.bad(p + ".technique", "starts with an ATT&CK id, e.g. T1003.001 LSASS Memory")
        for k in ("from", "to"):
            x[k] = s.get(k)
            if not isinstance(x[k], str) or x[k] not in ids:
                c.bad(f"{p}.{k}", "an id from entities")
        for j, e in enumerate(c.list(p + ".evidence", s.get("evidence", []), 10)):
            q = f"{p}.evidence[{j}]"
            e = c.obj(q, e, ("ts", "source", "text"))
            x["evidence"].append({"ts": c.time(q + ".ts", e.get("ts")), "source": c.text(q + ".source", e.get("source"), 100),
                                  "text": c.text(q + ".text", e.get("text"), 600)})
        if x["status"] == "confirmed" and not x["evidence"]:
            c.bad(p, "confirmed without evidence: add a log record or use assumed")
        r["steps"].append(x)
    r["steps"].sort(key=lambda x: x["ts"])

    r["checks"] = []
    for i, x in enumerate(c.list("checks", g("checks"), 30)):
        x = c.obj(f"checks[{i}]", x, ("check", "finding"))
        r["checks"].append((c.text(f"checks[{i}].check", x.get("check"), 300), c.text(f"checks[{i}].finding", x.get("finding"), 1000)))
    r["missing"] = [c.text(f"missing[{i}]", x, 300) for i, x in enumerate(c.list("missing", g("missing"), 20))]

    rc = c.obj("root_cause", g("root_cause"), ("text", "status"))
    r["cause"] = c.text("root_cause.text", rc.get("text", ""), empty=True)
    r["cause_status"] = c.enum("root_cause.status", rc.get("status"), STATUS)
    det = c.obj("detection", g("detection", {}), (), ("worked", "failed"))
    for k in ("worked", "failed"):
        r[k] = [c.text(f"detection.{k}[{i}]", x, 500) for i, x in enumerate(c.list(f"detection.{k}", det.get(k, []), 20))]

    r["actions"] = []
    for i, a in enumerate(c.list("actions", g("actions"), 30)):
        p = f"actions[{i}]"
        a = c.obj(p, a, ("text", "kind"), ("owner", "due", "done"))
        if not isinstance(a.get("done", False), bool):
            c.bad(p + ".done", "true or false")
        r["actions"].append({"text": c.text(p + ".text", a.get("text"), 500), "kind": c.enum(p + ".kind", a.get("kind"), KINDS),
                             "owner": c.text(p + ".owner", a.get("owner", ""), 100, True),
                             "due": c.text(p + ".due", a.get("due", ""), 40, True), "done": a.get("done", False)})
    if c.problems:
        raise Bad("\n".join(c.problems))
    return r


# ---------------------------------------------------------------- общее

def span(seconds, en):
    s = int(seconds)
    d, h, m, s = s // 86400, s % 86400 // 3600, s % 3600 // 60, s % 60
    units = zip((d, h, m, s), ("d", "h", "min", "s") if en else ("д", "ч", "мин", "с"))
    return " ".join([f"{n} {u}" for n, u in units if n][:2]) or ("0 s" if en else "0 с")


def facts(r, t, en):
    """Числа шапки считает скрипт: их нельзя сочинить."""
    out, st = [], r["steps"]
    if st:
        out.append((t("first"), f"{st[0]['ts']:%Y-%m-%d %H:%M:%S}"))
        out.append((t("span"), span((st[-1]["ts"] - st[0]["ts"]).total_seconds(), en)))
    if r["detected_at"]:
        out.append((t("detected"), f"{r['detected_at']:%Y-%m-%d %H:%M:%S}"))
        if st and r["detected_at"] >= st[0]["ts"]:
            out.append((t("ttd"), span((r["detected_at"] - st[0]["ts"]).total_seconds(), en)))
    return out


# ---------------------------------------------------------------- HTML

# Цвета — из web/src/app/globals.css консоли.
CSS = """
:root{--bg:#0a0b0d;--card:#101216;--up:#16181d;--line:#1e2127;--line2:#2a2e37;--fg:#e6e8eb;--fg2:#c5c9d0;--mut:#9ba1ac;--dim:#7d838e;
--ok:#c3e88d;--warn:#ffcb6b;--high:#f78c6c;--err:#f07178;--info:#82aaff;--new:#c792ea;
--sans:"IBM Plex Sans",system-ui,-apple-system,"Segoe UI",sans-serif;--mono:"IBM Plex Mono",ui-monospace,Menlo,Consolas,monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg2);font:15px/1.6 var(--sans);-webkit-font-smoothing:antialiased;overflow-wrap:anywhere}
main{max-width:1120px;margin:0 auto;padding:28px 24px 64px}
header{display:flex;justify-content:space-between;gap:16px;padding-bottom:16px;border-bottom:1px solid var(--line);font:13px var(--mono);color:var(--dim)}
header b{color:var(--fg)}header span:first-child{white-space:nowrap}
h1{margin:32px 0 12px;font-size:32px;line-height:1.2;letter-spacing:-.02em;color:var(--fg);text-wrap:balance}
h2{margin:0;padding:12px 16px;font-size:14px;color:var(--fg);border-bottom:1px solid var(--line)}
h3{margin:0 0 6px;font-size:13px;color:var(--fg)}
p{margin:0}
.lead{max-width:75ch;font-size:17px;margin-top:16px}
.badge{display:inline-block;margin:0 6px 4px 0;padding:2px 8px;border-radius:6px;border:1px solid var(--line2);font-size:12px;color:var(--c,var(--mut));white-space:nowrap}
.t-err{--c:var(--err)}.t-ok{--c:var(--ok)}.t-warn{--c:var(--warn)}.t-high{--c:var(--high)}.t-info{--c:var(--info)}.t-new{--c:var(--new)}.t-fg2{--c:var(--fg2)}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:24px 0}
.facts div,section{background:var(--card);border:1px solid var(--line);border-radius:10px}
.facts div{padding:14px 16px;font-size:12px;color:var(--mut)}
.facts b{display:block;margin-top:4px;font:500 18px var(--mono);color:var(--fg)}
section{margin-top:16px}
.in{padding:16px}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:0 16px}
.scroll{overflow-x:auto;padding:8px 16px}
svg{display:block}
svg text{font-family:var(--sans);font-size:12px;fill:var(--fg2)}
svg .m{font-family:var(--mono);fill:var(--dim)}
.note{padding:0 16px 14px;font-size:12px;color:var(--dim)}
.step{display:grid;grid-template-columns:88px 1fr;gap:16px;padding:14px 16px;border-top:1px solid var(--line)}
.step:first-of-type{border-top:0}
.step time{font:13px/1.7 var(--mono);color:var(--mut)}
.ev{margin-top:8px;padding:8px 10px;background:var(--bg);border:1px solid var(--line);border-radius:8px;font:12px/1.6 var(--mono)}
.ev span{color:var(--dim)}
table{width:100%;border-collapse:collapse;font-size:14px}
td,th{padding:10px 16px;text-align:left;vertical-align:top;border-top:1px solid var(--line)}
tr:first-child th{border-top:0;font-size:12px;font-weight:500;color:var(--mut)}
td:first-child{color:var(--fg)}
ul{margin:0;padding-left:18px}li+li{margin-top:6px}
footer{margin-top:24px;font-size:12px;color:var(--dim)}
@media(max-width:640px){.step{grid-template-columns:1fr;gap:4px}h1{font-size:25px}}
@media print{:root{--bg:#fff;--card:#fff;--up:#f4f5f7;--line:#d5d8dd;--line2:#b5bac2;--fg:#111;--fg2:#222;--mut:#555;--dim:#666;
--ok:#3c6b0f;--warn:#7a5600;--high:#a3401c;--err:#b0212b;--info:#1f4fae;--new:#6f33a0}
main{padding:0;max-width:none}.step,tr,.facts{break-inside:avoid}.scroll{overflow:visible}svg{max-width:100%;height:auto}}
"""


def e(s):
    return html.escape(str(s), quote=True)


def fit(s, n):
    return s if len(s) <= n else s[:n - 1] + "…"


def halves(s, n):
    """Имя дорожки: одна строка посередине или две, по возможности с разрывом на границе слова."""
    if len(s) <= n:
        return [(32, s)]
    fits = [k + 1 for k, ch in enumerate(s[:n]) if ch in " -–./:@_" and len(s) - k - 1 <= n]
    cut = max((k for k in fits if s[k - 1] in " –-"), default=max(fits, default=n))
    return [(23, s[:cut].strip()), (38, fit(s[cut:].strip(), n))]


def diagram(r, i):
    """Дорожки — участники, строки — шаги по времени, стрелка — кто на кого воздействовал."""
    used = {s[k] for s in r["steps"] for k in ("from", "to")}
    lanes = [x for x in r["entities"] if x["id"] in used]
    # Полотно отчёта — около 1050 px: до восьми дорожек помещаются без прокрутки.
    left, gap, top, row = 84, max(116, min(260, 960 // max(len(lanes), 1))), 78, 50
    x = {n["id"]: left + gap * k + gap // 2 for k, n in enumerate(lanes)}
    w, h = left + gap * len(lanes), top + row * len(r["steps"]) + 16
    o = [f'<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="{e(L["path"][i])}"><defs>']
    for st, col in (("confirmed", "err"), ("assumed", "dim")):
        o.append(f'<marker id="a-{st}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" orient="auto">'
                 f'<path d="M0 0 8 4 0 8z" style="fill:var(--{col})"/></marker>')
    o.append("</defs>")
    for n in lanes:
        cx, role = x[n["id"]], ROLES[n["role"]]
        bw = gap - 10
        o.append(f'<line x1="{cx}" y1="62" x2="{cx}" y2="{h}" style="stroke:var(--line2)"/>'
                 f'<rect x="{cx - bw // 2}" y="6" width="{bw}" height="56" rx="8" style="fill:var(--up);stroke:var(--{role[2]})"/>'
                 + "".join(f'<text x="{cx}" y="{y}" text-anchor="middle" style="fill:var(--fg)">{e(line)}<title>{e(n["label"])}</title></text>'
                           for y, line in halves(n["label"], bw // 8)) +
                 f'<text x="{cx}" y="54" text-anchor="middle" style="font-size:11px;fill:var(--{role[2]})">{role[i]}</text>')
    for k, s in enumerate(r["steps"]):
        y, a, b = top + row * k + 34, x[s["from"]], x[s["to"]]
        col, dash = ("err", "") if s["status"] == "confirmed" else ("dim", ";stroke-dasharray:5 4")
        line = f'style="fill:none;stroke-width:1.5;stroke:var(--{col}){dash}" marker-end="url(#a-{s["status"]})"'
        text = f"{k + 1}. {s['title']}"
        size = len(text) * 7
        o.append(f'<text class="m" x="0" y="{y + 4}">{s["ts"]:%H:%M:%S}</text>')
        if a == b:
            # Действие на самом узле. Не помещается справа — подпись уходит влево.
            right = a + 30 + size <= w or a - left < w - a
            d, anchor = (1, "start") if right else (-1, "end")
            o.append(f'<path d="M{a} {y - 9}h{22 * d}v18h{-18 * d}" {line}/>')
            tx, ty, room = a + 30 * d, y + 4, (w - a - 30 if right else a - left - 30)
        else:
            o.append(f'<line x1="{a}" y1="{y}" x2="{b + (-3 if b > a else 3)}" y2="{y}" {line}/>')
            # В строке одна подпись: она может быть длиннее стрелки, но не выходит за полотно.
            anchor, room = "middle", w - left
            half = min(size, room) // 2
            tx, ty = max(left + half, min(w - half, (a + b) // 2)), y - 8
        # Обводка цветом фона: подпись читается поверх линий дорожек.
        o.append(f'<text x="{tx}" y="{ty}" text-anchor="{anchor}" style="paint-order:stroke;stroke:var(--card);stroke-width:5px">'
                 f'{e(fit(text, max(room // 7, 8)))}<title>{e(text)}</title></text>')
    o.append("</svg>")
    return "".join(o)


def to_html(r):
    i = 1 if r["lang"] == "en" else 0
    t = lambda k: L[k][i]
    sec = lambda title, body: f"<section><h2>{e(title)}</h2>{body}</section>"
    ul = lambda xs: "<ul>" + "".join(f"<li>{e(x)}</li>" for x in xs) + "</ul>"
    v, sv = VERDICTS[r["verdict"]], SEVERITY[r["severity"]]
    label = {x["id"]: x["label"] for x in r["entities"]}
    o = [f'<!doctype html><html lang="{r["lang"]}"><head><meta charset="utf-8">'
         '<meta name="viewport" content="width=device-width,initial-scale=1">'
         "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
         f'<title>{e(", ".join(r["incidents"]))} · {e(r["title"])}</title><style>{CSS}</style></head><body><main>'
         f'<header><span><b>argus</b>/siem</span><span>{e(t("report"))} · {e(", ".join(r["incidents"]))}</span></header>'
         f'<h1>{e(r["title"])}</h1>'
         f'<span class="badge t-{v[2]}">{v[i]}</span><span class="badge">{t("confidence")}: {CONFIDENCE[r["confidence"]][i]}</span>'
         f'<span class="badge t-{sv[2]}">{t("severity")}: {sv[i]}</span><p class="lead">{e(r["summary"])}</p>']
    f = facts(r, t, i == 1)
    if f:
        o.append('<div class="facts">' + "".join(f"<div>{e(k)}<b>{e(x)}</b></div>" for k, x in f) + "</div>")
    if r["steps"]:
        o.append(sec(t("path"), f'<div class="scroll">{diagram(r, i)}</div><p class="note">UTC · {t("legend")}</p>'))
        steps = []
        for k, s in enumerate(r["steps"]):
            who = label[s["from"]] if s["from"] == s["to"] else f'{label[s["from"]]} → {label[s["to"]]}'
            ev = "".join(f'<div class="ev"><span>{x["ts"]:%Y-%m-%d %H:%M:%S} · {e(x["source"])}</span><br>{e(x["text"])}</div>' for x in s["evidence"])
            tone = "err" if s["status"] == "confirmed" else "fg2"
            steps.append(f'<div class="step"><time>{s["ts"]:%H:%M:%S}</time><div><h3>{k + 1}. {e(s["title"])}</h3>'
                         f'<span class="badge t-{tone}">{STATUS[s["status"]][i]}</span><span class="badge">{e(who)}</span>'
                         + (f'<span class="badge t-info">{e(s["technique"])}</span>' if s["technique"] else "")
                         + (f'<p>{e(s["detail"])}</p>' if s["detail"] else "") + ev + "</div></div>")
        o.append(sec(t("steps"), "".join(steps)))
    else:
        o.append(sec(t("path"), f'<p class="in">{t("nosteps")}</p>'))
    if r["entities"]:
        o.append(sec(t("entities"), "<table>" + "".join(
            f'<tr><td>{e(x["label"])}</td><td><span class="badge t-{ROLES[x["role"]][2]}">{ROLES[x["role"]][i]}</span></td><td>{e(x["note"])}</td></tr>'
            for x in r["entities"]) + "</table>"))
    cause = f'<p>{e(r["cause"])}</p><br><span class="badge">{STATUS[r["cause_status"]][i]}</span>' if r["cause"] else f'<p>{t("none")}</p>'
    o.append('<div class="cols">' + sec(t("impact"), f'<p class="in">{e(r["impact"] or t("none"))}</p>')
             + sec(t("cause"), f'<div class="in">{cause}</div>') + "</div>")
    if r["checks"]:
        o.append(sec(t("checks"), "<table>" + "".join(f"<tr><td>{e(a)}</td><td>{e(b)}</td></tr>" for a, b in r["checks"]) + "</table>"))
    pair = [(k, r[k]) for k in ("worked", "failed", "missing") if r[k]]
    if pair:
        o.append('<div class="cols">' + "".join(sec(t(k), f'<div class="in">{ul(xs)}</div>') for k, xs in pair) + "</div>")
    if r["actions"]:
        o.append(sec(t("actions"), f'<table><tr><th>{t("actions")}</th><th></th><th>{t("owner")}</th><th>{t("due")}</th><th>{t("status")}</th></tr>'
                     + "".join(f'<tr><td>{e(a["text"])}</td><td><span class="badge">{KINDS[a["kind"]][i]}</span></td><td>{e(a["owner"] or t("nobody"))}</td>'
                               f'<td>{e(a["due"] or "—")}</td><td>{t("done" if a["done"] else "todo")}</td></tr>' for a in r["actions"]) + "</table>"))
    o.append(f'<footer>{e(t("draft").format(r["agent"]))}</footer></main></body></html>\n')
    return "".join(o)


# ---------------------------------------------------------------- Markdown

def m(s):
    """Текст журнала не становится разметкой, адрес из него — живой ссылкой, а @имя — уведомлением."""
    s = s.replace("://", "[:]//")
    s = re.sub(r"(?i)www\.", "www[.]", s)
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    s = re.sub(r"([\\`*_\[\]|~#!])", r"\\\1", s)
    s = s.replace("@", "@<!-- -->")
    return re.sub(r"^(\d*)([-+.)])", r"\1\\\2", s)


def to_md(r):
    i = 1 if r["lang"] == "en" else 0
    t = lambda k: L[k][i]
    label = {x["id"]: x["label"] for x in r["entities"]}
    o = [f"# {t('postmortem')}: {m(r['title'])}", "", f"> {m(t('draft').format(r['agent']))}", "",
         f"- **ARGUS:** {', '.join(r['incidents'])}",
         f"- **{t('verdict')}:** {VERDICTS[r['verdict']][i]}, {t('confidence')}: {CONFIDENCE[r['confidence']][i]}",
         f"- **{t('severity')}:** {SEVERITY[r['severity']][i]}"]
    o += [f"- **{k}:** {x}" + (" UTC" if k in (t("first"), t("detected")) else "") for k, x in facts(r, t, i == 1)]

    def sec(title, lines):
        o.extend(["", f"## {title}", "", *lines])

    sec(t("summary"), [m(r["summary"])])
    sec(t("impact"), [m(r["impact"]) if r["impact"] else t("none")])
    if r["steps"]:
        rows = [f"| {t('time')} | {t('what')} | ATT&CK | {t('source')} | {t('status')} |", "|---|---|---|---|---|"]
        for s in r["steps"]:
            who = label[s["from"]] if s["from"] == s["to"] else f"{label[s['from']]} → {label[s['to']]}"
            what = f"**{m(s['title'])}** ({m(who)})" + (f" {m(s['detail'])}" if s["detail"] else "")
            src = ", ".join(dict.fromkeys(m(x["source"]) for x in s["evidence"])) or "—"
            rows.append(f"| {s['ts']:%Y-%m-%d %H:%M:%S} | {what} | {m(s['technique']) or '—'} | {src} | {STATUS[s['status']][i]} |")
        sec(t("timeline"), rows)
    else:
        sec(t("timeline"), [t("nosteps")])
    sec(t("cause"), [f"{m(r['cause'])} ({STATUS[r['cause_status']][i]})" if r["cause"] else t("none")])
    if r["worked"] or r["failed"]:
        sec(t("detection"), [])
        for k in ("worked", "failed"):
            if r[k]:
                o.extend([f"**{t(k)}**", "", *[f"- {m(x)}" for x in r[k]], ""])
        o.pop()
    if r["missing"]:
        sec(t("missing"), [f"- {m(x)}" for x in r["missing"]])
    if r["actions"]:
        sec(t("actions"), [f"- [{'x' if a['done'] else ' '}] **{KINDS[a['kind']][i]}:** {m(a['text'])} "
                           f"({t('owner').lower()}: {m(a['owner']) or t('nobody')}" + (f"; {t('due').lower()}: {m(a['due'])}" if a["due"] else "") + ")"
                           for a in r["actions"]])
    return "\n".join(o) + "\n"


# ---------------------------------------------------------------- сборка

def parse(raw):
    """Проверенный отчёт и номера всех инцидентов из любого его текста."""
    if len(raw) > MAX_REPORT:
        raise Bad(f"report: at most {MAX_REPORT} bytes")
    try:
        # Целых чисел в схеме нет, а разбор очень длинного целого в старых версиях Python занимает минуты.
        d = json.loads(raw.decode("utf-8"), parse_int=float)
        return load(d), mentioned(d)
    except RecursionError:
        raise Bad("report: nested too deeply") from None


def mentioned(d):
    left, found = [d], {}
    while left:
        x = left.pop()
        if isinstance(x, dict):
            left += [*x, *x.values()]
        elif isinstance(x, list):
            left += x
        elif isinstance(x, str):
            # Полноширинные цифры и невидимые символы человек прочтёт как обычный номер.
            for text in (x, unicodedata.normalize("NFKC", x)):
                for gap in ("", " "):
                    found.update({f"INC-{int(n)}": 1 for n in MENTION.findall(CONTROL.sub(gap, text)) if len(n) <= 12})
    return sorted(found)


def build(raw, ask, incident, again):
    """Код выхода, файлы прогона и пояснение для терминала. again — команда, которая повторит сборку."""
    try:
        r, ids = parse(raw)
        if incident and incident not in r["incidents"]:
            raise Bad(f"incidents: {incident} is missing")
        docs = {"incident.html": to_html(r).encode("utf-8"), "postmortem.md": to_md(r).encode("utf-8")}
    except Exception as err:  # повтор ничего не изменит: тот же файл даст ту же ошибку
        why = str(err) if isinstance(err, (Bad, ValueError)) else type(err).__name__
        if len(raw) > MAX_REPORT:
            return 1, status("No report: report.json is too large."), why
        return 1, {"report.json": raw, **status(f"No report: report.json was rejected. To see why, run\n\n    {again}")}, f"report.json rejected:\n{why}"
    why = ask(ids)
    if why:
        return 3, {"report.json": raw, **status(
            f"The report is not built: {why}.\n"
            "report.json holds the agent's answer, do not open it before the incident is closed.\n"
            f"Then run (ARGUS_MCP_TOKEN must be set):\n\n    {again}")}, f"report not built: {why}"
    return 0, {"report.json": raw, **docs}, ""


def status(text):
    return {"STATUS.txt": (text + "\n\nEarlier reports, if any, are in the directories next to this one.\n").encode("utf-8")}


# ---------------------------------------------------------------- файлы

def there(path):
    """os.path.lexists отвечает «нет» и при ошибке диска, а это не одно и то же."""
    try:
        os.lstat(path)
        return True
    except (FileNotFoundError, NotADirectoryError):
        return False


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def make_dirs(path):
    if not there(path.parent):
        make_dirs(path.parent)
    path.mkdir(mode=0o700, exist_ok=True)
    try:
        fsync_dir(path.parent)
    except OSError:
        with contextlib.suppress(OSError):
            path.rmdir()  # или следующая попытка сочтёт его уже записанным; непустой останется
        raise


def run_name(ns):
    """Имя прогона: порядок имён — порядок по времени."""
    return f"{datetime.fromtimestamp(ns // 10**9, timezone.utc):%Y-%m-%dT%H-%M-%S}.{ns % 10**9:09d}Z"


def publish(out, run, make):
    """Прогон появляется в каталоге целиком, одним переименованием, и больше не меняется; затем current
    переходит на него, но не назад. После ошибки или обрыва вызывается ещё раз с тем же именем.
    make() отдаёт файлы и нужен, только если прогона ещё нет."""
    final, staging, link = out / run, out / f".new-{run}", out / f".link-{run}"
    files = None if there(final) else make()
    make_dirs(out)
    lock = os.open(out, os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)  # команду из STATUS.txt могут запустить одновременно с приёмником
        if files is not None and not there(final):
            shutil.rmtree(staging, ignore_errors=True)  # остаток оборванной попытки
            staging.mkdir(mode=0o700)
            for name, body in files.items():
                with open(os.open(staging / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                    f.write(body)
                    f.flush()
                    os.fsync(f.fileno())
            fsync_dir(staging)
            os.rename(staging, final)
        os.fsync(lock)
        shown = os.readlink(out / "current") if there(out / "current") else ""
        if not RUN.fullmatch(shown) or shown < run:
            link.unlink(missing_ok=True)
            os.symlink(run, link)
            os.replace(link, out / "current")
        os.fsync(lock)
    finally:
        os.close(lock)


def command(config, incident, src):
    """Команда, которой человек соберёт отчёт позже. ARGUS она спросит заново."""
    words = ["python3", Path(__file__).resolve(), "--mcp-config", Path(config).expanduser().resolve()]
    words += ["--incident", incident] if incident else []
    return " ".join(shlex.quote(str(x)) for x in (*words, src))


class Usage(Exception):
    pass


def person(incidents):
    """Подтвердить может человек в терминале. У агента и у скрипта терминала нет."""
    if not sys.stdin.isatty():
        raise Usage("--without-server: run it yourself in a terminal")
    if input(f"Are {', '.join(incidents)} closed in ARGUS, or not in blind review? Type yes: ").strip() != "yes":
        raise Usage("not confirmed")


def main(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    p.add_argument("--mcp-config", default=str(blind.DEFAULT_CONFIG), metavar="FILE")
    p.add_argument("--incident", help="an incident that the report must be about")
    p.add_argument("--without-server", action="store_true")
    p.add_argument("report", type=Path)
    p.add_argument("out", type=Path, nargs="?")
    a = p.parse_args(argv[1:])
    src = a.report.resolve()
    # report.json отложенного прогона: отчёт встанет сразу за ним, а не впереди более новых.
    old = RUN.fullmatch(src.parent.name) and not a.out
    out = src.parent.parent if old else (a.out or src.parent).resolve()
    run = src.parent.name.replace(".built", "") + ".built" if old else run_name(time.time_ns())
    ask = person if a.without_server else lambda ids: blind.why_wait(ids, a.mcp_config)
    try:
        if not (old and there(out / run)):
            with open(src, "rb") as f:
                raw = f.read(MAX_REPORT + 1)
            code, files, why = build(raw, ask, a.incident, command(a.mcp_config, a.incident, out / run / "report.json" if not old else src))
            if code:
                print(why, file=sys.stderr)
            if code and old:  # STATUS.txt об этом уже есть
                return code
            publish(out, run, lambda: files)
        else:
            code = 0
            publish(out, run, dict)
    except Usage as err:
        print(err, file=sys.stderr)
        return 2
    except OSError as err:
        print(f"report not built: {err}", file=sys.stderr)
        return 4
    for x in sorted((out / run).iterdir()):
        print(x)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
