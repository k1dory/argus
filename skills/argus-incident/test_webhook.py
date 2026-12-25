"""python3 -B -m unittest discover -s skills/argus-incident"""
import contextlib
import hashlib
import hmac
import http.client
import io
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import render
import supervisor
import webhook
from fake_argus import FakeArgus
from test_render import EXAMPLE

SECRET = "s" * 32
HERE = Path(__file__).resolve().parent
# argv of every agent below: the file for its notes, then the text with the incident number.
NOTE = "import os, signal, sys, time; note = lambda s: open(sys.argv[1], 'a').write(s + '\\n'); inc = sys.argv[2].split()[-1];"
SLEEPER = NOTE + "import subprocess; p = subprocess.Popen(['sleep', '60']); note(inc + ' ' + str(p.pid)); time.sleep(60)"


def stamp(shift=timedelta()):
    return (datetime.now(timezone.utc) + shift).strftime("%Y-%m-%dT%H:%M:%SZ")


def hook(inc="INC-7", delivery="d1", event="incident.created", sent_at=None):
    return {"event": event, "delivery_id": delivery, "sent_at": sent_at or stamp(), "incident": {"id": inc, "actor": "$(touch x)"}}


def post(addr, body, sign=True, secret=SECRET):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    c = http.client.HTTPConnection(*addr, timeout=15)
    head = {"X-Argus-Signature": "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()} if sign else {}
    c.request("POST", "/", raw, head)
    code = c.getresponse().status
    c.close()
    return code


def until(what, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        got = what()
        if got:
            return got
        time.sleep(0.02)
    raise AssertionError("timed out")


def report(inc="INC-7", **change):
    return json.dumps(dict(EXAMPLE, incidents=[inc], **change))


def failing(real, times, error=OSError(5, "I/O error")):
    """The real function after a few disk errors."""
    left = [times]

    def f(*args, **kw):
        if left[0]:
            left[0] -= 1
            raise error
        return real(*args, **kw)
    return f


def gone(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name).resolve()
        self.log = self.dir / "calls"
        self.log.touch()
        self.argus = FakeArgus()
        self.addCleanup(self.argus.stop)
        self.argus.config(self.dir / "mcp.json")
        fast = mock.patch.object(webhook, "RETRY_FIRST", 0.05)
        fast.start()
        self.addCleanup(fast.stop)
        self.spool, self.reports = self.dir / "argus-spool", self.dir / "argus-reports"

    def notes(self):
        return self.log.read_text().splitlines()

    def argv(self, code):
        return [sys.executable, "-c", code, str(self.log), "look at {id}"]

    def files(self, name):
        return sorted(x.name for x in (self.spool / name).iterdir())


class Hook(Base):
    """The receiver inside the test process."""

    def setUp(self):
        super().setUp()
        out = contextlib.redirect_stdout(io.StringIO())
        self.out = out.__enter__()
        self.addCleanup(out.__exit__, None, None, None)
        self.srv = None

    def start(self, code=NOTE + "note(sys.argv[2])", timeout=30):
        self.srv = webhook.Receiver(("127.0.0.1", 0), SECRET, self.argv(code), timeout, self.dir)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.stop)

    def stop(self):
        if self.srv:
            srv, self.srv = self.srv, None
            srv.stop()
            srv.shutdown()
            srv.server_close()
            srv.spool.close()

    def post(self, *args, **kw):
        return post(self.srv.server_address, *args, **kw)

    def calls(self):
        until(lambda: not self.srv.spool.jobs)
        return self.notes()

    def test_starts_once_with_id_only(self):
        self.start()
        self.assertEqual(self.post(hook()), 202)
        self.assertEqual(self.post(hook()), 200)
        self.assertEqual(self.calls(), ["look at INC-7"])
        self.assertEqual(self.post(hook()), 200)

    def test_rejects(self):
        self.start()
        self.assertEqual(self.post(hook(), sign=False), 401)
        self.assertEqual(self.post(hook(), secret="x" * 32), 401)
        for bad in (b"not json", b"[" * 100000, []):
            self.assertEqual(self.post(bad), 400)
        for bad in ("INC-7; id", "INC-7\n", "--help", 7, None):
            self.assertEqual(self.post(hook(inc=bad)), 400)
        for bad in (7, None, ""):
            self.assertEqual(self.post(hook(delivery=bad)), 400)
        self.assertEqual(self.post(hook(event="other")), 204)
        for size, code in ((webhook.MAX_BODY + 1, b"413"), (0, b"413"), ("x", b"411")):
            with socket.create_connection(self.srv.server_address, 5) as c:
                c.sendall(f"POST / HTTP/1.1\r\nContent-Length: {size}\r\n\r\n".encode())
                self.assertIn(code, c.recv(100))
        self.assertEqual(self.calls(), [])

    def test_old_request_sent_again_is_refused(self):
        self.start()
        for bad in (stamp(timedelta(hours=-25)), stamp(timedelta(hours=25)), "yesterday", 7):
            self.assertEqual(self.post(hook(sent_at=bad)), 400)
        self.assertEqual(self.post(hook(sent_at=stamp(timedelta(hours=-23)))), 202)
        # What is remembered must outlive the time in which the same request stays acceptable.
        self.assertGreater(webhook.SEEN_SECONDS, 2 * webhook.MAX_SKEW.total_seconds())

    def test_agent_does_not_get_the_secret(self):
        with mock.patch.dict(os.environ, {"ARGUS_WEBHOOK_SECRET": SECRET, "OTHER": "kept"}):
            self.start(NOTE + "note(repr(os.environ.get('ARGUS_WEBHOOK_SECRET')) + os.environ['OTHER'])")
            self.assertEqual(self.post(hook()), 202)
            self.assertEqual(self.calls(), ["Nonekept"])

    def test_agent_starts_in_an_empty_private_directory(self):
        (self.dir / ".env").write_text("SECRET")
        self.start(NOTE + "note(repr(os.listdir('.'))); note(os.getcwd()); open('leftover', 'w')")
        self.assertEqual(self.post(hook()), 202)
        self.assertEqual(self.post(hook("INC-7", "d2")), 202)
        notes = self.calls()
        self.assertEqual((notes[0], notes[2]), ("[]", "[]"))
        self.assertNotEqual(notes[1], notes[3])
        self.assertNotIn(str(self.reports), notes[1])
        self.assertEqual(self.files("work"), [])

    def test_saved_before_the_answer_and_private(self):
        synced = []
        real = os.fsync
        with mock.patch.object(webhook.os, "fsync", lambda fd: (synced.append(stat.S_ISDIR(os.fstat(fd).st_mode)), real(fd))):
            self.start(SLEEPER)
            with self.srv.changed:  # the worker cannot take the job yet
                key = self.srv.spool.key("d1")
                self.srv.spool.add("d1", "INC-7")
                self.assertEqual(synced, [False, True])  # the file, then its directory
                name = self.files("jobs")[0]
                self.assertIn(key, name)
        for d in (self.spool, self.spool / "jobs", self.spool / "done", self.spool / "run", self.reports):
            self.assertEqual(stat.S_IMODE(d.stat().st_mode), 0o700, d)
        self.assertEqual(stat.S_IMODE((self.spool / "jobs" / name).stat().st_mode), 0o600)

    def test_not_saved_is_not_accepted(self):
        self.start()
        with mock.patch.object(webhook.os, "fsync", side_effect=OSError(28, "no space")):
            self.assertEqual(self.post(hook()), 503)
        self.assertEqual(self.files("jobs"), [])
        with mock.patch.object(webhook, "fsync_dir", side_effect=OSError(5, "I/O error")):
            self.assertEqual(self.post(hook()), 503)
        self.assertEqual(self.files("jobs"), [])
        self.assertEqual(self.post(hook()), 202)
        self.assertEqual(self.calls(), ["look at INC-7"])

    def test_full_queue(self):
        with mock.patch.object(webhook, "MAX_JOBS", 2):
            self.start(SLEEPER)
            self.assertEqual([self.post(hook(f"INC-{i}", f"d{i}")) for i in range(3)], [202, 202, 503])
            self.assertEqual(self.post(hook("INC-0", "d0")), 200)

    def test_dead_worker_does_not_accept(self):
        self.start()
        with mock.patch.object(threading, "excepthook"), mock.patch.object(self.srv, "step", side_effect=SystemExit):
            self.assertEqual(self.post(hook()), 202)
            self.srv.worker.join(5)
        self.assertEqual(self.post(hook("INC-8", "d2")), 503)
        self.assertEqual(len(self.files("jobs")), 1)

    def test_broken_stdout_does_not_stop_the_worker(self):
        self.start()
        for error in (BrokenPipeError(), OSError(28, "no space"), ValueError("closed")):
            with mock.patch.object(self.out, "write", side_effect=error):
                self.assertEqual(self.post(hook("INC-7", repr(error))), 202)
                self.calls()
        self.assertEqual(len(self.calls()), 3)

    def write_report(self, body, then=""):
        return NOTE + f"open('report.json', 'w').write({body!r}); {then}"

    def test_renders_the_report_outside_the_agent_directory(self):
        self.start(self.write_report(report(), "open('incident.html', 'w').write('<script>')"))
        self.assertEqual(self.post(hook()), 202)
        self.calls()
        out = self.reports / "INC-7"
        self.assertEqual(sorted(x.name for x in out.iterdir()), ["incident.html", "postmortem.md", "report.json"])
        self.assertNotIn("<script", (out / "incident.html").read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE((out / "incident.html").stat().st_mode), 0o600)
        self.assertIn("INC-7: report ready", self.out.getvalue())

    def test_blind_review(self):
        self.argus.hidden = {"INC-7"}
        self.start(self.write_report(report(), "print('it is a true_positive')"))
        self.assertEqual(self.post(hook()), 202)
        self.calls()
        out = self.reports / "INC-7"
        self.assertEqual(sorted(x.name for x in out.iterdir()), ["STATUS.txt", "report.json"])
        self.assertIn("INC-7 is in blind review", (out / "STATUS.txt").read_text())
        self.assertIn("INC-7: report is waiting", self.out.getvalue())
        self.assertNotIn("true_positive", self.out.getvalue())

    def test_blind_review_does_not_depend_on_the_agent(self):
        self.argus.hidden = {"INC-7"}
        # Another incident in the report, or an old field that says there is nothing to hide.
        for i, body in enumerate((report("INC-8"), report(verdict_hidden=False))):
            self.start(self.write_report(body))
            self.assertEqual(self.post(hook(delivery=str(i))), 202)
            self.calls()
            self.stop()
            out = self.reports / "INC-7"
            self.assertEqual(sorted(x.name for x in out.iterdir() if x.name != "previous"), ["STATUS.txt", "report.json"])
            self.assertIn("was rejected", (out / "STATUS.txt").read_text())

    def test_report_waits_when_the_server_is_silent(self):
        self.argus.status = 503
        self.start(self.write_report(report()))
        self.assertEqual(self.post(hook()), 202)
        self.calls()
        out = self.reports / "INC-7"
        self.assertEqual(sorted(x.name for x in out.iterdir()), ["STATUS.txt", "report.json"])
        with mock.patch.object(webhook.subprocess, "run", side_effect=subprocess.TimeoutExpired("render", 1)):
            self.assertEqual(self.post(hook(delivery="d2")), 202)
            self.calls()
        self.assertIn("took too long", (out / "STATUS.txt").read_text())

    def test_failed_rerun_does_not_leave_the_old_report(self):
        bad = {"nothing": NOTE, "rejected": self.write_report('{"true_positive": 1}'), "link": NOTE + f"os.symlink({str(self.dir / 'valid.json')!r}, 'report.json')",
               "pipe": NOTE + "os.mkfifo('report.json')", "directory": NOTE + "os.mkdir('report.json')", "crash": NOTE + "sys.exit(3)"}
        (self.dir / "valid.json").write_text(report())
        for name, code in bad.items():
            with self.subTest(name):
                self.start(self.write_report(report()))
                self.assertEqual(self.post(hook(delivery=name + "1")), 202)
                self.calls()
                self.stop()
                self.start(code)
                self.assertEqual(self.post(hook(delivery=name + "2")), 202)
                self.calls()
                self.stop()
                out = self.reports / "INC-7"
                self.assertFalse((out / "incident.html").exists() or (out / "postmortem.md").exists())
                self.assertIn("was rejected" if name == "rejected" else "did not write report.json in its current directory", (out / "STATUS.txt").read_text())
                self.assertTrue((out / "previous/incident.html").is_file())
        self.assertNotIn("true_positive", self.out.getvalue())

    def test_disk_errors_keep_the_job_and_do_not_repeat_the_agent(self):
        """Every place where the receiver touches the disk fails twice, then works."""
        spool = webhook.Spool
        places = [
            (webhook, "private_dir"), (webhook.render, "retire"), (webhook.render, "set_status"), (webhook.render, "write"), (webhook.render, "discard"),
            (webhook.tempfile, "mkdtemp"), (webhook, "read_regular"), (webhook, "fsync_dir"), (webhook.os, "replace"), (webhook.os, "fsync"),
            (webhook.subprocess, "Popen"), (webhook.subprocess, "run"), (spool, "own"), (spool, "update"), (spool, "finish")]
        for i, (where, name) in enumerate(places):
            with self.subTest(name):
                self.start(self.write_report(report(), "note(inc)"))
                srv, before = self.srv, len(self.notes())
                with srv.changed:  # the worker sees the job together with the errors
                    srv.spool.add(str(i), "INC-7")
                    patch = mock.patch.object(where, name, failing(getattr(where, name), 2))
                    patch.start()
                    srv.changed.notify_all()
                try:
                    self.calls()
                finally:
                    patch.stop()
                self.stop()
                self.assertEqual(self.notes()[before:], ["INC-7"], "the agent must run exactly once")
                self.assertTrue((self.reports / "INC-7/incident.html").is_file())
                self.assertFalse((self.reports / "INC-7/STATUS.txt").exists())
                self.assertEqual((self.files("jobs"), self.files("run")), ([], []))
                done = json.loads((self.spool / "done" / self.files("done")[-1]).read_text())
                self.assertEqual(done, {"incident": "INC-7", "attempts": 1, "outcome": "report"})

    def test_finished_agent_is_not_repeated_when_its_outcome_is_not_saved(self):
        self.start(self.write_report(report(), "note(inc)"))
        real, failed = webhook.Spool.update, []

        def update(spool, name, **change):
            if "outcome" in change and len(failed) < 2:
                failed.append(1)
                raise OSError(28, "no space")
            real(spool, name, **change)
        with mock.patch.object(webhook.Spool, "update", update):
            self.assertEqual(self.post(hook()), 202)
            self.assertEqual(self.calls(), ["INC-7"])
        self.assertEqual(len(failed), 2)

    def test_one_broken_incident_does_not_hold_the_others(self):
        self.start(self.write_report("{}", "note(inc)"))
        (self.reports / "INC-7").write_text("a file in the place of a directory")
        self.assertEqual(self.post(hook()), 202)
        self.assertEqual(self.post(hook("INC-8", "d2")), 202)
        until(lambda: self.notes() == ["INC-8"] and len(self.files("done")) == 1)
        self.assertEqual(len(self.files("jobs")), 1)
        (self.reports / "INC-7").unlink()
        self.assertEqual(self.calls(), ["INC-8", "INC-7"])

    def test_saved_outcome_is_only_published_after_a_restart(self):
        for name in ("replace", "fsync"):
            with self.subTest(name):
                self.start(self.write_report(report(), "note(inc)"))
                before = len(self.notes())
                with mock.patch.object(webhook.Spool, "finish", side_effect=OSError(5, name)):
                    self.assertEqual(self.post(hook(delivery=name)), 202)
                    until(lambda: (self.reports / "INC-7/incident.html").exists() and self.srv.retry)
                    self.assertEqual(self.post(hook(delivery=name)), 200)
                    self.assertEqual(len(self.srv.spool.jobs), 1)
                    self.stop()
                job = json.loads((self.spool / "jobs" / self.files("jobs")[0]).read_text())
                self.assertEqual(job["outcome"], "report")
                self.start(NOTE + "note('again')")
                self.assertEqual(self.calls()[before:], ["INC-7"])
                self.assertTrue((self.reports / "INC-7/incident.html").is_file())
                self.stop()

    def test_timeout_stops_the_whole_group(self):
        self.start(SLEEPER, timeout=1)
        self.assertEqual(self.post(hook()), 202)
        child = int(self.calls()[0].split()[1])
        self.assertIn("agent failed: stopped after 1 s", self.out.getvalue())
        until(lambda: gone(child))

    def test_leftovers_of_a_finished_agent_are_killed(self):
        self.start(NOTE + "import subprocess; note(str(subprocess.Popen(['sleep', '60']).pid))")
        self.assertEqual(self.post(hook()), 202)
        until(lambda: gone(int(self.calls()[0])))

    def test_silent_and_slow_clients_are_cut(self):
        self.start()
        with mock.patch.object(webhook, "REQUEST_SECONDS", 1):
            socks = [socket.create_connection(self.srv.server_address) for _ in range(40)]
            self.addCleanup(lambda: [s.close() for s in socks])
            # Held open byte by byte: only the overall deadline ends it.
            with contextlib.suppress(OSError):
                socks[0].sendall(b"POST / HTTP/1.1\r\nContent-Length: 1000\r\n\r\n")
                for _ in range(20):
                    self.assertLess(threading.active_count(), 3 * webhook.MAX_CONNECTIONS)
                    time.sleep(0.2)
                    socks[0].sendall(b"x")
                self.fail("the slow client is still connected")
        self.assertEqual(self.post(hook()), 202)


class Spool(Base):
    def setUp(self):
        super().setUp()
        self.quiet = contextlib.redirect_stdout(io.StringIO())
        self.quiet.__enter__()
        self.addCleanup(self.quiet.__exit__, None, None, None)

    @contextlib.contextmanager
    def open(self):
        s = webhook.Spool(self.spool)
        try:
            yield s
        finally:
            s.close()

    def test_order_and_memory_survive(self):
        with self.open() as s:
            for i in range(12):
                s.add(f"d{i}", f"INC-{i}")
            s.finish(min(s.jobs))
        with mock.patch.object(webhook.time, "time_ns", return_value=1), self.open() as s:  # the clock went back
            s.add("late", "INC-99")
            self.assertEqual([s.jobs[n]["incident"] for n in sorted(s.jobs)], [f"INC-{i}" for i in range(1, 12)] + ["INC-99"])
            self.assertIn(s.key("d0"), s.seen)

    def test_damaged_files_are_set_aside(self):
        with self.open() as s:
            s.add("good", "INC-1")
            for i, body in enumerate((b"", b"{", b"\xff", b"[]", b"[" * 4000, b'{"incident": "x; id", "attempts": 0, "outcome": null}',
                                      b'{"incident": "INC-2", "attempts": "0", "outcome": null}', b'{"incident": "INC-2", "attempts": -1, "outcome": null}',
                                      b'{"incident": "INC-2", "attempts": 0, "outcome": 1}')):
                s.add(f"bad{i}", "INC-2")
                (self.spool / "jobs" / max(s.jobs)).write_bytes(body)
        (self.spool / "jobs/notes.txt").write_text("x")
        (self.spool / "jobs/dir").mkdir()
        (self.spool / "jobs/.tmp-1").write_text("x")
        with self.open() as s:
            self.assertEqual([j["incident"] for j in s.jobs.values()], ["INC-1"])
            self.assertEqual(len(self.files("bad")), 11)
            self.assertEqual(len(self.files("jobs")), 1)
            self.assertNotIn(s.key("bad0"), s.seen)  # ARGUS may send it again

    def test_finish_can_be_repeated(self):
        for what, where in (("replace", webhook.os), ("fsync_dir", webhook)):
            with self.subTest(what), self.open() as s:
                s.add(what, "INC-1")
                name = max(s.jobs)
                with mock.patch.object(where, what, failing(getattr(where, what), 1)):
                    with self.assertRaises(OSError):
                        s.finish(name)
                    self.assertIn(name, s.jobs)  # not forgotten before it is safe
                    s.finish(name)
                self.assertNotIn(name, s.jobs)
                self.assertIn(name, self.files("done"))

    def test_deep_and_odd_trees_are_removed(self):
        with self.open() as s:
            fd = os.open(self.spool / "work", os.O_RDONLY)
            for i in range(1200):  # deeper than recursion and the longest path allow
                os.mkdir("d", dir_fd=fd)
                new = os.open("d", os.O_RDONLY, dir_fd=fd)
                os.close(fd)
                fd = new
            os.close(fd)
            keep = self.dir / "keep"
            keep.mkdir()
            (keep / "file").write_text("x")
            odd = self.spool / "work/odd"
            (odd / "read-only/inner").mkdir(parents=True)
            (odd / "read-only/file").write_text("x")
            (odd / ".rm-1").mkdir()
            os.symlink(keep, odd / "link")
            os.symlink(keep, odd / "read-only/link")
            os.mkfifo(odd / "pipe")
            (odd / "read-only").chmod(0o500)
            s.clean()
            self.assertEqual((self.files("work"), self.files("bad")), ([], []))
            self.assertTrue((keep / "file").exists())

    def test_what_cannot_be_removed_is_set_aside(self):
        with self.open() as s:
            for name, limit in (("CLEAN_ENTRIES", 5), ("CLEAN_SECONDS", -1)):
                (self.spool / "work/big").mkdir()
                for i in range(10):
                    (self.spool / f"work/big/{i}").touch()
                with mock.patch.object(webhook, name, limit):
                    s.clean()
                self.assertEqual(self.files("work"), [])
            self.assertEqual(len(self.files("bad")), 2)
            (self.spool / "work/x").mkdir()
            with mock.patch.object(webhook, "remove_tree", side_effect=RecursionError), mock.patch.object(webhook.os, "replace", side_effect=OSError):
                s.clean()  # nothing helps, and still no exception

    def test_memory_is_bounded(self):
        with mock.patch.object(webhook, "MAX_SEEN", 3), self.open() as s:
            for i in range(6):
                s.add(f"d{i}", "INC-1")
                s.finish(min(s.jobs))
            self.assertEqual((len(s.seen), len(self.files("done"))), (3, 3))
            self.assertIn(s.key("d5"), s.seen)
            with mock.patch.object(webhook.time, "time_ns", return_value=time.time_ns() + 4 * 24 * 3600 * 10**9):
                s.prune()
            self.assertEqual((s.seen, self.files("done")), ({}, []))


class Process(Base):
    """The receiver as it is really started: signals, restarts, two copies."""

    def run_receiver(self, code, port=0, stdout=None, options=(), **kw):
        if not port:
            with socket.create_server(("127.0.0.1", 0)) as s:
                port = s.getsockname()[1]
        self.addr = ("127.0.0.1", port)
        p = subprocess.Popen([sys.executable, "-B", str(HERE / "webhook.py"), "--listen", f"127.0.0.1:{port}", "--dir", str(self.dir), *options, "--",
                              *self.argv(code)], stdin=subprocess.DEVNULL, stdout=stdout or subprocess.DEVNULL, stderr=subprocess.STDOUT if stdout else subprocess.DEVNULL,
                             env=dict(os.environ, ARGUS_WEBHOOK_SECRET=SECRET),
                             # The tests may run under nohup, which the receiver respects.
                             preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_DFL), **kw)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        return p

    def ready(self):
        def ping():
            try:
                return post(self.addr, b"x", sign=False) == 401
            except OSError:
                return False
        until(ping)

    def test_signals_stop_the_agent_and_the_job_resumes(self):
        for i, sig in enumerate((signal.SIGTERM, signal.SIGINT, signal.SIGHUP)):
            with self.subTest(sig):
                self.log.write_text("")
                p = self.run_receiver(SLEEPER)
                self.ready()
                first, second = f"INC-{i}1", f"INC-{i}2"
                self.assertEqual([post(self.addr, hook(first, first)), post(self.addr, hook(second, second))], [202, 202])
                until(self.notes)
                p.send_signal(sig)
                self.assertEqual(p.wait(20), 0)
                notes = self.notes()
                self.assertEqual(len(notes), 1, "the next job was taken while stopping")
                self.assertTrue(gone(int(notes[0].split()[1])))
                self.assertEqual(len(self.files("jobs")), 2)
                self.assertIn("interrupted", (self.reports / first / "STATUS.txt").read_text())

                p = self.run_receiver(NOTE + "note(inc)")
                self.ready()
                until(lambda: not self.files("jobs"))
                self.assertEqual(self.notes()[1:], [first, second])
                self.assertEqual(post(self.addr, hook(first, first)), 200)
                p.send_signal(signal.SIGTERM)
                self.assertEqual(p.wait(20), 0)

    def test_signals_stop_an_idle_receiver(self):
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(sig):
                p = self.run_receiver(NOTE)
                self.ready()
                p.send_signal(sig)
                self.assertEqual(p.wait(10), 0)

    def test_signal_delivered_to_another_thread(self):
        # The system may pick any thread. The main one must wake up all the same.
        code = ("import os, signal, sys, threading, time; import webhook\n"
                "def other(): time.sleep(1); signal.pthread_kill(threading.get_ident(), signal.SIGTERM); time.sleep(30)\n"
                "threading.Thread(target=other, daemon=True).start(); webhook.main()")
        p = subprocess.Popen([sys.executable, "-B", "-c", code, "--listen", "127.0.0.1:0", "--dir", str(self.dir), "--", *self.argv(NOTE)],
                             cwd=HERE, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, env=dict(os.environ, ARGUS_WEBHOOK_SECRET=SECRET))
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.assertEqual(p.wait(15), 0)

    def test_stubborn_agent_is_killed(self):
        p = self.run_receiver(NOTE + "import signal; signal.signal(signal.SIGTERM, lambda *_: note('asked')); note(str(os.getpid()))\n"
                                     "while True: time.sleep(1)")
        self.ready()
        self.assertEqual(post(self.addr, hook()), 202)
        until(self.notes)
        p.terminate()
        self.assertEqual(p.wait(supervisor.GRACE + 10), 0)
        self.assertEqual(self.notes()[1:], ["asked"])
        self.assertTrue(gone(int(self.notes()[0])))

    def test_attempts_are_bounded_when_the_receiver_is_killed(self):
        for run in range(webhook.MAX_ATTEMPTS):
            p = self.run_receiver(SLEEPER)
            self.ready()
            self.assertEqual(post(self.addr, hook()), 200 if run else 202)
            until(lambda: len(self.notes()) == run + 1)
            p.kill()
            p.wait()
        self.run_receiver(SLEEPER)
        self.ready()
        until(lambda: not self.files("jobs"))
        self.assertEqual(len(self.notes()), webhook.MAX_ATTEMPTS)
        self.assertIn("interrupted too many times", (self.reports / "INC-7/STATUS.txt").read_text())

    # Takes 3 s to die, together with a child in its group: long enough for the next receiver to come.
    SLOW = (NOTE + "\ndef bye(*_): time.sleep(3); note('end ' + str(os.getpid())); os._exit(0)\n"
                   "signal.signal(signal.SIGTERM, bye); note(f'start {{os.getpid()}} {{os.getppid()}}')\n"
                   "while len(open(sys.argv[1]).readlines()) < 3: time.sleep(0.05)\n"
                   "open('report.json', 'w').write({!r}); note('end ' + str(os.getpid()))")

    def check_no_overlap(self):
        until(lambda: not self.files("jobs"), 40)
        notes = [x.split() for x in self.notes()]
        self.assertEqual([x[0] for x in notes], ["start", "end", "start", "end"])
        self.assertEqual((notes[0][1], notes[2][1]), (notes[1][1], notes[3][1]))
        self.assertTrue((self.reports / "INC-7/incident.html").is_file())

    def test_killed_receiver_leaves_no_second_agent(self):
        code = self.SLOW.format(report())
        p = self.run_receiver(code)
        self.ready()
        self.assertEqual(post(self.addr, hook()), 202)
        until(self.notes)
        p.kill()
        p.wait()
        self.run_receiver(code)  # at once, nothing is cleaned up by hand
        self.ready()
        self.check_no_overlap()

    def test_killed_supervisor_as_well(self):
        # The agent itself still holds the lock: nobody stops it, the job waits until it ends.
        code = self.SLOW.format(report())
        p = self.run_receiver(code)
        self.ready()
        self.assertEqual(post(self.addr, hook()), 202)
        agent, parent = map(int, until(self.notes)[0].split()[1:])
        p.kill()
        os.kill(parent, signal.SIGKILL)
        p.wait()
        with open(self.dir / "stdout", "wb") as f:
            self.run_receiver(code, stdout=f, options=["--timeout", "2"])
        self.ready()
        until(lambda: "did not end in 2 s, the job stays in the queue" in (self.dir / "stdout").read_text())
        self.assertEqual((len(self.notes()), len(self.files("jobs"))), (1, 1))
        os.kill(agent, signal.SIGTERM)
        until(lambda: not self.files("jobs"), 40)
        self.assertEqual([x.split()[0] for x in self.notes()][:3], ["start", "end", "start"])

    def test_everything_gets_sigterm_at_once(self):
        # systemd does this. The agent dies first, but the job is interrupted, not finished.
        p = self.run_receiver(NOTE + "note(f'{os.getpid()} {os.getppid()}'); time.sleep(60)")
        self.ready()
        self.assertEqual(post(self.addr, hook()), 202)
        agent, parent = map(int, until(self.notes)[0].split())
        for pid in (agent, parent, p.pid):
            os.kill(pid, signal.SIGTERM)
        self.assertEqual(p.wait(20), 0)
        self.assertEqual(len(self.files("jobs")), 1)

    def test_unremovable_leftovers_do_not_stop_the_start(self):
        (self.spool / "work").mkdir(parents=True)
        fd = os.open(self.spool / "work", os.O_RDONLY)
        for i in range(1200):
            os.mkdir("d", dir_fd=fd)
            new = os.open("d", os.O_RDONLY, dir_fd=fd)
            os.close(fd)
            fd = new
        os.close(fd)
        self.run_receiver(NOTE + "note(inc)")
        self.ready()
        self.assertEqual(post(self.addr, hook()), 202)
        self.assertEqual(until(self.notes), ["INC-7"])
        until(lambda: not self.files("jobs"))
        self.assertEqual(self.files("work"), [])

    def leave_and_run(self, make):
        """The agent leaves something behind; returns when its job is over and the next one has started."""
        self.run_receiver(NOTE + "note(inc)\n" + make)
        self.ready()
        for i in (1, 2):
            self.assertEqual(post(self.addr, hook(f"INC-{i}", f"d{i}")), 202)
            until(lambda: len(self.notes()) == i)
        until(lambda: not self.files("jobs"))

    def test_read_only_directory_of_an_agent_is_removed(self):
        self.leave_and_run("os.makedirs('ro/inner'); open('ro/f', 'w').close(); os.chmod('ro', 0o500)")
        self.assertEqual((self.files("work"), self.files("bad")), ([], []))

    @unittest.skipUnless(hasattr(os, "chflags"), "needs immutable files without root (macOS)")
    def test_immutable_file_of_an_agent_is_set_aside(self):
        self.addCleanup(subprocess.run, ["chflags", "-R", "nouchg", str(self.dir)])
        self.leave_and_run("import stat; open('f', 'w').close(); os.chflags('f', stat.UF_IMMUTABLE)")
        self.assertEqual((self.files("work"), len(self.files("bad"))), ([], 2))

    def test_second_receiver_is_refused(self):
        self.run_receiver(SLEEPER)
        self.ready()
        first = self.addr
        self.assertEqual(self.run_receiver(SLEEPER).wait(10), 1)
        self.assertEqual(post(first, hook()), 202)

    def test_agent_output_is_not_logged(self):
        with open(self.dir / "stdout", "wb") as f:
            self.run_receiver(NOTE + "print('true_positive', flush=True); print('true_positive', file=sys.stderr, flush=True); note(inc)", stdout=f)
        self.ready()
        self.assertEqual(post(self.addr, hook()), 202)
        text = until(lambda: "no report" in (t := (self.dir / "stdout").read_text()) and t)
        self.assertNotIn("true_positive", text)

    def test_closed_stdout(self):
        r, w = os.pipe()
        os.close(r)
        p = self.run_receiver(NOTE + "note(inc)", stdout=w)
        os.close(w)
        self.ready()
        for i in range(3):
            self.assertEqual(post(self.addr, hook(f"INC-{i}", f"d{i}")), 202)
        until(lambda: len(self.notes()) == 3)
        p.terminate()
        self.assertEqual(p.wait(20), 0)

    def test_relative_command_is_found(self):
        agent = self.dir / "agent.sh"
        agent.write_text(f"#!/bin/sh\necho \"$1\" >> '{self.log}'\n")
        agent.chmod(0o700)
        with mock.patch.object(self, "argv", lambda code: ["./agent.sh", "{id}"]):
            self.run_receiver("", cwd=self.dir)
        self.ready()
        self.assertEqual(post(self.addr, hook()), 202)
        self.assertEqual(until(self.notes), ["INC-7"])


if __name__ == "__main__":
    unittest.main()
