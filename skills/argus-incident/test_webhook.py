"""python3 -B -m unittest discover -s skills/argus-incident"""
import contextlib
import hashlib
import hmac
import http.client
import io
import json
import os
import shutil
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

    def runs(self, inc="INC-7"):
        """Finished reports of an incident, the oldest first. There must be no trace of unfinished ones."""
        names = sorted(x.name for x in (self.reports / inc).iterdir())
        self.assertEqual([x for x in names if x.startswith(".")], [])
        self.assertEqual(os.readlink(self.reports / inc / "current"), names[-2])
        return names[:-1]

    def shown(self, inc="INC-7"):
        return sorted(x.name for x in (self.reports / inc / "current").iterdir())

    def status(self, inc="INC-7"):
        return (self.reports / inc / "current/STATUS.txt").read_text()

    READY = ["incident.html", "postmortem.md", "report.json"]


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
        until(lambda: not self.files("run"))

    def test_saved_before_the_answer_and_private(self):
        synced = []
        real = os.fsync
        with mock.patch.object(webhook.Spool, "sweep"), mock.patch.object(webhook.os, "fsync", lambda fd: (synced.append(stat.S_ISDIR(os.fstat(fd).st_mode)), real(fd))):
            self.start(SLEEPER)
            with self.srv.changed:  # the worker cannot take the job yet
                synced.clear()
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
        with mock.patch.object(render, "fsync_dir", side_effect=OSError(5, "I/O error")):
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
        out = self.reports / "INC-7/current"
        self.assertEqual(self.shown(), self.READY)
        self.assertNotIn("<script", (out / "incident.html").read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE((out / "incident.html").stat().st_mode), 0o600)
        self.assertIn("INC-7: report ready", self.out.getvalue())

    def test_blind_review(self):
        self.argus.hidden = {"INC-7"}
        self.start(self.write_report(report(), "print('it is a true_positive')"))
        self.assertEqual(self.post(hook()), 202)
        self.calls()
        self.assertEqual(self.shown(), ["STATUS.txt", "report.json"])
        self.assertIn("INC-7 is in blind review", self.status())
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
            self.assertEqual(self.shown(), ["STATUS.txt", "report.json"])
            self.assertIn("was rejected", self.status())

    def test_report_waits_when_the_server_is_silent(self):
        self.argus.status = 503
        self.start(self.write_report(report()))
        self.assertEqual(self.post(hook()), 202)
        self.calls()
        self.assertEqual(self.shown(), ["STATUS.txt", "report.json"])

    def test_other_incident_in_the_text(self):
        self.argus.hidden = {"INC-9"}
        self.start(self.write_report(report(summary="The same as inc-09.")))
        self.assertEqual(self.post(hook()), 202)
        self.calls()
        self.assertIn("INC-9 is in blind review", self.status())

    def test_failed_rerun_does_not_look_like_the_old_report(self):
        bad = {"nothing": NOTE, "rejected": self.write_report('{"true_positive": 1}'), "link": NOTE + f"os.symlink({str(self.dir / 'valid.json')!r}, 'report.json')",
               "pipe": NOTE + "os.mkfifo('report.json')", "directory": NOTE + "os.mkdir('report.json')", "crash": NOTE + "sys.exit(3)",
               "huge": NOTE + f"open('report.json', 'w').truncate({render.MAX_REPORT + 1})", "locked": NOTE + "open('report.json', 'w'); os.chmod('report.json', 0)"}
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
                self.assertEqual(self.shown(), ["STATUS.txt"] + ["report.json"] * (name == "rejected"))
                self.assertIn("was rejected" if name == "rejected" else "did not write report.json", self.status())
                self.assertTrue((self.reports / "INC-7" / self.runs()[-2] / "incident.html").is_file())
        self.assertNotIn("true_positive", self.out.getvalue())

    def test_disk_errors_keep_the_job_and_do_not_repeat_the_agent(self):
        """Every place where the receiver touches the disk fails twice, then works."""
        spool = webhook.Spool
        places = [
            (webhook, "private_dir"), (webhook, "take_report"), (webhook, "read_regular"), (webhook.tempfile, "mkdtemp"), (webhook.subprocess, "Popen"),
            (render, "publish"), (render, "make_dirs"), (render, "fsync_dir"), (render, "there"),
            (os, "replace"), (os, "rename"), (os, "symlink"), (os, "fsync"), (os, "listdir"), (spool, "own"), (spool, "read"), (spool, "finish")]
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
                self.assertEqual((self.shown(), len(self.runs())), (self.READY, i + 1))
                self.assertEqual((self.files("jobs"), self.files("run")), ([], []))
                if name != "Popen":  # which rm needs as well: what is not removed is put aside
                    self.assertEqual(self.files("bad"), [])
                for x in (self.spool / "bad").iterdir():
                    shutil.rmtree(x)
                done = json.loads((self.spool / "done" / self.files("done")[-1]).read_text())
                self.assertEqual(done, {"outcome": None})

    def test_finished_agent_is_not_repeated_when_its_outcome_is_not_saved(self):
        self.start(NOTE + "note(inc)")  # no report: only the outcome says that the agent has been here
        real, failed = webhook.Spool.save, []

        def save(spool, name, outcome=None):
            if outcome and len(failed) < 2:
                failed.append(1)
                raise OSError(28, "no space")
            real(spool, name, outcome)
        with mock.patch.object(webhook.Spool, "save", save):
            self.assertEqual(self.post(hook()), 202)
            self.assertEqual(self.calls(), ["INC-7"])
        self.assertEqual(len(failed), 2)
        self.assertIn("did not write report.json", self.status())

    def test_sync_of_a_directory_fails_after_a_rename(self):
        """Every sync of a directory in the life of a job fails once, five times, or until the receiver is
        restarted. What the rename has already made visible must not count, start or accept anything twice."""
        job, home, out = "argus-spool/jobs", "argus-spool/run/*", "argus-reports/INC-7"
        # Directory, how many syncs of it succeed first, whether the agent leaves a report.
        cases = [("argus-spool/run", 0, True), (home, 0, True), (home, 1, True), ("argus-reports", 0, True), (out + "/.new-*", 0, True),
                 (out, 0, True), (out, 1, True), ("argus-spool/done", 0, True), (job, 0, True), (job, 1, True), (job, 0, False), (job, 1, False), (job, 2, False)]
        real = os.fsync
        for i, (pattern, skip, leaves) in enumerate(cases):
            for times in (1, 5, None):
                with self.subTest(pattern, skip=skip, report=leaves, times=times or "restart"):
                    self.stop()  # if the case before this one has failed
                    for x in (self.reports, self.spool):
                        shutil.rmtree(x, ignore_errors=True)
                    self.log.write_text("")
                    code = NOTE + "note(inc + ' attempt ' + str(len([x for x in os.listdir('..') if x.startswith('attempt-')])));" + (
                        f"open('report.json', 'w').write({report()!r})" if leaves else "")
                    self.start(code)
                    left, failed = [skip], []

                    def fsync(fd):
                        st = os.fstat(fd)
                        if any(os.path.samestat(st, x.stat()) for x in self.dir.glob(pattern)):
                            left[0] -= 1
                            if left[0] < 0 and (times is None or len(failed) < times):
                                failed.append(1)
                                raise OSError(5, "I/O error")
                        real(fd)
                    request = hook(delivery=f"{i} {times}")
                    with self.srv.changed:  # the hook itself has been saved
                        self.srv.spool.add(request["delivery_id"], "INC-7")
                        patch = mock.patch.object(os, "fsync", fsync)
                        patch.start()
                        self.srv.changed.notify_all()
                    try:
                        until(lambda: len(failed) >= (times or 4))
                        self.assertEqual(self.post(request), 200)
                        if times is None:
                            self.stop()
                    finally:
                        patch.stop()
                    if times is None:
                        self.start(code)
                        self.assertEqual(self.post(request), 200)
                    self.assertEqual(self.calls(), ["INC-7 attempt 1"])
                    until(lambda: not self.files("run"))
                    self.assertEqual(self.post(request), 200)
                    self.assertEqual((self.shown(), len(self.runs())), (self.READY if leaves else ["STATUS.txt"], 1))
                    self.assertEqual((self.files("jobs"), self.files("bad"), len(self.notes())), ([], [], 1))
                    self.stop()

    def test_attempts_are_bounded_without_a_restart(self):
        """None of these is an end of the investigation, and none may go on for ever."""
        for i, end in enumerate(("os.kill(os.getppid(), signal.SIGKILL)", "os.kill(os.getpid(), signal.SIGTERM)",
                                 "signal.signal(signal.SIGTERM, lambda *_: os._exit(0)); os.kill(os.getppid(), signal.SIGTERM); time.sleep(60)")):
            with self.subTest(end):
                self.log.write_text("")
                self.start(NOTE + "note(inc); " + end)
                self.assertEqual(self.post(hook(delivery=str(i))), 202)
                self.assertEqual(self.calls(), ["INC-7"] * webhook.MAX_ATTEMPTS)
                self.assertIn("interrupted too many times", self.status())
                self.stop()

    def broken_supervisor(self, code):
        """The real supervisor with something broken inside; runs is the number of its start."""
        script, starts = self.dir / "broken.py", self.dir / "starts"
        starts.write_text("")
        script.write_text(f"import errno, os, subprocess, sys; sys.path.insert(0, {str(HERE)!r}); import supervisor\n"
                          f"open({str(starts)!r}, 'a').write('x'); runs = os.path.getsize({str(starts)!r})\n"
                          "def failing(real, times, code):\n    def f(*a, **kw):\n        if runs <= times: raise OSError(code, 'x')\n"
                          f"        return real(*a, **kw)\n    return f\n{code}\nsys.exit(supervisor.main(sys.argv))\n")
        broken = mock.patch.object(webhook.supervisor, "__file__", str(script))
        broken.start()
        self.addCleanup(broken.stop)

    COUNT = "note(str(sorted(x for x in os.listdir('..') if x.startswith('attempt-'))))"

    def test_agent_that_cannot_be_started_for_a_while(self):
        n = webhook.MAX_ATTEMPTS + 2
        popen = "subprocess.Popen = failing(subprocess.Popen, {}, errno.{})"
        for code in (popen.format(n, "EAGAIN"), popen.format(n, "ENOMEM"), popen.format(n, "EIO"), f"os.fsync = failing(os.fsync, {n}, errno.EIO)",
                     popen.format(n, "EAGAIN") + f"; os.unlink = failing(os.unlink, {n}, errno.EIO)"):  # the mark stays: it is used again
            with self.subTest(code):
                self.log.write_text("")
                self.broken_supervisor(code)
                self.start(self.write_report(report(), self.COUNT))
                self.assertEqual(self.post(hook(delivery=code)), 202)
                self.assertEqual(self.calls(), ["['attempt-1']"])
                self.assertEqual((self.dir / "starts").stat().st_size, n + 1)
                self.assertEqual(self.post(hook(delivery=code)), 200)
                self.assertEqual(self.shown(), self.READY)
                self.assertNotIn("pending", "".join(self.runs()))
                self.stop()

    def test_wrong_command_is_visible_and_the_job_waits(self):
        agent = self.dir / "agent"
        for i, (spoil, why) in enumerate(((lambda: agent.unlink(), "No such file"), (lambda: agent.chmod(0o600), "Permission denied"))):
            for restart in (True, False):
                with self.subTest(why, restart=restart):
                    self.log.write_text("")
                    agent.write_text("")
                    argv = [str(agent), str(self.log), "look at {id}"]
                    with mock.patch.object(self, "argv", lambda code: argv):
                        self.start("")
                    spoil()
                    self.assertEqual(self.post(hook(delivery=f"{i}{restart}")), 202)
                    current = self.reports / "INC-7/current"
                    until(lambda: current.exists() and os.readlink(current).endswith("-pending"))
                    self.assertIn(why, self.status())
                    self.assertIn(f"INC-7: the agent was not started: {why}", self.out.getvalue())
                    time.sleep(0.5)
                    self.assertEqual((len(self.files("jobs")), self.shown()), (1, ["STATUS.txt"]))
                    good = f"#!{sys.executable}\n" + self.write_report(report(), self.COUNT)
                    if restart:
                        self.stop()
                        self.start(self.write_report(report(), self.COUNT))
                    else:
                        fixed = self.dir / "fixed"
                        fixed.write_text(good)
                        fixed.chmod(0o700)
                        fixed.replace(agent)
                    self.assertEqual(self.calls(), ["['attempt-1']"])
                    self.assertEqual(self.shown(), self.READY)
                    self.stop()

    def test_run_is_over_only_when_the_supervisor_has_said_so(self):
        """The agent is too slow, kills its supervisor when asked to stop, and lives on."""
        self.start(NOTE + "note('start ' + str(os.getpid()))\nif len(open(sys.argv[1]).readlines()) == 1:\n"
                          "    signal.signal(signal.SIGTERM, lambda *_: (os.kill(os.getppid(), signal.SIGKILL), note('asked')))\n"
                          "    while not os.path.exists(sys.argv[1] + '.end'): time.sleep(0.05)\n    note('end')", timeout=2)
        self.assertEqual([self.post(hook(delivery=d)) for d in ("d1", "d2")], [202, 202])
        until(lambda: "asked" in self.notes())
        until(lambda: "still running, the job waits" in self.out.getvalue())
        time.sleep(0.5)
        self.assertEqual(([x.split()[0] for x in self.notes()], len(self.files("jobs"))), (["start", "asked"], 2))
        (self.dir / "calls.end").touch()
        self.assertEqual([x.split()[0] for x in self.calls()], ["start", "asked", "end", "start", "start"])

    def test_disk_full_of_the_files_of_the_agent(self):
        """Nothing can be written, synced or moved until they are gone. Another incident waits its turn only."""
        self.start(self.write_report(report(), "os.mkdir('d'); open('d/big', 'w'); note(inc)"))

        def full(real):
            def f(*args, **kw):
                if list(self.spool.glob("run/*/work-*/d")):
                    raise OSError(28, "no space")
                return real(*args, **kw)
            return f
        self.srv.spool.add("d1", "INC-7")
        with mock.patch.object(os, "fsync", full(os.fsync)), mock.patch.object(os, "rename", full(os.rename)), mock.patch.object(webhook.Spool, "save", full(webhook.Spool.save)):
            with self.srv.changed:
                self.srv.changed.notify_all()
            self.assertEqual(self.calls(), ["INC-7"])
        self.assertEqual(self.shown(), self.READY)

    def test_deliveries_of_one_incident_keep_their_order(self):
        """The first one fails to publish for a while: the second does not start, another incident does."""
        self.start(self.write_report(report(), "note(inc)"))
        broken = [True]
        real = render.publish

        def publish(out, run, make):
            if broken and out.name == "INC-7":
                raise OSError(5, "I/O error")
            real(out, run, make)
        with mock.patch.object(render, "publish", publish):
            for i, inc in enumerate(("INC-7", "INC-7", "INC-8")):
                self.assertEqual(self.post(hook(inc, f"d{i}")), 202)
            until(lambda: len(self.files("done")) == 1)
            time.sleep(0.5)
            self.assertEqual(self.notes(), ["INC-7", "INC-8"])
            first = self.files("jobs")[0]
            self.stop()  # and after a restart
            self.start(self.write_report(report(), "note(inc)"))
            time.sleep(0.5)
            self.assertEqual((self.notes(), self.files("jobs")[0]), (["INC-7", "INC-8"], first))
            broken.clear()
            self.assertEqual(self.calls(), ["INC-7", "INC-8", "INC-7"])
        self.assertEqual(len(self.runs()), 2)
        self.assertEqual(self.runs()[0], render.run_name(int(first[:20])))

    def test_one_broken_incident_does_not_hold_the_others(self):
        self.start(self.write_report("{}", "note(inc)"))
        (self.reports / "INC-7").write_text("a file in the place of a directory")
        self.assertEqual(self.post(hook()), 202)
        self.assertEqual(self.post(hook("INC-8", "d2")), 202)
        until(lambda: self.notes() == ["INC-7", "INC-8"] and len(self.files("done")) == 1)
        self.assertEqual(len(self.files("jobs")), 1)
        (self.reports / "INC-7").unlink()
        self.assertEqual(self.calls(), ["INC-7", "INC-8"])

    def test_saved_outcome_is_only_published_after_a_restart(self):
        for name in ("replace", "fsync"):
            with self.subTest(name):
                self.start(self.write_report(report(), "note(inc)"))
                before = len(self.notes())
                with mock.patch.object(webhook.Spool, "finish", side_effect=OSError(5, name)):
                    self.assertEqual(self.post(hook(delivery=name)), 202)
                    until(lambda: self.srv.retry)
                    self.assertEqual(self.post(hook(delivery=name)), 200)
                    self.assertEqual(len(self.srv.spool.jobs), 1)
                    self.stop()
                self.start(NOTE + "note('again')")
                self.assertEqual(self.calls()[before:], ["INC-7"])
                self.assertEqual(self.shown(), self.READY)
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
            self.assertEqual([webhook.JOB_NAME.fullmatch(n)[3] for n in sorted(s.jobs)], [f"INC-{i}" for i in range(1, 12)] + ["INC-99"])
            self.assertIn(s.key("d0"), s.seen)

    def test_damaged_files_are_set_aside(self):
        with self.open() as s:
            s.add("good", "INC-1")
            bad = (b"", b"{", b"\xff", b"[]", b"[" * 4000, b"{}", b'{"outcome": 1}')
            for i, body in enumerate(bad):
                s.add(f"bad{i}", "INC-2")
                (self.spool / "jobs" / max(s.jobs)).write_bytes(body)
        (self.spool / "jobs/notes.txt").write_text("x")
        (self.spool / "jobs/dir").mkdir()
        (self.spool / "jobs/.tmp-1").write_text("x")
        srv = webhook.Receiver(("127.0.0.1", 0), SECRET, self.argv(NOTE + "note(inc)"), 30, self.dir)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.stop)
        until(lambda: not srv.spool.jobs and not self.files("run"))
        self.assertEqual((self.notes(), len(self.files("bad"))), (["INC-1"], len(bad) + 2))
        self.assertEqual((self.files("jobs"), self.files("run"), len(self.files("done"))), ([], [], 1))
        self.assertNotIn(srv.spool.key("bad0"), srv.spool.seen)  # ARGUS may send it again

    def test_job_that_cannot_be_read_is_kept(self):
        with self.open() as s:
            s.add("d1", "INC-1")
        real, failed = os.open, []

        def broken(path, *args, **kw):
            if "/jobs/" in str(path) and str(path).endswith(".json") and len(failed) < 4:
                failed.append(1)
                raise OSError((5, 13)[len(failed) % 2], "cannot read")
            return real(path, *args, **kw)
        with mock.patch.object(os, "open", broken):
            srv = webhook.Receiver(("127.0.0.1", 0), SECRET, self.argv(NOTE + "note(inc)"), 30, self.dir)
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.stop)
            until(lambda: not srv.spool.jobs)
        self.assertEqual((len(failed), self.notes(), self.files("bad")), (4, ["INC-1"], []))

    def test_finish_can_be_repeated(self):
        for what, where in (("replace", os), ("fsync_dir", render)):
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

    def test_odd_trees_are_removed(self):
        with self.open() as s:
            keep = self.dir / "keep"
            keep.mkdir(mode=0o755)
            (keep / "file").write_text("x")
            odd = self.spool / "run/odd"
            (odd / "read-only/inner").mkdir(parents=True)
            (odd / "read-only/file").write_text("x")
            (odd / "closed/inner").mkdir(parents=True)
            os.symlink(keep, odd / "link")
            os.symlink(keep, odd / "read-only/link")
            os.symlink(keep, self.spool / "run/link")
            os.mkfifo(odd / "pipe")
            (odd / "read-only").chmod(0o500)
            (odd / "closed").chmod(0)
            odd.chmod(0)
            s.free(odd)
            s.free(self.spool / "run/link")
            self.assertEqual((self.files("run"), self.files("bad")), ([], []))
            self.assertEqual(((keep / "file").read_text(), stat.S_IMODE(keep.stat().st_mode)), ("x", 0o755))

    def test_what_cannot_be_removed_is_set_aside(self):
        with self.open() as s, mock.patch.object(webhook.subprocess, "run", side_effect=subprocess.TimeoutExpired("rm", 1)):
            (self.spool / "run/big").mkdir()
            s.free(self.spool / "run/big")
            self.assertEqual((self.files("run"), len(self.files("bad"))), ([], 1))
            (self.spool / "run/x").mkdir()
            with mock.patch.object(os, "replace", side_effect=OSError):
                s.free(self.spool / "run/x")  # nothing helps, and still no exception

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
        self.assertIn("interrupted too many times", self.status())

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
        self.assertEqual((self.shown(), len(self.runs())), (self.READY, 1))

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
            self.run_receiver(code, stdout=f)
        self.ready()
        until(lambda: "still running, the job waits" in (self.dir / "stdout").read_text())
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

    def crash(self, target, when, ready=True):
        """Runs the receiver until it kills itself with SIGKILL at the given call of target."""
        code = ("import os, signal, sys, time; sys.argv[0] = 'x'; import render, webhook, supervisor\n"
                f"owner, name, when = {target[0]}, {target[1]!r}, {when!r}\nreal, left = getattr(owner, name), [{target[2]}]\n"
                # Another thread may still run for a while after the call: this one must not go on.
                "def die(): os.kill(os.getpid(), signal.SIGKILL); time.sleep(60)\n"
                "def f(*a, **kw):\n    left[0] -= 1\n    if left[0] == 0 and when == 'before': die()\n"
                "    r = real(*a, **kw)\n    if left[0] == 0: die()\n    return r\n"
                "setattr(owner, name, f); webhook.main()")
        with socket.create_server(("127.0.0.1", 0)) as s:
            self.addr = s.getsockname()
        p = subprocess.Popen([sys.executable, "-B", "-c", code, "--listen", "%s:%d" % self.addr, "--dir", str(self.dir), "--",
                              *self.argv(NOTE + f"note(inc); open('report.json', 'w').write({report()!r})")],
                             cwd=HERE, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ, ARGUS_WEBHOOK_SECRET=SECRET))
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        if ready:
            self.ready()
        return p

    def test_killed_at_every_step(self):
        """SIGKILL around each step. The next receiver finishes the job, and an agent whose report was taken is not repeated."""
        spool = "webhook.Spool"
        steps = [((spool, "own", 1), 1), ((spool, "read", 1), 1), (("webhook.Receiver", "run_agent", 1), (1, 2)),
                 (("webhook", "take_report", 1), (2, 1)), ((spool, "free", 1), 1), (("webhook.blind", "why_wait", 1), 1),
                 (("render", "publish", 1), 1), (("render", "run_name", 1), 1), (("os", "rename", 2), 1), (("os", "symlink", 1), 1),
                 (("os", "replace", 3), 1), ((spool, "finish", 1), 1), ((spool, "free", 2), 1)]
        for i, (target, expected) in enumerate(steps):
            for k, when in enumerate(("before", "after")):
                with self.subTest(target, when=when):
                    before, runs = len(self.notes()), len(list(self.reports.glob("INC-7/2*")))
                    p = self.crash(target, when)
                    for attempt in range(20):  # the answer may be lost with the receiver, ARGUS would send it again
                        with contextlib.suppress(OSError, http.client.HTTPException):
                            post(self.addr, hook(delivery=f"{i}{when}"))
                            break
                    self.assertEqual(p.wait(20), -signal.SIGKILL)
                    p = self.run_receiver(NOTE + f"note(inc); open('report.json', 'w').write({report()!r})")
                    self.ready()
                    until(lambda: not self.files("jobs") and not self.files("run"))
                    p.terminate()
                    self.assertEqual(p.wait(20), 0)
                    want = expected[k] if isinstance(expected, tuple) else expected
                    self.assertIn(len(self.notes()) - before, want if isinstance(want, tuple) else (want,))
                    self.assertEqual((self.shown(), len(self.runs()), self.files("bad")), (self.READY, runs + 1, []))

    def test_killed_while_the_report_is_built(self):
        self.argus.drip = "body"  # ARGUS never finishes its answer
        code = NOTE + f"note(inc); open('report.json', 'w').write({report()!r})"
        p = self.run_receiver(code)
        self.ready()
        self.assertEqual(post(self.addr, hook()), 202)
        until(lambda: list(self.spool.glob("run/*/report.json")))
        time.sleep(0.5)
        self.assertEqual(post(self.addr, hook(delivery="d2")), 202)
        p.kill()
        p.wait()
        self.argus.drip = None
        until(lambda: self.argus.dropped)  # nobody is left to finish the old report
        self.run_receiver(code)
        self.ready()
        until(lambda: not self.files("jobs"))
        self.assertEqual((self.notes(), len(self.runs()), self.shown()), (["INC-7"] * 2, 2, self.READY))

    def test_no_signal_after_the_number_of_the_group_is_free(self):
        """The supervisor signals the group only while its leader has not been collected."""
        code = ("import os, signal, sys, time; import supervisor; supervisor.GRACE = 1\n"
                "real = os.killpg\ndef killpg(pid, sig):\n"
                "    try: os.kill(pid, 0); print('held', flush=True)\n    except ProcessLookupError: print('free', flush=True)\n    real(pid, sig)\n"
                "os.killpg = killpg; supervisor.main(['', '1', *sys.argv[1:]])")
        for agent, close, signals in (("pass", False, 1), ("import time; time.sleep(60)", True, 2),
                                      ("import signal, time; signal.signal(15, signal.SIG_IGN); print('up', flush=True); time.sleep(60)", True, 2)):
            with self.subTest(agent):
                p = subprocess.Popen([sys.executable, "-B", "-c", code, str(self.dir / "mark"), sys.executable, "-c", agent], cwd=HERE, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                if close:
                    time.sleep(1)
                    p.stdin.close()
                lines = p.stdout.read().decode().split()
                p.wait(20)
                p.stdout.close()
                p.stdin.close()
                self.assertEqual([x for x in lines if x != "up"], ["held"] * signals)

    def said(self, agent, ask=False):
        """What the supervisor says about an agent."""
        ours, theirs = socket.socketpair()
        with ours, theirs:
            p = subprocess.Popen([sys.executable, "-B", str(HERE / "supervisor.py"), "1", str(self.dir / "mark"), *agent], stdin=theirs)
            theirs.close()
            if ask:
                ours.shutdown(socket.SHUT_WR)
            with ours.makefile() as f:
                lines = f.read().splitlines()
            p.wait(20)
        return lines, (self.dir / "mark").exists()

    def test_what_the_supervisor_says(self):
        for code, end in (("raise SystemExit(3)", "3"), ("raise SystemExit(127)", "127"), ("import os; os.kill(os.getpid(), 9)", "-9"), ("import os; os.kill(os.getpid(), 15)", "-15")):
            self.assertEqual(self.said([sys.executable, "-c", code]), (["started", "ended " + end], True))
            (self.dir / "mark").unlink()
        self.assertEqual(self.said([str(self.dir / "nothing")]), (["failed 2"], False))
        self.assertEqual(self.said(self.argv(NOTE + "note(inc)"), ask=True), ([], False))  # already time to stop: neither started nor over
        self.assertEqual(self.notes(), [])

    def test_receiver_killed_before_the_start_spends_no_attempt(self):
        for i in range(webhook.MAX_ATTEMPTS + 1):
            p = self.crash(("webhook.Receiver", "run_agent", 1), "before", ready=not i)
            if not i:  # later the job is there already, and the receiver dies at once
                with contextlib.suppress(OSError, http.client.HTTPException):
                    post(self.addr, hook())
            self.assertEqual(p.wait(20), -signal.SIGKILL)
        self.run_receiver(NOTE + Hook.COUNT)
        self.ready()
        until(lambda: not self.files("jobs"))
        self.assertEqual(self.notes(), ["['attempt-1']"])

    def test_deep_leftovers_do_not_hold_the_work(self):
        self.leave_and_run("fd = os.open('.', os.O_RDONLY)\n"
                           "for i in range(700):\n    os.mkdir('d', dir_fd=fd); new = os.open('d', os.O_RDONLY, dir_fd=fd); os.close(fd); fd = new")
        until(lambda: not self.files("run"))

    def leave_and_run(self, make):
        """The agent leaves something behind; returns when its job is over and the next one has started."""
        self.run_receiver(NOTE + "note(inc)\n" + make)
        self.ready()
        for i in (1, 2):
            self.assertEqual(post(self.addr, hook(f"INC-{i}", f"d{i}")), 202)
            until(lambda: len(self.notes()) == i, 60)
        until(lambda: not self.files("jobs") and not self.files("run"), 60)

    def test_read_only_directory_of_an_agent_is_removed(self):
        self.leave_and_run("os.makedirs('ro/inner'); open('ro/f', 'w').close(); os.chmod('ro', 0o500)")
        self.assertEqual((self.files("run"), self.files("bad")), ([], []))

    @unittest.skipUnless(hasattr(os, "chflags"), "needs immutable files without root (macOS)")
    def test_immutable_file_of_an_agent_is_set_aside(self):
        self.addCleanup(subprocess.run, ["chflags", "-R", "nouchg", str(self.dir)])
        self.leave_and_run("import stat; open('f', 'w').close(); os.chflags('f', stat.UF_IMMUTABLE)")
        self.assertEqual((self.files("run"), len(self.files("bad"))), ([], 2))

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
