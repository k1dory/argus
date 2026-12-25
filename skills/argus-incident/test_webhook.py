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

import webhook
from test_render import EXAMPLE

SECRET = "s" * 32
HERE = Path(__file__).resolve().parent
# argv of every agent below: the file for its notes, then the text with the incident number.
NOTE = "import os, sys, time; note = lambda s: open(sys.argv[1], 'a').write(s + '\\n'); inc = sys.argv[2].split()[-1];"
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
        for d in (self.spool, self.spool / "jobs", self.spool / "done", self.reports):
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
        with mock.patch.object(threading, "excepthook"), mock.patch.object(self.srv, "investigate", side_effect=SystemExit):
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
        self.start(self.write_report(json.dumps(EXAMPLE), "open('incident.html', 'w').write('<script>')"))
        self.assertEqual(self.post(hook()), 202)
        self.calls()
        out = self.reports / "INC-7"
        self.assertEqual(sorted(x.name for x in out.iterdir()), ["incident.html", "postmortem.md", "report.json"])
        self.assertNotIn("<script", (out / "incident.html").read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE((out / "incident.html").stat().st_mode), 0o600)
        self.assertIn("INC-7: report ready", self.out.getvalue())

    def test_blind_review(self):
        self.start(self.write_report(json.dumps(dict(EXAMPLE, verdict_hidden=True)), "print('it is a true_positive')"))
        self.assertEqual(self.post(hook()), 202)
        self.calls()
        out = self.reports / "INC-7"
        self.assertEqual(sorted(x.name for x in out.iterdir()), ["STATUS.txt", "report.json"])
        self.assertIn("Waiting for the human decision", (out / "STATUS.txt").read_text())
        self.assertIn("waiting for the human decision", self.out.getvalue())
        self.assertNotIn("true_positive", self.out.getvalue())

    def test_failed_rerun_does_not_leave_the_old_report(self):
        bad = {"nothing": NOTE, "rejected": self.write_report('{"true_positive": 1}'), "link": NOTE + f"os.symlink({str(self.dir / 'valid.json')!r}, 'report.json')",
               "pipe": NOTE + "os.mkfifo('report.json')", "directory": NOTE + "os.mkdir('report.json')", "crash": NOTE + "sys.exit(3)"}
        (self.dir / "valid.json").write_text(json.dumps(EXAMPLE))
        for name, code in bad.items():
            with self.subTest(name):
                self.start(self.write_report(json.dumps(EXAMPLE)))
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

    def test_broken_render_does_not_stop_the_worker(self):
        self.start(self.write_report(json.dumps(EXAMPLE), "note(inc)"))
        with mock.patch.object(webhook.subprocess, "run", side_effect=FileNotFoundError):
            self.assertEqual(self.post(hook()), 202)
            self.assertEqual(self.calls(), ["INC-7"])
        with mock.patch.object(webhook.render, "retire", side_effect=OSError):
            self.assertEqual(self.post(hook("INC-8", "d2")), 202)
            self.assertEqual(self.calls(), ["INC-7"])
        self.assertEqual(self.post(hook("INC-9", "d3")), 202)
        self.assertEqual(self.calls(), ["INC-7", "INC-9"])
        self.assertIn("INC-7: report failed: FileNotFoundError", self.out.getvalue())
        self.assertIn("INC-8: failed: OSError", self.out.getvalue())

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
            for i, body in enumerate((b"", b"{", b"\xff", b"[]", b"[" * 4000, b'{"incident": "x; id", "attempts": 0}',
                                      b'{"incident": "INC-2", "attempts": "0"}', b'{"incident": "INC-2", "attempts": -1}')):
                s.add(f"bad{i}", "INC-2")
                (self.spool / "jobs" / max(s.jobs)).write_bytes(body)
        (self.spool / "jobs/notes.txt").write_text("x")
        (self.spool / "jobs/dir").mkdir()
        (self.spool / "jobs/.tmp-1").write_text("x")
        with self.open() as s:
            self.assertEqual([j["incident"] for j in s.jobs.values()], ["INC-1"])
            self.assertEqual(len(self.files("bad")), 10)
            self.assertEqual(len(self.files("jobs")), 1)
            self.assertNotIn(s.key("bad0"), s.seen)  # ARGUS may send it again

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

    def run_receiver(self, code, port=0, stdout=None, **kw):
        if not port:
            with socket.create_server(("127.0.0.1", 0)) as s:
                port = s.getsockname()[1]
        self.addr = ("127.0.0.1", port)
        p = subprocess.Popen([sys.executable, "-B", str(HERE / "webhook.py"), "--listen", f"127.0.0.1:{port}", "--dir", str(self.dir), "--",
                              *self.argv(code)], stdin=subprocess.DEVNULL, stdout=stdout or subprocess.DEVNULL, stderr=subprocess.STDOUT if stdout else subprocess.DEVNULL,
                             env=dict(os.environ, ARGUS_WEBHOOK_SECRET=SECRET), **kw)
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
        self.assertEqual(p.wait(webhook.GRACE + 10), 0)
        self.assertEqual(self.notes()[1:], ["asked"])
        self.assertTrue(gone(int(self.notes()[0])))

    def test_attempts_are_bounded_when_the_receiver_is_killed(self):
        for run in range(webhook.MAX_ATTEMPTS):
            p = self.run_receiver(SLEEPER, start_new_session=True)
            self.ready()
            self.assertEqual(post(self.addr, hook()), 200 if run else 202)
            until(lambda: len(self.notes()) == run + 1)
            p.kill()
            p.wait()
            # SIGKILL leaves the agent behind: clean up what the test has started.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(os.getpgid(int(self.notes()[-1].split()[1])), signal.SIGKILL)
        self.run_receiver(SLEEPER)
        self.ready()
        until(lambda: not self.files("jobs"))
        self.assertEqual(len(self.notes()), webhook.MAX_ATTEMPTS)
        self.assertIn("interrupted too many times", (self.reports / "INC-7/STATUS.txt").read_text())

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
