#!/usr/bin/env python3
"""Receiver for the ARGUS webhook: checks the signature and starts your agent.

    export ARGUS_WEBHOOK_SECRET=...            # the same value as in the ARGUS .env
    python3 webhook.py --listen 127.0.0.1:8787 -- \\
        claude -p "Investigate {id} with the argus-incident skill and submit the verdict" ...

Everything after -- is the command; {id} becomes the incident number. Nothing else from the
request reaches the command. The agent still reads log text that an attacker may have written,
so give it narrow permissions and no shell: the full command is on the MCP page of the console.

The agent starts in an empty directory of its own and leaves report.json there. The receiver checks
it and builds the report in argus-reports/<incident>/, where the agent has no business writing.
Before that it asks ARGUS itself, through mcp.json in --dir: during a blind review the report is not
built until a person decides, see STATUS.txt there.

A hook is answered after it is saved in argus-spool/, so a restart loses nothing: an interrupted
investigation starts again, up to 3 times. Incidents run one at a time; an agent that fails on its
own is logged and not repeated. POSIX, Python 3.9+, standard library only.
"""
import argparse
import contextlib
import errno
import fcntl
import hashlib
import hmac
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import islice
from pathlib import Path

sys.dont_write_bytecode = True
import blind  # noqa: E402
import render  # noqa: E402  the scripts next to this one
import supervisor  # noqa: E402

EVENTS = ("incident.created", "incident.escalated")
MAX_BODY = 1024 * 1024
MAX_CONNECTIONS = 16
REQUEST_SECONDS = 15
MAX_JOBS = 100          # waiting and running; above that 503, ARGUS will retry
MAX_ATTEMPTS = 3        # how many times one job may be started when restarts interrupt it
MAX_SEEN = 10000        # finished deliveries remembered
MAX_SKEW = timedelta(hours=24)
SEEN_SECONDS = 3 * 24 * 3600  # longer than a signed request stays acceptable: 2 * MAX_SKEW
RENDER_SECONDS = blind.SECONDS + 15
STOP_SECONDS = supervisor.GRACE + 10  # after that the supervisor itself is in trouble
RETRY_FIRST, RETRY_MAX = 1, 60  # seconds between attempts to save something on a failing disk
CLEAN_ENTRIES, CLEAN_SECONDS = 200000, 30
MANUAL = "https://github.com/k1dory/argus/blob/main/docs/manual.md, section «Страница «MCP» и приёмник вебхука»"
OPT_OUT = "ARGUS_ALLOW_UNSAFE_AGENT_COMMAND"
RUN_FILES = ("report.json",) + render.DOCS

INCIDENT = re.compile(r"INC-[0-9]{1,12}")
JOB_NAME = re.compile(r"([0-9]{20})-([0-9a-f]{64})\.json")


def log(text):
    """A closed terminal or a full disk behind stdout must not stop the work."""
    try:
        print(text, flush=True)
    except (OSError, ValueError):
        pass


def claude_problems(command):
    """What is wrong with a claude command; empty for anything that is not claude.

    A guard against stale commands copied from an older manual, not a sandbox: a wrapper script, another
    agent or a deliberately wide --allowedTools is not inspected."""
    if os.path.basename(command[0]) != "claude":
        return []
    args = command[1:command.index("--")] if "--" in command else command[1:]
    flags = {}
    for i, a in enumerate(args):
        if a.startswith("--"):
            flag, eq, value = a.partition("=")
            if not eq:  # --tools "" is a value too, the next flag is not
                value = args[i + 1] if i + 1 < len(args) and not args[i + 1].startswith("--") else None
            flags.setdefault(flag, []).append(value)
    problems = [f"no {f}" for f in ("--restricted", "--strict-mcp-config") if f not in flags]
    tools = flags.get("--tools", [None])
    if any(t is None or "default" in re.split(r"[\s,]+", t) for t in tools):
        problems.append("no --tools with a list of tools")
    if any("dangerously-skip-permissions" in f for f in flags) or "bypassPermissions" in flags.get("--permission-mode", []):
        problems.append("permission checks are bypassed")
    return problems


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        raise OSError(f"{path}: expected a directory of the current user")
    os.chmod(path, 0o700)


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_regular(path, limit):
    """None for a missing file, a link, a pipe or a directory: an agent may have left any of them.
    A disk error is raised: it says nothing about what the agent has done."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as err:
        if err.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EMLINK, errno.ENXIO, errno.EACCES, errno.EPERM, errno.EOPNOTSUPP):
            return None
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb", closefd=False) as f:
            return f.read(limit)
    finally:
        os.close(fd)


def remove_tree(path):
    """Removes a directory filled by an agent. Subdirectories are first moved up to the top, so the
    depth does not matter; links are not followed; the work is bounded. OSError if anything is left."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    deadline, budget, moved = time.monotonic() + CLEAN_SECONDS, CLEAN_ENTRIES, 0
    prefix = f".rm-{os.urandom(8).hex()}-"  # the agent may have used any name it could guess
    top = os.open(path, flags)
    try:
        os.fchmod(top, 0o700)
        queue = ["."]
        while queue:
            name = queue.pop()
            here = os.open(name, flags, dir_fd=top)
            try:
                with os.scandir(here) as it:
                    entries = [(x.name, x.is_dir(follow_symlinks=False)) for x in islice(it, budget + 1)]
                budget -= len(entries)
                if budget < 0 or time.monotonic() > deadline:
                    raise OSError(f"{path}: too much to remove")
                for x, is_dir in entries:
                    if not is_dir:
                        os.unlink(x, dir_fd=here)
                    else:
                        fd = os.open(x, flags, dir_fd=here)  # it may be read-only: moving needs the right to write
                        try:
                            os.fchmod(fd, 0o700)
                        finally:
                            os.close(fd)
                        moved += 1
                        os.rename(x, f"{prefix}{moved}", src_dir_fd=here, dst_dir_fd=top)
                        queue.append(f"{prefix}{moved}")
            finally:
                os.close(here)
            if name != ".":
                os.rmdir(name, dir_fd=top)
    finally:
        os.close(top)
    os.rmdir(path)


class Busy(Exception):
    pass


class Spool:
    """Jobs on disk. jobs/ holds the unfinished ones, done/ the finished: a job moves with one rename.
    The file name carries the order and the hash of the delivery id, so both directories together are
    the memory of what has been accepted. Not thread safe: Receiver holds the lock.

    A job: incident; attempts, how many times the agent was started; outcome, why there is no report or
    "report". With an outcome the agent has done its part: only publishing is left, even after a restart."""

    def __init__(self, root):
        self.root = Path(root)
        dirs = self.jobs_dir, self.done_dir, self.bad_dir, self.work_dir, self.run_dir = [self.root / x for x in ("jobs", "done", "bad", "work", "run")]
        for d in (self.root, *dirs):
            private_dir(d)
        self.lock = os.open(self.root / "lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self.lock)
            raise Busy(f"{self.root}: another receiver is using this directory") from None
        self.jobs, self.seen, self.last = {}, {}, 0
        self.load()

    def close(self):
        os.close(self.lock)

    def load(self):
        for f in sorted(self.done_dir.iterdir()):
            name = JOB_NAME.fullmatch(f.name)
            if name:
                self.seen[name[2]] = f.name
                self.last = max(self.last, int(name[1]))
        for f in sorted(self.jobs_dir.iterdir()):
            if f.name.startswith(".tmp-"):
                f.unlink(missing_ok=True)  # not confirmed to ARGUS
                continue
            name, job = JOB_NAME.fullmatch(f.name), self.read(f)
            if not name or not job:
                self.set_aside(f)
            elif name[2] in self.seen:
                f.unlink(missing_ok=True)
            else:
                self.jobs[f.name] = job
                self.seen[name[2]] = f.name
                self.last = max(self.last, int(name[1]))
        self.prune()

    @staticmethod
    def read(path):
        try:
            job = json.loads(read_regular(path, 4096) or b"")
            if (INCIDENT.fullmatch(job["incident"]) and type(job["attempts"]) is int and job["attempts"] >= 0
                    and isinstance(job["outcome"], (str, type(None)))):
                return {k: job[k] for k in ("incident", "attempts", "outcome")}
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            pass
        return None

    def set_aside(self, path):
        try:
            os.replace(path, Path(tempfile.mkdtemp(dir=self.bad_dir)) / "job")
        except OSError:
            pass
        log(f"a damaged job file was set aside in {self.bad_dir}")

    def save(self, name, job):
        path = self.jobs_dir / name
        fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=self.jobs_dir)  # mode 0600
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(json.dumps(job).encode())
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except OSError:
            Path(tmp).unlink(missing_ok=True)
            raise
        fsync_dir(self.jobs_dir)

    @staticmethod
    def key(delivery):
        return hashlib.sha256(delivery.encode("utf-8", "surrogatepass")).hexdigest()

    def add(self, delivery, incident):
        self.last = max(time.time_ns(), self.last + 1)
        key = self.key(delivery)
        name, job = f"{self.last:020d}-{key}.json", {"incident": incident, "attempts": 0, "outcome": None}
        try:
            self.save(name, job)
        except OSError:
            (self.jobs_dir / name).unlink(missing_ok=True)  # refused, so it must not run later
            raise
        self.jobs[name], self.seen[key] = job, name

    def update(self, name, **change):
        job = dict(self.jobs[name], **change)
        self.save(name, job)
        self.jobs[name] = job

    def finish(self, name):
        """Forgets the job only when its move to done/ is on the disk. May be called again after an error."""
        try:
            os.replace(self.jobs_dir / name, self.done_dir / name)
        except FileNotFoundError:
            if not (self.done_dir / name).is_file():  # not moved by an earlier call either
                raise
        fsync_dir(self.done_dir)
        fsync_dir(self.jobs_dir)
        del self.jobs[name]
        try:
            (self.run_dir / name).unlink(missing_ok=True)
            self.report(name).unlink(missing_ok=True)
            self.prune()
        except OSError:
            pass  # rubbish only, the next call tries again

    def report(self, name):
        """The agent's report between its end and the publishing."""
        return self.run_dir / f"{name}.report"

    def own(self, name):
        """The lock of one job, or None while an agent of an earlier receiver may still work on it."""
        fd = os.open(self.run_dir / name, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            os.close(fd)
            return None
        except BaseException:
            os.close(fd)
            raise

    def clean(self):
        """Removes working directories. What cannot be removed is put aside; nothing here may stop the work."""
        try:
            left = list(self.work_dir.iterdir())
        except OSError:
            return
        for x in left:
            try:
                remove_tree(x)
            except (OSError, RecursionError):
                try:
                    os.replace(x, Path(tempfile.mkdtemp(dir=self.bad_dir)) / "work")
                    log(f"a working directory that cannot be removed was set aside in {self.bad_dir}")
                except OSError:
                    pass

    def prune(self):
        done = sorted(n for n in self.seen.values() if n not in self.jobs)
        oldest = time.time_ns() - SEEN_SECONDS * 10**9
        for i, name in enumerate(done):
            if len(done) - i <= MAX_SEEN and int(name[:20]) >= oldest:
                break
            (self.done_dir / name).unlink(missing_ok=True)
            del self.seen[JOB_NAME.fullmatch(name)[2]]


def cut(sock):
    try:
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass


class Receiver(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, addr, secret, command, timeout=1800, root=".", show_output=False, mcp_config=None):
        self.secret, self.timeout, self.show_output = secret.encode(), timeout, show_output
        # The agent starts in another directory: ./agent.sh must still be found.
        self.command = [os.path.abspath(command[0]) if os.sep in command[0] else command[0], *command[1:]]
        root = Path(root).resolve()
        self.mcp_config = Path(mcp_config).expanduser().resolve() if mcp_config else root / "mcp.json"
        self.reports = root / "argus-reports"
        private_dir(self.reports)
        self.spool = Spool(root / "argus-spool")
        try:
            super().__init__(addr, Handler)
        except BaseException:
            self.spool.close()
            raise
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.stopping, self.changed = False, threading.Condition()
        self.published = set()  # jobs that only have to be moved to done/
        self.retry, self.blocked = {}, {}  # job -> (when, pause) after an error; job -> since when an old agent holds it
        self.worker = threading.Thread(target=self.work, daemon=True)
        self.worker.start()

    # Anyone can connect before the signature is checked: few connections, each with a deadline.
    def process_request(self, request, client_address):
        if self.slots.acquire(blocking=False):
            super().process_request(request, client_address)
        else:
            self.shutdown_request(request)  # ARGUS will retry

    def process_request_thread(self, request, client_address):
        deadline = threading.Timer(REQUEST_SECONDS, cut, [request])
        deadline.daemon = True
        deadline.start()
        try:
            super().process_request_thread(request, client_address)
        finally:
            deadline.cancel()
            self.slots.release()

    def handle_error(self, request, client_address):
        log(f"{client_address[0]} dropped: {type(sys.exc_info()[1]).__name__}")

    def signed(self, body, header):
        want = "sha256=" + hmac.new(self.secret, body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(want.encode(), (header or "").encode("latin-1", "replace"))

    def accept(self, delivery, incident):
        """ARGUS delivers at least once: a repeated delivery id must not start a second agent."""
        with self.changed:
            if self.stopping or not self.worker.is_alive():
                return 503  # ARGUS will retry
            if self.spool.key(delivery) in self.spool.seen:
                return 200
            if len(self.spool.jobs) >= MAX_JOBS:
                return 503
            try:
                self.spool.add(delivery, incident)
            except OSError as err:
                log(f"{incident}: not accepted, cannot save the job: {type(err).__name__}")
                return 503
            self.changed.notify_all()
            return 202

    def pause(self, name, seconds=None):
        """This job waits; the others go on."""
        last = self.retry.get(name, (0, RETRY_FIRST / 2))[1]
        seconds = seconds or min(last * 2, RETRY_MAX)
        self.retry[name] = (time.monotonic() + seconds, seconds)

    def next_job(self):
        """The oldest job that is not waiting after an error, or None when stopping."""
        with self.changed:
            while not self.stopping:
                now = time.monotonic()
                ready = [n for n in self.spool.jobs if self.retry.get(n, (0,))[0] <= now]
                if ready:
                    return min(ready)
                waits = [self.retry[n][0] - now for n in self.spool.jobs]
                self.changed.wait(max(min(waits), 0.01) if waits else None)
            return None

    def work(self):
        while True:
            name = self.next_job()
            if name is None:
                return
            incident = self.spool.jobs[name]["incident"]
            try:
                finished = self.step(name, incident)
            except Exception as err:  # not the agent's fault: the job stays, no attempt is lost
                self.pause(name)
                log(f"{incident}: {type(err).__name__}, will try again in {self.retry[name][1]} s")
            else:
                if finished:
                    self.retry.pop(name, None)
                    self.blocked.pop(name, None)
                    self.published.discard(name)

    def update(self, name, **change):
        with self.changed:
            self.spool.update(name, **change)

    def step(self, name, incident):
        """Takes the job as far as it can go. True when it is finished; an exception means a retry."""
        out = self.reports / incident
        if self.spool.jobs[name]["outcome"] is None:
            lock = self.spool.own(name)
            if lock is None:
                self.wait_for_old_agent(name, incident)
                return False
            try:
                outcome = self.investigate(name, incident, out, lock)
            finally:
                os.close(lock)
            if outcome is None:
                return False
        if name not in self.published:
            self.publish(incident, out, self.spool.jobs[name]["outcome"], self.spool.report(name))
            self.published.add(name)
        with self.changed:
            self.spool.finish(name)
        return True

    def wait_for_old_agent(self, name, incident):
        now = time.monotonic()
        if name not in self.blocked:
            self.blocked[name] = now
            log(f"{incident}: an agent of the previous receiver is still running, waiting for it")
        elif self.blocked[name] is not True and now - self.blocked[name] > self.timeout:
            self.blocked[name] = True  # said once
            log(f"{incident}: the agent of the previous receiver did not end in {self.timeout} s, the job stays in the queue: stop that agent")
        self.pause(name, RETRY_FIRST)

    def investigate(self, name, incident, out, lock):
        """One run of the agent; its outcome is saved before anything else happens. None if the
        receiver is stopping: the job must stay."""
        attempts = self.spool.jobs[name]["attempts"]
        self.spool.clean()
        private_dir(out)
        if attempts:
            for x in RUN_FILES:  # of the interrupted run; the earlier report is already in previous/
                (out / x).unlink(missing_ok=True)
        else:
            render.retire(out, RUN_FILES)
        if attempts >= MAX_ATTEMPTS:
            log(f"{incident}: given up after {attempts} interrupted runs")
            outcome = "The investigation was interrupted too many times."
        else:
            render.set_status(out, "The investigation is running. An earlier report, if any, is in previous/.")
            # A new directory each time: nothing to read there and no report of an earlier run.
            cwd = Path(tempfile.mkdtemp(prefix=incident + "-", dir=self.spool.work_dir))
            # Counted before the run: a job that takes the receiver down must not do it forever.
            self.update(name, attempts=attempts + 1)
            try:
                ended = self.run_agent(incident, cwd, lock)
            except OSError:  # the supervisor was not started, so the agent was not either
                self.update(name, attempts=attempts)
                raise
            if not ended:
                log(f"{incident}: interrupted, will start again")
                with contextlib.suppress(OSError):
                    render.set_status(out, "The investigation was interrupted. It starts again with the receiver.\n"
                                           "An earlier report, if any, is in previous/.")
                return None
            outcome = self.insist(lambda: self.collect(incident, cwd / "report.json", self.spool.report(name)))
        # The agent has done its work: a disk error must not make it start again.
        self.insist(lambda: self.update(name, outcome=outcome))
        self.spool.clean()
        return outcome

    def insist(self, action):
        """Repeats until the disk obeys. If the receiver stops first, the job starts again later."""
        pause = RETRY_FIRST
        while True:
            try:
                return action()
            except OSError as err:
                log(f"cannot save the result: {type(err).__name__}, will try again in {pause} s")
                with self.changed:
                    if self.changed.wait_for(lambda: self.stopping, pause):
                        raise
                pause = min(pause * 2, RETRY_MAX)

    def run_agent(self, incident, cwd, lock):
        """True when the agent has ended by itself or was too slow, False when it was interrupted."""
        # The agent does not need the webhook secret.
        env = {k: v for k, v in os.environ.items() if k not in ("ARGUS_WEBHOOK_SECRET", "OLDPWD")}
        env["PWD"] = str(cwd)
        # Its answer repeats the verdict, and the log may be read by the person in a blind review.
        output = None if self.show_output else subprocess.DEVNULL
        argv = [sys.executable, "-B", supervisor.__file__, str(lock), *(a.replace("{id}", incident) for a in self.command)]
        # Start only what has not been asked to stop yet. Never inherited: see supervisor.py for the pipe.
        agent = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.PIPE, stdout=output, stderr=output,
                                 start_new_session=True, pass_fds=(lock,))
        log(f"{incident}: agent started")
        deadline, late, asked = time.monotonic() + self.timeout, False, None
        with agent.stdin as pipe:
            while True:
                try:
                    code = agent.wait(0.2)
                    break
                except subprocess.TimeoutExpired:
                    now = time.monotonic()
                    if asked is None and (self.stopping or now >= deadline):
                        late, asked = not self.stopping, now
                        pipe.close()
                    elif asked and now - asked > STOP_SECONDS:
                        log(f"{incident}: the agent cannot be stopped")
                        if self.stopping:
                            return False
                        asked = now
        if late:
            log(f"{incident}: agent failed: stopped after {self.timeout} s")
            return True
        if asked or code < 0:  # below zero: the supervisor was killed, its agent may still be alive
            return False
        log(f"{incident}: agent finished, exit code {code}" if code != 127 else f"{incident}: agent failed: the command was not found")
        return True

    def collect(self, incident, src, dst):
        """Takes the report out of the agent's directory and says how the run ended."""
        body = read_regular(src, render.MAX_REPORT + 1)
        if body is not None:
            render.write(dst, body)
            return "report"
        log(f"{incident}: the agent left no report.json in its current directory; the launch command: {MANUAL}")
        return ("The agent did not write report.json in its current directory.\n"
                f"If the launch command is from an older version, replace it: {MANUAL}")

    def publish(self, incident, out, outcome, saved):
        """What a person will see. Repeated from the start after an error or a restart."""
        private_dir(out)
        render.discard(out)
        body = read_regular(saved, render.MAX_REPORT + 1) if outcome == "report" else None
        if outcome == "report" and body is None:
            outcome = "The saved report.json has disappeared from argus-spool."
        if body is None:
            render.set_status(out, f"No report. {outcome}\nAn earlier report, if any, is in previous/.")
            return
        # Separate process: a broken report must not take the receiver down. Its messages may quote
        # the agent, so the log gets only the outcome.
        src, script = out / "report.json", str(Path(render.__file__).resolve())
        render.write(src, body)
        try:
            code = subprocess.run([sys.executable, "-B", script, "--mcp-config", str(self.mcp_config), "--incident", incident, str(src), str(out)],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  start_new_session=True, timeout=RENDER_SECONDS).returncode
        except subprocess.TimeoutExpired:
            render.discard(out)
            render.set_waiting(src, out, self.mcp_config, incident, "building it took too long")
            code = 3
        if code == 0:
            log(f"{incident}: report ready: {out}")
        elif code == 3:
            log(f"{incident}: report is waiting, see {out / 'STATUS.txt'}")
        elif code == 1:
            log(f"{incident}: report failed: report.json was rejected")
            render.set_status(out, "No report: report.json was rejected. To see why, run\n\n"
                                   f"    {render.later(src, out, self.mcp_config, incident)}\n\n"
                                   "An earlier report, if any, is in previous/.")
        else:
            raise OSError(f"render.py ended with {code}")

    def stop(self):
        """No new hooks, no new jobs, no agent left behind. The interrupted job stays in the spool."""
        with self.changed:
            self.stopping = True
            self.changed.notify_all()
        self.worker.join(STOP_SECONDS + RENDER_SECONDS)


class Handler(BaseHTTPRequestHandler):
    timeout = REQUEST_SECONDS

    def do_POST(self):
        self.send_response(self.handle_hook())
        self.send_header("Content-Length", "0")
        self.end_headers()

    def handle_hook(self):
        self.close_connection = True
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return 411
        if not 0 < size <= MAX_BODY:
            return 413
        body = self.rfile.read(size)
        if len(body) < size:
            return 400
        if not self.server.signed(body, self.headers.get("X-Argus-Signature")):
            return 401
        try:
            hook = json.loads(body)
            event, delivery, incident = hook["event"], hook["delivery_id"], hook["incident"]["id"]
            skew = abs(datetime.now(timezone.utc) - render.parse_time(hook["sent_at"]))
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
            return 400
        if event not in EVENTS:
            return 204
        if not isinstance(delivery, str) or not delivery or not isinstance(incident, str) or not INCIDENT.fullmatch(incident):
            return 400
        if skew > MAX_SKEW:  # an old request sent again; ARGUS stamps every attempt anew
            log("a hook with sent_at more than 24 h away was refused: check the clocks")
            return 400
        return self.server.accept(delivery, incident)

    def log_message(self, fmt, *args):
        log(f"{self.client_address[0]} {args[1] if len(args) > 1 else ''}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--listen", default="127.0.0.1:8787", metavar="HOST:PORT")
    p.add_argument("--cert", help="TLS certificate, PEM")
    p.add_argument("--key", help="TLS key, PEM")
    p.add_argument("--timeout", type=int, default=1800, help="seconds per incident")
    p.add_argument("--dir", default=".", help="where argus-reports/ and argus-spool/ live; the current directory by default")
    p.add_argument("--mcp-config", metavar="FILE", help="where the receiver finds argus-mcp to ask about blind reviews; mcp.json in --dir by default")
    p.add_argument("--show-agent-output", action="store_true",
                   help="for setting up: the output repeats the verdict, so it is dropped by default")
    p.add_argument("command", nargs="+")
    a = p.parse_args()
    secret = os.environ.get("ARGUS_WEBHOOK_SECRET", "")
    if len(secret) < 32:
        sys.exit("ARGUS_WEBHOOK_SECRET: 32 characters or more, the same value as in the ARGUS .env")
    if not any("{id}" in x for x in a.command):
        sys.exit("the command has no {id}: the agent would not know which incident to open")
    if not shutil.which(a.command[0]):
        sys.exit(f"{a.command[0]}: command not found")
    problems = claude_problems(a.command)
    if problems and os.environ.get(OPT_OUT) != "1":
        sys.exit(f"unsafe claude command: {'; '.join(problems)}.\nTake the current one from {MANUAL}\n"
                 f"To run it anyway, set {OPT_OUT}=1")
    if problems:
        log(f"WARNING: {OPT_OUT}=1, starting an unsafe claude command: {'; '.join(problems)}")
    if a.key and not a.cert:
        sys.exit("--key without --cert: the receiver would answer over plain http")
    host, _, port = a.listen.rpartition(":")
    if not port.isdecimal() or int(port) > 65535:
        sys.exit("--listen: expected HOST:PORT")
    os.umask(0o077)

    # Python runs a handler in the main thread, but the system may interrupt any other one, and the
    # main thread would sleep on. The wakeup pipe is written at once, whichever thread it was.
    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_w, False)
    signal.set_wakeup_fd(wake_w, warn_on_full_buffer=False)
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        if s != signal.SIGHUP or signal.getsignal(s) != signal.SIG_IGN:  # nohup keeps its meaning
            signal.signal(s, lambda *_: None)
    try:
        ctx = None
        if a.cert:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(a.cert, a.key)
        srv = Receiver((host, int(port)), secret, a.command, a.timeout, a.dir, a.show_agent_output, a.mcp_config)
    except (OSError, Busy) as err:
        sys.exit(f"cannot start: {err}")
    if ctx:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log(f"listening on {a.listen}")
    try:
        blind.load_config(srv.mcp_config)
    except blind.Unknown as err:
        log(f"WARNING: reports will wait for a person, {srv.mcp_config}: {err}")
    os.read(wake_r, 1)
    log("stopping")
    srv.stop()
    srv.shutdown()
    srv.server_close()
    try:
        sys.stdout.flush()
    except (OSError, ValueError):  # or the interpreter fails on the same flush at exit
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)


if __name__ == "__main__":
    main()
