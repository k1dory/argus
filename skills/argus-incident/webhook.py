#!/usr/bin/env python3
"""Receiver for the ARGUS webhook: checks the signature and starts your agent.

    export ARGUS_WEBHOOK_SECRET=...            # the same value as in the ARGUS .env
    python3 webhook.py --listen 127.0.0.1:8787 -- \\
        claude -p "Investigate {id} with the argus-incident skill and submit the verdict" ...

Everything after -- is the command; {id} becomes the incident number. Nothing else from the
request reaches the command. The agent still reads log text that an attacker may have written,
so give it narrow permissions and no shell: the full command is on the MCP page of the console.

The agent starts in an empty directory of its own and leaves report.json there. The receiver checks
it and builds the report in a new directory, argus-reports/<incident>/<time>/, where the agent has no
business writing; argus-reports/<incident>/current points at the newest one. Before that it asks ARGUS
itself, through mcp.json in --dir: during a blind review the report is not built until a person
decides, see STATUS.txt there.

A hook is answered after it is saved in argus-spool/, so a restart loses nothing: an interrupted
investigation starts again, up to 3 times. Investigations run one at a time, those of one incident in the
order of the hooks; an agent that fails on its own is logged and not repeated. The agent and everything
in its process group end with the receiver; a process that leaves the group does not, see supervisor.py.
POSIX, Python 3.9+, standard library only.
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
STOP_SECONDS = supervisor.GRACE + 10  # after that the supervisor itself is in trouble
RETRY_FIRST, RETRY_MAX = 1, 60  # seconds between attempts to save something on a failing disk
CLEAN_SECONDS = 30
NOT_STARTABLE = (errno.ENOENT, errno.EACCES, errno.ENOEXEC)  # the command is wrong, waiting will not help
MANUAL = "https://github.com/k1dory/argus/blob/main/docs/manual.md, section «Страница «MCP» и приёмник вебхука»"
OPT_OUT = "ARGUS_ALLOW_UNSAFE_AGENT_COMMAND"

INCIDENT = re.compile(r"INC-[0-9]{1,12}")
JOB_NAME = re.compile(r"([0-9]{20})-([0-9a-f]{64})-(INC-[0-9]{1,12})\.json")
NOT_A_FILE = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EMLINK, errno.ENXIO, errno.EOPNOTSUPP)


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
    render.make_dirs(path)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        raise OSError(f"{path}: expected a directory of the current user")
    os.chmod(path, 0o700)


def open_regular(path, dir_fd=None):
    """None if there is no regular file: an agent may have left a link, a pipe or a directory."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError as err:
        if err.errno in NOT_A_FILE:
            return None
        raise  # a disk error says nothing about the file
    if stat.S_ISREG(os.fstat(fd).st_mode):
        return fd
    os.close(fd)
    return None


def read_regular(path, limit):
    fd = open_regular(path)
    if fd is None:
        return None
    with open(fd, "rb") as f:
        return f.read(limit)


def take_report(cwd, dst):
    """Moves report.json out of the directory of an agent that has ended; a move needs no space on the disk.
    False if the agent has left nothing usable."""
    try:
        here = os.open(cwd, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchmod(here, 0o700)
            fd = open_regular("report.json", here)
            if fd is None:
                return False
            try:
                if os.fstat(fd).st_size > render.MAX_REPORT:
                    return False
                os.fchmod(fd, 0o600)
                os.fsync(fd)
                os.rename("report.json", dst, src_dir_fd=here)
            finally:
                os.close(fd)
        finally:
            os.close(here)
    except (FileNotFoundError, NotADirectoryError, PermissionError):  # the agent's doing, not the disk's
        return False
    render.fsync_dir(dst.parent)
    return True


def remove(path):
    """Removes whatever an agent has left, a directory of any depth too, without following links.
    OSError if it is still there."""
    if not render.there(path):
        return
    if stat.S_ISDIR(os.lstat(path).st_mode):
        for command in (["/bin/chmod", "-R", "u+rwx"], ["/bin/rm", "-rf"]):
            try:
                subprocess.run([*command, str(path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=CLEAN_SECONDS)
            except subprocess.TimeoutExpired:
                break
        if render.there(path):
            raise OSError(f"{path} cannot be removed")
    else:
        os.unlink(path)


class Busy(Exception):
    pass


class Spool:
    """Jobs on disk. jobs/ holds the unfinished ones, done/ the finished: a job moves with one rename.
    The file name carries the order, the hash of the delivery id and the incident, so both directories
    together are the memory of what has been accepted. Not thread safe: Receiver holds the lock.

    In the file: outcome, why there is no report. run/<job>/ belongs to one job: lock, held as long as its
    agent may be alive; attempt-*, one for every start of the agent; work-*, where the agent starts;
    report.json, taken from there. A job with an outcome or a report.json needs no agent any more.

    A rename may succeed and the sync of its directory fail. So whatever a step makes visible must be a state
    from which the next try goes on, and every step first syncs what the one before it has renamed."""

    def __init__(self, root):
        self.root = Path(root)
        dirs = self.jobs_dir, self.done_dir, self.bad_dir, self.run_dir = [self.root / x for x in ("jobs", "done", "bad", "run")]
        for d in (self.root, *dirs):
            private_dir(d)
        self.lock = os.open(self.root / "lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self.lock)
            raise Busy(f"{self.root}: another receiver is using this directory") from None
        self.jobs, self.seen, self.last = set(), {}, 0
        self.load()

    def close(self):
        os.close(self.lock)

    def load(self):
        """Names only: what is inside is read when the job is taken, and an error then is a retry."""
        for d in (self.done_dir, self.jobs_dir):
            for f in sorted(d.iterdir()):
                name = JOB_NAME.fullmatch(f.name)
                if name and name[2] not in self.seen:
                    self.seen[name[2]] = f.name
                    self.last = max(self.last, int(name[1]))
                    if d is self.jobs_dir:
                        self.jobs.add(f.name)
                elif d is self.jobs_dir and (name or f.name.startswith(".tmp-")):
                    f.unlink(missing_ok=True)  # already done, or not confirmed to ARGUS
                elif d is self.jobs_dir:
                    self.set_aside(f)
        self.prune()

    def read(self, name):
        """None if the file has been read and makes no sense. A disk error is raised."""
        try:
            job = json.loads(read_regular(self.jobs_dir / name, 4096) or b"")
            if isinstance(job["outcome"], (str, type(None))):
                return job
        except (ValueError, KeyError, TypeError, RecursionError):
            pass
        return None

    def set_aside(self, path):
        os.replace(path, Path(tempfile.mkdtemp(dir=self.bad_dir)) / path.name)
        log(f"set aside in {self.bad_dir}: {'a damaged job file' if path.parent == self.jobs_dir else 'files of an agent that cannot be removed'}")

    def save(self, name, outcome=None):
        fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=self.jobs_dir)  # mode 0600
        try:
            with open(fd, "wb") as f:
                f.write(json.dumps({"outcome": outcome}).encode())
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.jobs_dir / name)
        except OSError:
            Path(tmp).unlink(missing_ok=True)
            raise
        render.fsync_dir(self.jobs_dir)

    @staticmethod
    def key(delivery):
        return hashlib.sha256(delivery.encode("utf-8", "surrogatepass")).hexdigest()

    def add(self, delivery, incident):
        self.last = max(time.time_ns(), self.last + 1)
        key = self.key(delivery)
        name = f"{self.last:020d}-{key}-{incident}.json"
        try:
            self.save(name)
        except OSError:
            (self.jobs_dir / name).unlink(missing_ok=True)  # refused, so it must not run later
            raise
        self.jobs.add(name)
        self.seen[key] = name

    def finish(self, name):
        """Forgets the job only when its move to done/ is on the disk. May be called again after an error."""
        try:
            os.replace(self.jobs_dir / name, self.done_dir / name)
        except FileNotFoundError:
            if not render.there(self.done_dir / name):  # not moved by an earlier call either
                raise
        render.fsync_dir(self.done_dir)
        render.fsync_dir(self.jobs_dir)
        self.jobs.discard(name)
        try:
            self.prune()
        except OSError:
            pass  # rubbish only, the next call tries again

    def drop(self, name):
        """A job that cannot be read. ARGUS may send it again."""
        if render.there(self.jobs_dir / name):
            self.set_aside(self.jobs_dir / name)
        self.jobs.discard(name)
        self.seen.pop(JOB_NAME.fullmatch(name)[2], None)

    def own(self, name):
        """The lock of one job, or None while an earlier agent may still work on it."""
        private_dir(self.run_dir / name)
        fd = os.open(self.run_dir / name / "lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            os.close(fd)
            return None
        except BaseException:
            os.close(fd)
            raise

    def free(self, path):
        """Removes it or puts it aside. Best effort: this must not hold a job."""
        try:
            remove(path)
        except OSError:
            try:
                self.set_aside(path)
            except OSError as err:
                log(f"{path} cannot be removed: {type(err).__name__}")

    def sweep(self):
        """What finished jobs have left when the receiver was killed."""
        for d in (self.done_dir, self.jobs_dir):
            render.fsync_dir(d)  # it may have been killed because this had failed
        for d in self.run_dir.iterdir():
            if d.name not in self.jobs and JOB_NAME.fullmatch(d.name):
                lock = self.own(d.name)
                if lock is not None:
                    self.free(d)
                    os.close(lock)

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
        self.retry = {}  # job -> (when, pause) after an error
        self.reserved = {}  # job -> the mark of an attempt whose agent has not been started yet
        self.ended = {}  # job -> the directory of its agent, which has ended and must not run again
        self.waiting = set()  # jobs whose old agent has been reported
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
        """This job waits, and later ones of the same incident with it; the other incidents go on."""
        seconds = seconds or min(self.retry.get(name, (0, RETRY_FIRST / 2))[1] * 2, RETRY_MAX)
        self.retry[name] = (time.monotonic() + seconds, seconds)

    def next_job(self):
        """The oldest job that may run now, or None when stopping. Only the first job of an incident may:
        a later one must not work beside it or have its report replaced by an older one."""
        with self.changed:
            while not self.stopping:
                first = {}
                for name in sorted(self.spool.jobs):
                    first.setdefault(JOB_NAME.fullmatch(name)[3], name)
                due = {name: self.retry.get(name, (0,))[0] for name in first.values()}
                now = time.monotonic()
                ready = [name for name in due if due[name] <= now]
                if ready:
                    return min(ready)
                self.changed.wait(max(min(due.values()) - now, 0.01) if due else None)
            return None

    def work(self):
        try:
            self.spool.sweep()
        except OSError as err:
            log(f"old files are left in {self.spool.run_dir}: {type(err).__name__}")
        while True:
            name = self.next_job()
            if name is None:
                return
            try:
                finished = self.step(name, JOB_NAME.fullmatch(name)[3])
            except Exception as err:  # not the agent's fault: the job stays, no attempt is lost
                self.pause(name)
                log(f"{JOB_NAME.fullmatch(name)[3]}: {type(err).__name__}, will try again in {self.retry[name][1]} s")
            else:
                if finished:
                    self.retry.pop(name, None)
                    self.ended.pop(name, None)
                    self.waiting.discard(name)

    def step(self, name, incident):
        """Takes the job as far as it can go; what is already done is not repeated. True when the job is
        finished, False when it is not; an exception means another try after a pause."""
        lock = self.spool.own(name)
        if lock is None:
            if name not in self.waiting:
                self.waiting.add(name)
                log(f"{incident}: an earlier agent is still running, the job waits; if it hangs, stop that agent")
            self.pause(name, RETRY_FIRST)
            return False
        home = self.spool.run_dir / name
        try:
            moved = render.there(self.spool.done_dir / name)  # an earlier finish() got that far
            job = None if moved else self.spool.read(name)
            if moved:
                with self.changed:
                    self.spool.finish(name)
            elif job is None:
                with self.changed:
                    self.spool.drop(name)
            else:
                if job["outcome"] is None and not render.there(home / "report.json") and not self.investigate(name, incident, home, lock):
                    return False
                self.publish(name, incident, home)
                with self.changed:
                    self.spool.finish(name)
            self.spool.free(home)
            return True
        finally:
            os.close(lock)

    def investigate(self, name, incident, home, lock):
        """Ends with report.json in home or with an outcome in the job. False if the agent was interrupted."""
        if name not in self.ended:
            for old in home.glob("work-*"):  # of an interrupted run; the lock says that its agent is gone
                self.spool.free(old)
            marks = [x for x in os.listdir(home) if x.startswith("attempt-")]
            if name not in self.reserved and len(marks) >= MAX_ATTEMPTS:
                log(f"{incident}: given up after {len(marks)} interrupted runs")
                self.spool.save(name, "The investigation was interrupted too many times.")
                return True
            # A new directory each time: nothing to read there and no report of an earlier run.
            cwd = Path(tempfile.mkdtemp(prefix="work-", dir=home))
            # Every start is counted: a job that takes the receiver down must not do it forever. If the agent
            # was not started, the next try uses the same mark, even if this one could not be removed.
            mark = self.reserved.setdefault(name, home / f"attempt-{len(marks) + 1}")
            try:
                over = self.run_agent(incident, cwd, lock, mark)
            except OSError as err:
                log(f"{incident}: the agent was not started: {err.strerror}: {self.command[0]}")
                if err.errno in NOT_STARTABLE:
                    # The name puts it before the report of the same job, which will take its place.
                    render.publish(self.reports / incident, render.run_name(int(name[:20]))[:-1] + "-pending", lambda: render.status(
                        f"No report yet. The agent was not started: {err.strerror}: {self.command[0]}\n"
                        "The job waits. Correct the launch command and restart the receiver."))
                raise
            del self.reserved[name]
            if not over:
                log(f"{incident}: interrupted, will start again")
                return False
            self.ended[name] = cwd
        cwd = self.ended[name]
        try:
            taken = take_report(cwd, home / "report.json")
        except OSError:  # the disk may be full of the agent's own files: they go, the report stays
            for x in cwd.iterdir():
                if x.name != "report.json":
                    self.spool.free(x)
            raise
        if not taken:
            log(f"{incident}: the agent left no report.json in its current directory; the launch command: {MANUAL}")
            self.spool.free(cwd)
            self.spool.save(name, "The agent did not write report.json, a regular file of up to 4 MB, in its current directory.\n"
                                  f"If the launch command is from an older version, replace it: {MANUAL}")
        return True

    def publish(self, name, incident, home):
        """What a person will see. In this process: it ends with the receiver and cannot publish later."""
        for d in (home, self.spool.jobs_dir):  # report.json or the outcome: that sync may have failed
            render.fsync_dir(d)
        for work in home.glob("work-*"):
            self.spool.free(work)  # before anything here needs space
        out, run = self.reports / incident, render.run_name(int(name[:20]))

        def make():
            raw = read_regular(home / "report.json", render.MAX_REPORT + 1)
            if raw is None:
                log(f"{incident}: no report")
                return render.status(f"No report. {self.spool.read(name)['outcome']}")
            again = render.command(self.mcp_config, incident, out / run / "report.json")
            code, files, _ = render.build(raw, lambda ids: blind.why_wait(ids, self.mcp_config), incident, again)
            # The explanation may quote the agent, so the log does not get it.
            log(f"{incident}: " + {0: "report ready", 1: "report.json was rejected", 3: "report is waiting"}[code] + f", see {out / 'current'}")
            return files
        render.publish(out, run, make)

    def run_agent(self, incident, cwd, lock, mark):
        """True when the run is over: the agent has ended by itself or was too slow, and the supervisor has
        confirmed that nothing of it is left. False when it was interrupted or there is no confirmation: the
        job stays, and its lock shows when that agent is gone. OSError when the agent was not started."""
        # The agent does not need the webhook secret.
        env = {k: v for k, v in os.environ.items() if k not in ("ARGUS_WEBHOOK_SECRET", "OLDPWD")}
        env["PWD"] = str(cwd)
        # Its answer repeats the verdict, and the log may be read by the person in a blind review.
        output = None if self.show_output else subprocess.DEVNULL
        argv = [sys.executable, "-B", supervisor.__file__, str(lock), str(mark), *(a.replace("{id}", incident) for a in self.command)]
        ours, theirs = socket.socketpair()
        with ours:
            with theirs:
                process = subprocess.Popen(argv, env=env, cwd=cwd, stdin=theirs, stdout=output, stderr=output,
                                           start_new_session=True, pass_fds=(lock,))
            ours.settimeout(0.2)
            deadline, late, asked, said = time.monotonic() + self.timeout, False, None, b""
            while True:
                try:
                    got = ours.recv(64)
                    if not got:
                        break
                    said += got
                    if got.startswith(b"started"):
                        log(f"{incident}: agent started")
                except socket.timeout:
                    pass
                except OSError:
                    break
                now = time.monotonic()
                if asked is None and (self.stopping or now >= deadline):
                    late, asked = not self.stopping, now
                    with contextlib.suppress(OSError):
                        ours.shutdown(socket.SHUT_WR)
                elif asked and now - asked > STOP_SECONDS:
                    log(f"{incident}: the agent cannot be stopped")
                    if self.stopping:
                        return False
                    asked = now
        process.wait()
        word, _, code = said.decode().strip().rpartition("\n")[2].partition(" ")
        if word == "failed":
            raise OSError(int(code), os.strerror(int(code)))
        if late:
            log(f"{incident}: agent failed: stopped after {self.timeout} s")
        if word != "ended":
            return False
        # SIGTERM that the receiver has not asked for: somebody stops everything at once, as systemd does.
        if late or asked is None and code not in ("-15", "143"):
            log(f"{incident}: agent finished, exit code {code}")
            return True
        return False

    def stop(self):
        """No new hooks, no new jobs, no agent left behind. The interrupted job stays in the spool."""
        with self.changed:
            self.stopping = True
            self.changed.notify_all()
        self.worker.join(STOP_SECONDS)  # building a report may be left halfway, it starts again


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
