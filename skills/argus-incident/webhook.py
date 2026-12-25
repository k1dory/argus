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
During a blind review the report is not built until a person decides: see STATUS.txt there.

A hook is answered after it is saved in argus-spool/, so a restart loses nothing: an interrupted
investigation starts again, up to 3 times. Incidents run one at a time; an agent that fails on its
own is logged and not repeated. POSIX, Python 3.9+, standard library only.
"""
import argparse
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
from collections import deque
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.dont_write_bytecode = True
import render  # noqa: E402  the script next to this one

EVENTS = ("incident.created", "incident.escalated")
MAX_BODY = 1024 * 1024
MAX_CONNECTIONS = 16
REQUEST_SECONDS = 15
MAX_JOBS = 100          # waiting and running; above that 503, ARGUS will retry
MAX_ATTEMPTS = 3        # how many times one job may be started when restarts interrupt it
MAX_SEEN = 10000        # finished deliveries remembered
MAX_SKEW = timedelta(hours=24)
SEEN_SECONDS = 3 * 24 * 3600  # longer than a signed request stays acceptable: 2 * MAX_SKEW
GRACE = 10              # seconds between SIGTERM and SIGKILL
RENDER_SECONDS = 20
RETRY_SECONDS = 30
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
    """None for a missing file, a link, a pipe or a directory: an agent may have left any of them."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb", closefd=False) as f:
            return f.read(limit)
    except OSError:
        return None
    finally:
        os.close(fd)


class Busy(Exception):
    pass


class Spool:
    """Jobs on disk. jobs/ holds waiting and interrupted ones, done/ the finished: a job moves with
    one rename. The file name carries the order and the hash of the delivery id, so both directories
    together are the memory of what has been accepted. Not thread safe: Receiver holds the lock."""

    def __init__(self, root):
        self.root = Path(root)
        self.jobs_dir, self.done_dir, self.bad_dir, self.work_dir = (self.root / x for x in ("jobs", "done", "bad", "work"))
        for d in (self.root, self.jobs_dir, self.done_dir, self.bad_dir, self.work_dir):
            private_dir(d)
        self.lock = os.open(self.root / "lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self.lock)
            raise Busy(f"{self.root}: another receiver is using this directory") from None
        for x in self.work_dir.iterdir():  # left by a killed receiver
            shutil.rmtree(x, ignore_errors=True)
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
            if INCIDENT.fullmatch(job["incident"]) and type(job["attempts"]) is int and job["attempts"] >= 0:
                return {"incident": job["incident"], "attempts": job["attempts"]}
        except (ValueError, KeyError, TypeError, RecursionError):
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
        name, job = f"{self.last:020d}-{key}.json", {"incident": incident, "attempts": 0}
        try:
            self.save(name, job)
        except OSError:
            (self.jobs_dir / name).unlink(missing_ok=True)  # refused, so it must not run later
            raise
        self.jobs[name], self.seen[key] = job, name

    def start(self, name):
        """Counted before the run: a job that takes the receiver down must not do it forever."""
        job = dict(self.jobs[name], attempts=self.jobs[name]["attempts"] + 1)
        self.save(name, job)
        self.jobs[name] = job

    def finish(self, name):
        del self.jobs[name]
        os.replace(self.jobs_dir / name, self.done_dir / name)
        fsync_dir(self.done_dir)
        fsync_dir(self.jobs_dir)
        self.prune()

    def prune(self):
        done = sorted(n for n in self.seen.values() if n not in self.jobs)
        oldest = time.time_ns() - SEEN_SECONDS * 10**9
        for i, name in enumerate(done):
            if len(done) - i <= MAX_SEEN and int(name[:20]) >= oldest:
                break
            (self.done_dir / name).unlink(missing_ok=True)
            del self.seen[JOB_NAME.fullmatch(name)[2]]


def signal_group(proc, sig):
    try:
        os.killpg(proc.pid, sig)
        return True
    except (ProcessLookupError, PermissionError):  # macOS: EPERM when only zombies are left
        return False


def end_group(proc, grace):
    """The agent and everything it has started: ask, wait, then kill."""
    signal_group(proc, signal.SIGTERM)
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        proc.poll()
        if not signal_group(proc, 0):
            break
        time.sleep(0.05)
    signal_group(proc, signal.SIGKILL)
    proc.wait()


def cut(sock):
    try:
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass


class Receiver(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, addr, secret, command, timeout=1800, root=".", show_output=False):
        self.secret, self.timeout, self.show_output = secret.encode(), timeout, show_output
        # The agent starts in another directory: ./agent.sh must still be found.
        self.command = [os.path.abspath(command[0]) if os.sep in command[0] else command[0], *command[1:]]
        root = Path(root).resolve()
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

    def work(self):
        while True:
            with self.changed:
                self.changed.wait_for(lambda: self.stopping or self.spool.jobs)
                if self.stopping:
                    return
                name = min(self.spool.jobs)
                incident, attempts = self.spool.jobs[name]["incident"], self.spool.jobs[name]["attempts"]
                if attempts < MAX_ATTEMPTS:
                    try:
                        self.spool.start(name)
                    except OSError as err:
                        log(f"{incident}: waiting, cannot save the job: {type(err).__name__}")
                        self.changed.wait_for(lambda: self.stopping, RETRY_SECONDS)
                        continue
            try:
                if attempts >= MAX_ATTEMPTS:
                    log(f"{incident}: given up after {attempts} interrupted runs")
                    self.no_report(incident, "The investigation was interrupted too many times.")
                elif not self.investigate(incident):
                    log(f"{incident}: interrupted, will start again after a restart")
                    continue
            except Exception as err:  # one bad job must not stop the others
                log(f"{incident}: failed: {type(err).__name__}")
            with self.changed:
                try:
                    self.spool.finish(name)
                except OSError as err:
                    log(f"{incident}: cannot mark the job as finished: {type(err).__name__}")

    def investigate(self, incident):
        """One run of the agent. False if the receiver is stopping and the job must stay."""
        out = self.reports / incident
        private_dir(out)
        render.retire(out, RUN_FILES)
        render.set_status(out, "The investigation is running. An earlier report, if any, is in previous/.")
        # A new directory each time: nothing to read there and no report of an earlier run.
        cwd = Path(tempfile.mkdtemp(prefix=incident + "-", dir=self.spool.work_dir))
        try:
            if not self.run_agent(incident, cwd):
                render.set_status(out, "The investigation was interrupted. It starts again with the receiver.\n"
                                       "An earlier report, if any, is in previous/.")
                return False
            self.report(incident, cwd / "report.json", out)
        finally:
            shutil.rmtree(cwd, ignore_errors=True)
        return True

    def run_agent(self, incident, cwd):
        # The agent does not need the webhook secret.
        env = {k: v for k, v in os.environ.items() if k not in ("ARGUS_WEBHOOK_SECRET", "OLDPWD")}
        env["PWD"] = str(cwd)
        # Its answer repeats the verdict, and the log may be read by the person in a blind review.
        output = None if self.show_output else subprocess.DEVNULL
        log(f"{incident}: agent started")
        try:
            agent = subprocess.Popen([a.replace("{id}", incident) for a in self.command], env=env, cwd=cwd,
                                     stdin=subprocess.DEVNULL, stdout=output, stderr=output, start_new_session=True)
        except OSError as err:
            log(f"{incident}: agent failed: {type(err).__name__}")
            return True
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                code = agent.wait(0.2)
                signal_group(agent, signal.SIGKILL)  # what the agent has left behind
                log(f"{incident}: agent finished, exit code {code}")
                return True
            except subprocess.TimeoutExpired:
                late = time.monotonic() >= deadline
                if self.stopping or late:
                    end_group(agent, GRACE)
                    if late:
                        log(f"{incident}: agent failed: stopped after {self.timeout} s")
                    return late

    def no_report(self, incident, why):
        out = self.reports / incident
        private_dir(out)
        render.retire(out, RUN_FILES)
        render.set_status(out, f"No report. {why}\nAn earlier report, if any, is in previous/.")

    def report(self, incident, src, out):
        body = read_regular(src, render.MAX_REPORT + 1)
        if body is None:
            log(f"{incident}: the agent left no report.json in its current directory; the launch command: {MANUAL}")
            self.no_report(incident, "The agent did not write report.json in its current directory.\n"
                                     f"If the launch command is from an older version, replace it: {MANUAL}")
            return
        render.write(out / "report.json", body)
        # Separate process: a broken report must not take the receiver down. Its messages may quote
        # the agent, so the log gets only the outcome.
        script = str(Path(render.__file__).resolve())
        try:
            code = subprocess.run([sys.executable, "-B", script, str(out / "report.json")], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                                  timeout=RENDER_SECONDS).returncode
        except (OSError, subprocess.SubprocessError) as err:
            code = type(err).__name__
        if code == 0:
            log(f"{incident}: report ready: {out}")
        elif code == 3:
            log(f"{incident}: report is waiting for the human decision: {out / 'STATUS.txt'}")
        else:
            log(f"{incident}: report failed: {code}")
            render.discard(out)
            render.set_status(out, "No report: report.json was rejected. To see why, run\n\n"
                                   f"    python3 {render.shlex.quote(script)} {render.shlex.quote(str(out / 'report.json'))}\n\n"
                                   "An earlier report, if any, is in previous/.")

    def stop(self):
        """No new hooks, no new jobs, no agent left behind. The interrupted job stays in the spool."""
        with self.changed:
            self.stopping = True
            self.changed.notify_all()
        self.worker.join(GRACE + RENDER_SECONDS + 5)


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
        srv = Receiver((host, int(port)), secret, a.command, a.timeout, a.dir, a.show_agent_output)
    except (OSError, Busy) as err:
        sys.exit(f"cannot start: {err}")
    if ctx:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log(f"listening on {a.listen}")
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
