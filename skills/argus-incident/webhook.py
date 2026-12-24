#!/usr/bin/env python3
"""Receiver for the ARGUS webhook: checks the signature and starts your agent.

    export ARGUS_WEBHOOK_SECRET=...            # the same value as in the ARGUS .env
    python3 webhook.py --listen 127.0.0.1:8787 -- \\
        claude -p "Investigate {id} with the argus-incident skill and submit the verdict" ...

Everything after -- is the command; {id} becomes the incident number. Nothing else from the
request reaches the command. The agent still reads log text that an attacker may have written,
so give it narrow permissions and no shell: the full command is on the MCP page of the console.
The agent writes argus-reports/<incident>/report.json; the receiver turns it into the report.
Incidents run one at a time; a failed run is logged and not repeated. POSIX, standard library only.
"""
import argparse
import hashlib
import hmac
import json
import os
import queue
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

EVENTS = ("incident.created", "incident.escalated")
MAX_BODY = 1024 * 1024
MAX_CONNECTIONS = 16
REQUEST_SECONDS = 15


def cut(sock):
    try:
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass


class Receiver(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, addr, secret, command, timeout=1800):
        super().__init__(addr, Handler)
        self.secret, self.command, self.timeout = secret.encode(), command, timeout
        self.agent = None
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.jobs = queue.Queue(maxsize=100)
        self.seen, self.lock = OrderedDict(), threading.Lock()
        threading.Thread(target=self.work, daemon=True).start()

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
        print(f"{client_address[0]} dropped: {type(sys.exc_info()[1]).__name__}", flush=True)

    def signed(self, body, header):
        want = "sha256=" + hmac.new(self.secret, body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(want.encode(), (header or "").encode("latin-1", "replace"))

    def accept(self, delivery, incident):
        """ARGUS delivers at least once: a repeated delivery id must not start a second agent."""
        with self.lock:
            if delivery in self.seen:
                return 200
            try:
                self.jobs.put_nowait(incident)
            except queue.Full:
                return 503  # ARGUS will retry
            self.seen[delivery] = True
            if len(self.seen) > 10000:
                self.seen.popitem(last=False)
            return 202

    def work(self):
        # The agent does not need the webhook secret.
        env = {k: v for k, v in os.environ.items() if k != "ARGUS_WEBHOOK_SECRET"}
        while True:
            incident = self.jobs.get()
            before = self.report_version(incident)
            print(f"{incident}: agent started", flush=True)
            try:
                # Its own process group, so that a timeout also stops what the agent has started.
                self.agent = subprocess.Popen([a.replace("{id}", incident) for a in self.command], env=env,
                                              stdin=subprocess.DEVNULL, start_new_session=True)
                code = self.agent.wait(self.timeout)
                print(f"{incident}: agent finished, exit code {code}", flush=True)
            except (OSError, subprocess.SubprocessError) as err:
                print(f"{incident}: agent failed: {type(err).__name__}", flush=True)
            finally:
                self.stop_agent()
                self.report(incident, before)
                self.jobs.task_done()

    @staticmethod
    def report_version(incident):
        try:
            return Path("argus-reports", incident, "report.json").stat().st_mtime_ns
        except OSError:
            return None

    def report(self, incident, before):
        if self.report_version(incident) in (None, before):
            return  # none, or left from an earlier run
        src = Path("argus-reports", incident, "report.json")
        # Separate process: a broken report must not take the receiver down.
        try:
            r = subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("render.py")), str(src)],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        except (OSError, subprocess.SubprocessError) as err:
            print(f"{incident}: report failed: {type(err).__name__}", flush=True)
            return
        print(f"{incident}: report {'ready' if r.returncode == 0 else 'failed'}\n{r.stdout.decode('utf-8', 'replace').strip()}", flush=True)

    def stop_agent(self):
        agent, self.agent = self.agent, None
        if agent:
            try:
                os.killpg(agent.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            agent.wait()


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
        except (ValueError, KeyError, TypeError):
            return 400
        if event not in EVENTS:
            return 204
        if not isinstance(delivery, str) or not isinstance(incident, str) or not re.fullmatch(r"INC-[0-9]{1,12}", incident):
            return 400
        return self.server.accept(delivery, incident)

    def log_message(self, fmt, *args):
        print(f"{self.client_address[0]} {args[1] if len(args) > 1 else ''}", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--listen", default="127.0.0.1:8787", metavar="HOST:PORT")
    p.add_argument("--cert", help="TLS certificate, PEM")
    p.add_argument("--key", help="TLS key, PEM")
    p.add_argument("--timeout", type=int, default=1800, help="seconds per incident")
    p.add_argument("command", nargs="+")
    a = p.parse_args()
    secret = os.environ.get("ARGUS_WEBHOOK_SECRET", "")
    if len(secret) < 32:
        sys.exit("ARGUS_WEBHOOK_SECRET: 32 characters or more, the same value as in the ARGUS .env")
    if not any("{id}" in x for x in a.command):
        sys.exit("the command has no {id}: the agent would not know which incident to open")
    host, _, port = a.listen.rpartition(":")
    srv = Receiver((host, int(port)), secret, a.command, a.timeout)
    if a.cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.cert, a.key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print(f"listening on {a.listen}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop_agent()


if __name__ == "__main__":
    main()
