"""python3 -B -m unittest discover -s skills/argus-incident"""
import contextlib
import hashlib
import hmac
import http.client
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import webhook
from test_render import EXAMPLE

SECRET = "s" * 32


class Hook(unittest.TestCase):
    def setUp(self):
        out = contextlib.redirect_stdout(io.StringIO())
        self.out = out.__enter__()
        self.addCleanup(out.__exit__, None, None, None)
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.log = Path(self.dir.name) / "calls"
        self.log.touch()
        self.start("import sys; open(sys.argv[1], 'a').write(sys.argv[2] + '\\n')")

    def start(self, code, timeout=30):
        self.srv = webhook.Receiver(("127.0.0.1", 0), SECRET, [sys.executable, "-c", code, str(self.log), "look at {id}"], timeout)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def calls(self):
        self.srv.jobs.join()
        return self.log.read_text().splitlines()

    def post(self, body, sign=True, secret=SECRET):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        c = http.client.HTTPConnection(*self.srv.server_address, timeout=5)
        head = {"X-Argus-Signature": "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()} if sign else {}
        c.request("POST", "/", raw, head)
        code = c.getresponse().status
        c.close()
        return code

    def hook(self, inc="INC-7", delivery="d1", event="incident.created"):
        return {"event": event, "delivery_id": delivery, "incident": {"id": inc, "actor": "$(touch x)"}}

    def test_starts_once_with_id_only(self):
        self.assertEqual(self.post(self.hook()), 202)
        self.assertEqual(self.post(self.hook()), 200)
        self.assertEqual(self.calls(), ["look at INC-7"])

    def test_rejects(self):
        self.assertEqual(self.post(self.hook(), sign=False), 401)
        self.assertEqual(self.post(self.hook(), secret="x" * 32), 401)
        self.assertEqual(self.post(b"not json"), 400)
        self.assertEqual(self.post([]), 400)
        for bad in ("INC-7; id", "INC-7\n", "--help", 7, None):
            self.assertEqual(self.post(self.hook(inc=bad)), 400)
        self.assertEqual(self.post(self.hook(event="other")), 204)
        self.assertEqual(self.calls(), [])

    def test_renders_the_report(self):
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.dir.name)
        Path("example.json").write_text(json.dumps(EXAMPLE), encoding="utf-8")
        good, bad = Path("argus-reports/INC-7"), Path("argus-reports/INC-8")
        old = Path("argus-reports/INC-9")
        old.mkdir(parents=True)
        (old / "report.json").write_text(json.dumps(EXAMPLE), encoding="utf-8")
        self.start("import os, sys; i = sys.argv[2].split()[-1]; d = 'argus-reports/' + i; os.makedirs(d, exist_ok=True);"
                   "t = {'INC-7': open('example.json').read(), 'INC-8': '{}'}.get(i);"
                   "t and open(d + '/report.json', 'w').write(t)")
        self.assertEqual(self.post(self.hook()), 202)
        self.assertEqual(self.post(self.hook("INC-8", "d2")), 202)
        self.assertEqual(self.post(self.hook("INC-9", "d3")), 202)
        self.calls()
        self.assertNotIn("INC-9: report", self.out.getvalue())
        self.assertTrue((good / "incident.html").is_file() and (good / "postmortem.md").is_file())
        self.assertIn("INC-7: report ready", self.out.getvalue())
        self.assertIn("INC-8: report failed", self.out.getvalue())
        self.assertFalse((bad / "incident.html").exists())

    def test_broken_render_does_not_stop_the_worker(self):
        with mock.patch.object(webhook.Receiver, "report_version", side_effect=[None, 1, None, None]), \
                mock.patch.object(webhook.subprocess, "run", side_effect=FileNotFoundError):
            self.assertEqual(self.post(self.hook()), 202)
            self.assertEqual(self.post(self.hook("INC-8", "d2")), 202)
            self.assertEqual(self.calls(), ["look at INC-7", "look at INC-8"])
        self.assertIn("INC-7: report failed: FileNotFoundError", self.out.getvalue())

    def test_timeout_stops_the_whole_group(self):
        self.start("import subprocess, sys, time; p = subprocess.Popen(['sleep', '60']);"
                   "open(sys.argv[1], 'a').write(str(p.pid)); time.sleep(60)", timeout=2)
        self.assertEqual(self.post(self.hook()), 202)
        child = int(self.calls()[0])
        self.assertIn("agent failed: TimeoutExpired", self.out.getvalue())
        for _ in range(50):
            try:
                os.kill(child, 0)
            except ProcessLookupError:
                return
            time.sleep(0.1)
        self.fail("the agent's child is still running")

    def test_silent_and_slow_clients_are_cut(self):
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
        self.assertEqual(self.post(self.hook()), 202)


if __name__ == "__main__":
    unittest.main()
