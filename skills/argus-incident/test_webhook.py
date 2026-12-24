"""python3 -B -m unittest discover -s skills/argus-incident"""
import contextlib
import hashlib
import hmac
import http.client
import io
import json
import threading
import types
import unittest

import webhook

SECRET = "s" * 32


class Hook(unittest.TestCase):
    def setUp(self):
        self.calls = []

        def run(cmd, **kw):
            self.calls.append((cmd, kw))
            return types.SimpleNamespace(returncode=0)
        out = contextlib.redirect_stdout(io.StringIO())
        out.__enter__()
        self.addCleanup(out.__exit__, None, None, None)
        self.srv = webhook.Receiver(("127.0.0.1", 0), SECRET, ["agent", "look at {id}"], run=run)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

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
        self.srv.jobs.join()
        self.assertEqual([c for c, _ in self.calls], [["agent", "look at INC-7"]])
        self.assertNotIn("shell", self.calls[0][1])

    def test_rejects(self):
        self.assertEqual(self.post(self.hook(), sign=False), 401)
        self.assertEqual(self.post(self.hook(), secret="x" * 32), 401)
        self.assertEqual(self.post(b"not json"), 400)
        self.assertEqual(self.post([]), 400)
        for bad in ("INC-7; id", "INC-7\n", "--help", 7, None):
            self.assertEqual(self.post(self.hook(inc=bad)), 400)
        self.assertEqual(self.post(self.hook(event="other")), 204)
        self.srv.jobs.join()
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
