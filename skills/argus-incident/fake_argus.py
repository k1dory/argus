"""For the tests: an argus-mcp that knows only get_incident. Answers the way the real one does:
Streamable HTTP, a session, server-sent events, a warning line before the card."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeArgus(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.asked, self.hidden, self.missing = [], set(), set()
        self.tools = ["get_instruction", "get_incident"]
        self.sse, self.status, self.card, self.raw = True, None, {}, None
        self.drip = None  # "headers" or "body": sent a byte at a time, never to the end
        self.dropped = 0
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def stop(self):
        self.shutdown()
        self.server_close()

    def config(self, path):
        path.write_text(json.dumps({"mcpServers": {"argus": {
            "type": "http", "url": f"http://127.0.0.1:{self.server_address[1]}/", "headers": {"Authorization": "Bearer ${FAKE_TOKEN:-t0ken}"}}}}))
        return path

    def answer(self, method, params):
        if method == "initialize":
            return {"protocolVersion": params["protocolVersion"], "capabilities": {}, "serverInfo": {"name": "fake", "version": "1"}}
        if method == "tools/list":
            return {"tools": [{"name": n} for n in self.tools]}
        inc = params["arguments"]["id"]
        self.asked.append(inc)
        if inc in self.missing:
            return {"isError": True, "content": [{"type": "text", "text": "404"}]}
        card = {"incident": {"incident_id": inc, "status": "new"}, "verdict": None}
        if inc in self.hidden:
            card["verdict_hidden"] = True
        card.update(self.card)
        return {"content": [{"type": "text", "text": "A warning for the model.\n\n" + json.dumps(card)}]}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        m = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        s = self.server
        if self.headers["Authorization"] != "Bearer t0ken" or (m["method"] != "initialize" and self.headers["Mcp-Session-Id"] != "s1"):
            self.send_response(401)
            self.end_headers()
            return
        if s.drip and m["method"] == "tools/call":
            self.connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: %s\r\n" % (b"text/event-stream" if s.sse else b"application/json")
                                    + (b"\r\n" if s.drip == "body" else b"X-Slow: "))
            try:
                while True:
                    self.connection.sendall(b" ")
                    time.sleep(0.05)
            except OSError:
                s.dropped += 1
            return
        # A wrong status comes with a good body: the status alone must be enough to refuse.
        self.send_response(s.status or (200 if "id" in m else 202))
        self.send_header("Location", f"http://127.0.0.1:{s.server_address[1]}/moved")
        self.send_header("Mcp-Session-Id", "s1")
        if "id" not in m:
            self.end_headers()
            return
        body = json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": s.answer(m["method"], m.get("params", {}))}).encode()
        self.send_header("Content-Type", "text/event-stream" if s.sse else "application/json")
        self.end_headers()
        self.wfile.write(s.raw or (b"event: message\ndata: " + body + b"\n\n" if s.sse else body))

    def do_DELETE(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass
