"""Asks ARGUS whether a report may be shown. In a blind review a person must answer before seeing the
agent's verdict, and the agent's own word is not enough for that. A minimal MCP client over HTTP:
no redirects, a deadline, a size cap, standard library only."""
import http.client
import json
import os
import re
import ssl
import time
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_CONFIG = Path("~/argus-agent/mcp.json")
MAX_ANSWER = 48 * 1024 * 1024  # argus-mcp takes up to 16 MB from the console, JSON inside JSON is longer
SECONDS = 20                   # for all requests together


class Unknown(Exception):
    """The answer is not certain, so the report waits. The text is ours: nothing from the server is quoted."""


def load_config(path):
    """url and headers of the server from a Claude Code MCP file; ${VAR} comes from the environment."""
    try:
        servers = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))["mcpServers"]
        one = servers["argus"] if "argus" in servers else next(iter(servers.values()))
        url, headers = one["url"], dict(one.get("headers", {}))
        if not all(isinstance(x, str) for x in (url, *headers.values())):
            raise TypeError
    except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration, RecursionError):
        raise Unknown("no MCP configuration with the url of argus-mcp") from None

    def expand(s):
        def value(m):
            got = os.environ.get(m[1], m[2])
            if got is None:
                raise Unknown(f"{m[1]} is not set")
            return got
        return re.sub(r"\$\{(\w+)(?::-([^}]*))?\}", value, s)
    return expand(url), {k: expand(v) for k, v in headers.items()}


class Client:
    def __init__(self, url, headers):
        self.url, self.headers, self.id = urlsplit(url), dict(headers), 0
        self.deadline = time.monotonic() + SECONDS
        if self.url.scheme not in ("http", "https") or not self.url.hostname:
            raise Unknown("the url of argus-mcp is not http or https")

    def connect(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise Unknown("argus-mcp answers too slowly")
        host, port = self.url.hostname, self.url.port
        if self.url.scheme == "http":
            return http.client.HTTPConnection(host, port, timeout=left)
        ctx = ssl.create_default_context()
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)  # as Claude Code does
        if os.environ.get("NODE_EXTRA_CA_CERTS"):  # the same variable that makes Claude Code trust ARGUS
            ctx.load_verify_locations(os.environ["NODE_EXTRA_CA_CERTS"])
        return http.client.HTTPSConnection(host, port, timeout=left, context=ctx)

    def send(self, message):
        """One JSON-RPC message; the answer with its id, or None for a notification."""
        body = json.dumps(dict(message, jsonrpc="2.0")).encode()
        c = self.connect()
        try:
            path = (self.url.path or "/") + (f"?{self.url.query}" if self.url.query else "")
            c.request("POST", path, body, {**self.headers, "Content-Type": "application/json",
                                           "Accept": "application/json, text/event-stream"})
            r = c.getresponse()
            if r.status not in ((200,) if "id" in message else (200, 202, 204)):
                raise Unknown(f"argus-mcp answered {r.status}")  # a redirect lands here too
            session = r.headers.get("Mcp-Session-Id")
            if session:
                self.headers["Mcp-Session-Id"] = session
            if "id" not in message:
                return None
            for answer in self.answers(r):
                if isinstance(answer, dict) and answer.get("id") == message["id"]:
                    if not isinstance(answer.get("result"), dict):
                        raise Unknown("argus-mcp refused the request")
                    return answer["result"]
            raise Unknown("argus-mcp did not answer the request")
        finally:
            c.close()

    def answers(self, r):
        if r.headers.get_content_type() != "text/event-stream":
            yield json.loads(self.capped(r.read(MAX_ANSWER + 1)))
            return
        size, data = 0, []
        while True:
            line = r.readline(MAX_ANSWER + 1)
            size += len(line)
            self.capped(line, size)
            if time.monotonic() > self.deadline:
                raise Unknown("argus-mcp answers too slowly")
            if line.startswith(b"data:"):
                data.append(line[5:].strip())
            elif not line.strip() and data:
                yield json.loads(b"\n".join(data))
                data = []
            if not line:
                return

    @staticmethod
    def capped(raw, size=None):
        if (len(raw) if size is None else size) > MAX_ANSWER:
            raise Unknown("the answer of argus-mcp is too long")
        return raw

    def call(self, method, params):
        self.id += 1
        return self.send({"id": self.id, "method": method, "params": params})

    def start(self):
        hello = self.call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                         "clientInfo": {"name": "argus-incident", "version": "1"}})
        self.headers["MCP-Protocol-Version"] = str(hello.get("protocolVersion", "2025-06-18"))
        self.send({"method": "notifications/initialized"})
        names = {t.get("name") for t in self.call("tools/list", {}).get("tools", [])}
        # verdict_hidden comes only when it is true, so its absence must mean something. Before
        # get_instruction appeared, the triage profile dropped the field; a trial run drops it as well.
        if "get_instruction" not in names or "trial_queue" in names:
            raise Unknown("this argus-mcp does not report blind reviews")

    def close(self):
        """Best effort: an abandoned session expires by itself."""
        if "Mcp-Session-Id" not in self.headers:
            return
        try:
            c = self.connect()
            try:
                c.request("DELETE", self.url.path or "/", headers=self.headers)
                c.getresponse().read(1024)
            finally:
                c.close()
        except (OSError, http.client.HTTPException, Unknown):
            pass

    def hidden(self, incident):
        r = self.call("tools/call", {"name": "get_incident", "arguments": {"id": incident}})
        content = r.get("content")
        if r.get("isError") or not isinstance(content, list) or len(content) != 1:
            raise Unknown(f"argus-mcp did not return {incident}")
        # The first lines are a warning for the model, the card is the last one.
        card = json.loads(content[0]["text"].rpartition("\n")[2])
        if card["incident"]["incident_id"] != incident or not isinstance(card["incident"]["status"], str):
            raise Unknown(f"argus-mcp did not return {incident}")
        if card.get("verdict_hidden", False) not in (True, False):
            raise Unknown(f"argus-mcp did not return {incident}")
        return card.get("verdict_hidden", False) is not False


def why_wait(incidents, config):
    """None if every incident may be shown, otherwise the reason to wait."""
    try:
        client = Client(*load_config(config or DEFAULT_CONFIG))
        try:
            client.start()
            for x in incidents:
                if client.hidden(x):
                    return f"{x} is in blind review, a person has not decided yet"
        finally:
            client.close()
    except Unknown as err:
        return f"cannot make sure that there is no blind review: {err}"
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, http.client.HTTPException) as err:
        return f"cannot make sure that there is no blind review: {type(err).__name__}"
    return None
