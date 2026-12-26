"""How the containers talk: JSON over HTTP on the authority's side, and a small handshake between client and web server.

The handshake has the shape of the authentication part of TLS 1.3 (RFC 9846): hello, certificate, and a signature over
both. It sets up no encryption, because this project measures certificates and not key exchange.
"""
import base64
import json
import socket
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from .der import anchor, anchor_text
from .proof import Bytes, vector

LIMIT = 4_000_000  # no message in this project is larger


class Remote(Exception):
    """The other side answered with a refusal. The text is its reason."""


# ---- JSON over HTTP ----

def dumps(value):
    return json.dumps(value, default=lambda b: {"b64": base64.b64encode(b).decode("ascii")}).encode()


def loads(data):
    return json.loads(data, object_hook=lambda d: base64.b64decode(d["b64"], validate=True) if set(d) == {"b64"} else d)


def call(url, data=None, timeout=10):
    request = urllib.request.Request(url, data=None if data is None else dumps(data), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as answer:
            return loads(answer.read(LIMIT))
    except urllib.error.HTTPError as problem:
        raise Remote(loads(problem.read(LIMIT)).get("error", problem.reason)) from None


def serve(routes, port=8080, host="", refusals=()):
    """routes: {(method, path): function of one dict}. refusals: exceptions that mean "no", not "broken"."""
    class Handler(BaseHTTPRequestHandler):
        timeout = 20

        def _run(self):
            url, length = urlsplit(self.path), int(self.headers.get("Content-Length") or 0)
            route = routes.get((self.command, url.path))
            if route is None:
                return self._send(404, {"error": "no such address"})
            if length > LIMIT:
                return self._send(413, {"error": "too large"})
            try:
                body = loads(self.rfile.read(length)) if length else {}
                self._send(200, route({**dict(parse_qsl(url.query)), **body}))
            except refusals as problem:
                self._send(403, {"error": str(problem)})
            except (ValueError, KeyError, TypeError) as problem:
                self._send(400, {"error": f"unreadable request: {problem!r}"})

        do_GET = do_POST = _run

        def _send(self, status, value):
            data = dumps(value)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    ThreadingHTTPServer((host, port), Handler).serve_forever()


# ---- the handshake ----

HELLO, CERTIFICATE, SERVER_PROOF, ANSWER = 1, 11, 15, 20


def frame(kind, body):
    """One byte for the kind, three for the length: the same frame as a TLS handshake message."""
    return bytes((kind,)) + vector(body, 3)


def hello(random, name, offers):
    """What the client wants, and the trust anchor IDs that it can use (Section 8)."""
    return frame(HELLO, random + vector(name.encode("ascii"), 1) + vector(b"".join(vector(anchor(o), 1) for o in offers), 2))


def read_hello(message):
    b = Bytes(message[4:])
    random, name, ids, offers = b.take(32), b.vector(1).decode("ascii"), Bytes(b.vector(2)), []
    while ids.more():
        offers.append(anchor_text(ids.vector(1)))
    return random, name, offers


def certificate_message(random, *certificates):
    """The server's random bytes and its certificates. An ordinary chain has two, a Merkle tree certificate stands alone."""
    return frame(CERTIFICATE, random + vector(b"".join(vector(c, 3) for c in certificates), 3))


def read_certificate_message(message):
    b, found = Bytes(message[4:]), []
    b.take(32)
    block = Bytes(b.vector(3))
    while block.more():
        found.append(block.vector(3))
    return found


def receive(sock, kind):
    """Read one whole frame of the expected kind."""
    def exactly(n):
        data = b""
        while len(data) < n:
            part = sock.recv(min(65536, n - len(data)))
            if not part:
                raise ConnectionError("the other side hung up")
            data += part
        return data
    head = exactly(4)
    size = int.from_bytes(head[1:], "big")
    if head[0] != kind or size > LIMIT:
        raise ConnectionError("not the message that was expected")
    return head + exactly(size)


def choose(offers, certificates, ca_id, log_number=1):
    """Section 8.2: the smallest certificate that this client can check.

    certificates: [(landmark number or None, DER)]. The CA ID alone allows the large form. The group {CA ID}.2.N.L also
    allows every landmark of log N up to number L.
    """
    newest = -1
    large = False
    for offer in offers:
        if offer == ca_id:
            large = True
        elif offer.startswith(f"{ca_id}.2.{log_number}.") and offer.count(".") == ca_id.count(".") + 3:
            large, newest = True, max(newest, int(offer.rsplit(".", 1)[1]))
    usable = [der for number, der in certificates if (large if number is None else number <= newest)]
    return min(usable, key=len, default=None)


def connect(host, port, timeout=5):
    return socket.create_connection((host, port), timeout=timeout)
