"""One program for each container: python -m mtc.services ROLE

ca, cosigner, monitor, publisher and web run until they are stopped. `client` runs one command and keeps its landmarks in
/state. Every key is made when its container starts and never leaves it. The public keys reach the others through
/trust.json, which stands for the list that a browser gets from its maker.
"""
import json
import os
import secrets
import socketserver
import sys
import threading
import time

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey

from . import CA_ID, LOG_NUMBER, authority, cert, client, cosign, cosigner, monitor, wire
from .client import Refused

CA, PUBLISHER = "http://10.77.3.10:8080", "http://10.77.3.168:8080"
COSIGNERS = {"32473.21": "http://10.77.3.21:8080", "32473.22": "http://10.77.3.22:8080"}
env = os.environ.get


def say(what, **more):
    print(json.dumps({"at": round(time.time(), 3), "what": what, **more}), flush=True)


def trust():
    with open(env("TRUST", "/trust.json")) as f:
        keys = {i: bytes.fromhex(k) for i, k in json.load(f).items()}
    return client.Trust(CA_ID, keys.pop(CA_ID), keys)


def every(seconds, work):
    """Do this again and again. A failure is reported, and the next turn tries again."""
    while True:
        began = time.time()
        try:
            work()
        except Exception as problem:
            say("problem", text=repr(problem))
        time.sleep(max(0.02, seconds - (time.time() - began)))


# ---- the authority ----

class CaService:
    def __init__(self):
        names = env("NAMES", "shop.test").split(",")
        asks = [lambda request, url=url: wire.call(url + "/cosign", request) for url in COSIGNERS.values()]
        self.ca = authority.Authority(names, asks, path="/state/log.txt")
        self.lock = threading.Lock()
        self.published = []  # when each checkpoint became public, for the measurements
        filler = cert.spki(MLDSA44PrivateKey.generate().public_key().public_bytes_raw())
        for i in range(int(env("PRELOAD", "0"))):
            self.ca.add([names[i % len(names)]], filler)

    def routes(self):
        return {("GET", "/public"): lambda _: {"id": CA_ID, "key": self.ca.signer.public.hex()},
                ("POST", "/request"): self.request, ("GET", "/certificates"): self.certificates, ("GET", "/log"): self.entries,
                ("GET", "/checkpoint"): self.newest, ("GET", "/landmarks"): self.landmarks}

    def request(self, r):
        with self.lock:
            index = self.ca.request(r["name"], r["key"], r["signature"])
        say("issued", name=r["name"], index=index)
        return {"index": index}

    def certificates(self, r):
        with self.lock:
            return {"standalone": self.ca.standalone(int(r["index"])), "landmark": self.ca.landmark_relative(int(r["index"]))}

    def entries(self, r):
        first, stop = int(r["from"]), min(int(r["to"]), int(r["from"]) + 1000)
        with self.lock:
            return {"entries": self.ca.log.entries[max(first, 0):stop]}

    def newest(self, _):
        with self.lock:
            c = self.ca.checkpoints[-1]
            return {"size": c.size, "root": c.root, "signatures": c.signatures}

    def landmarks(self, _):
        with self.lock:
            return self.ca.bundle()

    def checkpoint(self):
        with self.lock:
            before = len(self.ca.refusals)
            new = self.ca.checkpoint()
            if new:
                self.published.append((new.size, time.time()))
                say("checkpoint", size=new.size, root=new.root.hex(), signed_by=[s[0] for s in new.signatures])
            for size, reason in self.ca.refusals[before:]:
                say("no co-signature", size=size, reason=reason)

    def landmark(self):
        with self.lock:
            new = self.ca.add_landmark()
        if new:
            say("landmark", number=new[0], size=new[1])

    def run(self):
        threading.Thread(target=every, args=(float(env("CHECKPOINT_SECONDS", "2")), self.checkpoint), daemon=True).start()
        threading.Thread(target=every, args=(float(env("LANDMARK_SECONDS", "6")), self.landmark), daemon=True).start()
        wire.serve(self.routes(), refusals=(authority.Forbidden, Refused))


# ---- a co-signer ----

def run_cosigner():
    me = cosigner.Cosigner(cosign.Signer(env("ID")), bytes.fromhex(env("CA_KEY")), path="/state/seen.json")

    def answer(request):
        try:
            result = me(request)
        except Refused as reason:
            say("refused to sign", size=request.get("size"), reason=str(reason))
            raise
        if "signature" in result:
            say("signed", size=request["size"], subtrees=[s[:2] for s in request["subtrees"]], after=request["seen"])
        return result

    wire.serve({("GET", "/public"): lambda _: {"id": me.signer.id, "key": me.signer.public.hex()}, ("POST", "/cosign"): answer,
                ("GET", "/signed"): lambda r: {"signed": me.signed.get(int(r.get("log", LOG_NUMBER)))}}, refusals=(Refused,))


# ---- the monitor ----

def run_monitor():
    keys = trust()
    watch = monitor.Monitor({name: None for name in env("NAMES", "shop.test").split(",")}, {CA_ID: keys.ca_key, **keys.cosigners})
    reported, state = [], {"compared": 0}

    def turn():
        newest = wire.call(CA + "/checkpoint")
        while len(watch.tree) < newest["size"]:
            batch = wire.call(f"{CA}/log?from={len(watch.tree)}&to={newest['size']}")["entries"]
            if not batch:
                break
            watch.read(batch)
        views = [(i, newest["size"], newest["root"], t, s) for i, t, s in newest["signatures"]]
        for signer, url in COSIGNERS.items():
            signed = wire.call(url + "/signed")["signed"]
            if signed:
                views.append((signer, *signed))
        agreed = sum(watch.compare(*view) for view in views)
        state.update(compared=state["compared"] + 1, size=len(watch.tree), agreed=agreed, views=len(views))
        for alert in watch.alerts[len(reported):]:
            reported.append({"kind": alert.kind, "text": alert.text, "index": alert.index, "at": time.time()})
            say("ALERT", kind=alert.kind, text=alert.text, index=alert.index)

    threading.Thread(target=every, args=(float(env("POLL_SECONDS", "2")), turn), daemon=True).start()
    wire.serve({("GET", "/alerts"): lambda _: {"alerts": list(reported), **state}})


# ---- the landmark publisher ----

def run_publisher():
    check, held = client.Client(trust()), {}

    def turn():
        bundle = wire.call(CA + "/landmarks")
        number = check.update(bundle, time.time())  # it never passes on what it couldn't check itself
        if number != held.get("number"):
            say("landmark ready for clients", number=number)
        held.update(number=number, bundle=bundle)

    def give(_):
        if "bundle" not in held:
            raise Refused("no landmarks yet")
        return held["bundle"]

    threading.Thread(target=every, args=(float(env("POLL_SECONDS", "2")), turn), daemon=True).start()
    wire.serve({("GET", "/landmarks"): give}, host=env("HOST", ""), refusals=(Refused,))


# ---- the web server ----

def answer_one(sock, key, choose, names):
    """The server's side of one handshake. Returns what was sent."""
    first = wire.receive(sock, wire.HELLO)
    _, name, offers = wire.read_hello(first)
    der = choose(offers) if name in names else None
    if der is None:
        return None
    second = wire.certificate_message(secrets.token_bytes(32), der)
    third = wire.frame(wire.SERVER_PROOF, key.sign(client.handshake_message(first + second)))
    sock.sendall(second + third)
    wire.receive(sock, wire.ANSWER)
    return {"offers": offers, "certificate": len(der), "sent": len(second + third)}


def run_web():
    name, key, held = env("NAME", "shop.test"), MLDSA44PrivateKey.generate(), []
    info = cert.spki(key.public_key().public_bytes_raw())
    index = wire.call(CA + "/request", {"name": name, "key": info, "signature": key.sign(authority.request_message(name, info))})["index"]
    say("asked for a certificate", name=name, index=index)

    def collect():
        got = wire.call(f"{CA}/certificates?index={index}")
        new = [(None, got["standalone"])] if got["standalone"] else []
        new += [tuple(got["landmark"])] if got["landmark"] else []
        if len(new) != len(held):
            say("certificates", standalone=len(got["standalone"]), landmark=got["landmark"] and {"number": got["landmark"][0], "bytes": len(got["landmark"][1])})
        held[:] = new

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            try:
                sent = answer_one(self.request, key, lambda offers: wire.choose(offers, held, CA_ID), {name})
                say("answered a client", client=self.client_address[0], **(sent or {"sent": 0}))
            except (OSError, ValueError) as problem:
                say("a connection failed", text=repr(problem))

    threading.Thread(target=every, args=(1, collect), daemon=True).start()
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer((env("HOST", ""), 8443), Handler).serve_forever()


# ---- a client ----

STATE = "/state/landmarks.json"


def load_client():
    me = client.Client(trust())
    if os.path.exists(STATE):
        with open(STATE) as f:
            held = json.load(f)
        me.landmark = held["landmark"]
        me.subtrees = {(n, a, b): (bytes.fromhex(h), e) for n, a, b, h, e in held["subtrees"]}
    return me


def save_client(me):
    with open(STATE, "w") as f:
        json.dump({"landmark": me.landmark, "subtrees": [(*k, h.hex(), e) for k, (h, e) in me.subtrees.items()]}, f)


def visit(me, host, port, name, now=None):
    """Connect, check whatever the server sends, and say what happened."""
    now = now or time.time()
    offers = [me.offer(now)]
    with wire.connect(host, port) as sock:
        first = wire.hello(secrets.token_bytes(32), name, offers)
        sock.sendall(first)
        second = wire.receive(sock, wire.CERTIFICATE)
        third = wire.receive(sock, wire.SERVER_PROOF)
        result = {"offers": offers, "received": len(second) + len(third)}
        try:
            der, = wire.read_certificate_message(second)
            accepted = me.verify(der, name, now)
            me.verify_handshake(accepted, first + second, third[4:])
            result.update(accepted=True, form=accepted.form, certificate=len(der), serial=hex(accepted.serial))
        except Refused as reason:
            result.update(accepted=False, reason=str(reason))
        sock.sendall(wire.frame(wire.ANSWER, b"yes" if result["accepted"] else b"no"))
    return result


def run_client(command, *args):
    me = load_client()
    if command == "update":
        try:
            result = {"landmark": me.update(wire.call((args[0] if args else PUBLISHER) + "/landmarks"), time.time())}
            save_client(me)
        except Refused as reason:
            result = {"refused": str(reason)}
    elif command == "visit":
        result = visit(me, args[0], int(args[1]), args[2])
    elif command == "reach":  # can this container open a connection at all?
        try:
            wire.connect(args[0], int(args[1]), 2).close()
            result = {"reached": True}
        except OSError as problem:
            result = {"reached": False, "why": type(problem).__name__}
    print(json.dumps(result))


ROLES = {"ca": lambda: CaService().run(), "cosigner": run_cosigner, "monitor": run_monitor, "publisher": run_publisher, "web": run_web, "client": run_client}

if __name__ == "__main__":
    ROLES[sys.argv[1]](*sys.argv[2:])
