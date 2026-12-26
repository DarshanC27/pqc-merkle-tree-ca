"""The cheats of the live demo: an authority that misbehaves on request, and a machine between client and server.

Nothing in mtc/ uses this file. The authority's switches listen only inside its own container.
"""
import socketserver
import sys
import threading
import time

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey

from mtc import CA_ID, COSIGNER_A, COSIGNER_B, cert, client, merkle, proof, services, wire

SERVER = ("10.77.3.178", 8443)


def authority():
    service = services.CaService()
    thief = cert.spki(MLDSA44PrivateKey.generate().public_key().public_bytes_raw())
    kept = {}

    def rogue(r):
        """A certificate for a name that nobody asked for."""
        with service.lock:
            index = service.ca.add([r["name"]], thief)
        return {"index": index, "at": time.time()}

    def rebuild():
        tree = merkle.Tree()
        for entry in service.ca.log.entries:
            tree.append(merkle.leaf_hash(entry))
        service.ca.log.tree = tree

    def rewrite(r):
        """Replace an old entry, as if it had always been there."""
        with service.lock:
            log, i = service.ca.log, int(r["index"])
            kept[i] = log.entries[i]
            now = int(time.time())
            log.entries[i] = cert.log_entry(["bank.test"], thief, now - 60, now + 86400, CA_ID)
            rebuild()
            return {"changed": i, "published": service.ca.checkpoints[-1].size}

    def undo(_):
        with service.lock:
            for i, entry in kept.items():
                service.ca.log.entries[i] = entry
            rebuild()
            return {"restored": list(kept)}

    def others(_=None):
        """Other sites ask for certificates all the time, so that the trees in the demo aren't tiny."""
        with service.lock:
            for i in range(10):
                service.ca.add([names[(len(service.ca.log) + i) % len(names)]], thief)

    names = sorted(service.ca.allowed - {"shop.test"})
    threading.Thread(target=services.every, args=(0.25, others), daemon=True).start()
    routes = {("POST", "/rogue"): rogue, ("POST", "/rewrite"): rewrite, ("POST", "/undo"): undo,
              ("GET", "/published"): lambda _: {"published": service.published}}
    threading.Thread(target=wire.serve, args=(routes, 8081, "127.0.0.1"), daemon=True).start()
    service.run()


# ---- between the client and the web server ----

def ask_the_real_server(name, offers):
    """What the real server sends to a client with these offers. The certificate is public, so anyone can have it."""
    with wire.connect(*SERVER) as sock:
        sock.sendall(wire.hello(bytes(32), name, offers))
        second = wire.receive(sock, wire.CERTIFICATE)
        wire.receive(sock, wire.SERVER_PROOF)
        sock.sendall(wire.frame(wire.ANSWER, b"no"))
    return wire.read_certificate_message(second)[0]


def with_changed_proof(der):
    c = client.read_certificate(der)
    p = proof.decode(c.signature)
    path = bytearray(p.inclusion_proof)
    path[40] ^= 1
    return der.replace(p.inclusion_proof, bytes(path))


def made_up(name, key):
    now = int(time.time())
    info = cert.spki(key.public_key().public_bytes_raw())
    entry = cert.log_entry([name], info, now - 60, now + 86400, CA_ID)
    signatures = {i: bytes(2420) for i in (CA_ID, COSIGNER_A, COSIGNER_B)}
    return cert.certificate(entry, info, 1, 3, proof.encode(0, 8, [bytes(32)] * 3, signatures))


def between():
    key = MLDSA44PrivateKey.generate()  # the thief has a key, but not the shop's key
    any_landmark = f"{CA_ID}.2.1.999999"
    tricks = {9001: lambda name, offers: with_changed_proof(ask_the_real_server(name, offers)),
              9002: ask_the_real_server,
              9003: lambda name, offers: made_up(name, key),
              9004: lambda name, offers: ask_the_real_server(name, [any_landmark])}

    def server(port):
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(5)
                try:
                    services.answer_one(self.request, key, lambda offers: tricks[port]("shop.test", offers), {"shop.test"})
                except (OSError, ValueError) as problem:
                    services.say("a connection failed", text=repr(problem))
        socketserver.ThreadingTCPServer(("", port), Handler).serve_forever()

    def false_landmarks(_):
        bundle = wire.call(services.PUBLISHER + "/landmarks")
        bundle["proofs"][-1][2] = bytes(32)
        return bundle

    for port in tricks:
        threading.Thread(target=server, args=(port,), daemon=True).start()
    services.say("ready")
    wire.serve({("GET", "/landmarks"): false_landmarks})


if __name__ == "__main__":
    {"authority": authority, "between": between}[sys.argv[1]]()
