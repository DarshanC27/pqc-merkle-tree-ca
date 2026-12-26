"""An independent co-signer: it signs a tree only if everything it has seen before is still in it (Section 5.3.2).

It never reads the entries. Finding a wrong name is the monitor's work.
"""
import json
import os
import threading
import time

from . import CA_ID, LOG_NUMBER, cosign, log_id, merkle
from .client import Refused


class Cosigner:
    def __init__(self, signer, ca_key, logs=(LOG_NUMBER,), path=None, clock=time.time):
        self.signer, self.ca_key, self.logs, self.path, self.clock = signer, ca_key, set(logs), path, clock
        self.seen = {}  # {log number: (size, root)}, the newest tree that it has checked
        self.signed = {}  # {log number: [size, root, time, signature]}, which monitors compare
        self._lock = threading.Lock()
        if path and os.path.exists(path):
            with open(path) as f:
                self.seen = {int(n): (size, bytes.fromhex(root)) for n, (size, root) in json.load(f).items()}

    def __call__(self, request):
        """Without a tree in the request: say how far it has read. With one: check it, remember it, then sign."""
        try:
            with self._lock:
                return self._answer(request)
        except (ValueError, KeyError, TypeError) as problem:
            raise Refused(f"an unreadable request: {problem!r}") from None

    def _answer(self, request):
        number = request["log"]
        if number not in self.logs: raise Refused("a log that this co-signer doesn't follow")  # check: cosigner-known-log
        old_size, old_root = self.seen.get(number, (0, merkle.EMPTY))
        if "size" not in request:
            return {"size": old_size}
        size, root, name = request["size"], request["root"], log_id(number)
        if not cosign.verify(self.ca_key, CA_ID, name, 0, size, root, request["signature"], request["time"]): raise Refused("the authority didn't sign this checkpoint")  # check: cosigner-authority-signed
        # This one line covers a smaller tree, another tree of the same size, and a longer tree with a changed past.
        if not merkle.verify_consistency(request["proof"], 0, old_size, size, old_root, root): raise Refused(f"the tree of {size} doesn't contain the tree of {old_size} that was signed before")  # check: cosigner-history-unchanged
        for start, end, hash_, path in request["subtrees"]:
            if not merkle.verify_consistency(path, start, end, size, hash_, root): raise Refused(f"[{start}, {end}) isn't part of this tree")  # check: cosigner-subtree-in-tree
        self._remember(number, size, root)  # before signing, so that a crash can't make it forget what it signed
        now = int(self.clock())
        signature = self.signer.sign(name, 0, size, root, now)
        self.signed[number] = [size, root, now, signature]
        return {"id": self.signer.id, "time": now, "signature": signature,
                "subtrees": [self.signer.sign(name, start, end, hash_) for start, end, hash_, _ in request["subtrees"]]}

    def _remember(self, number, size, root):
        self.seen[number] = (size, root)
        if self.path:
            with open(self.path + ".new", "w") as f:
                json.dump({n: (s, r.hex()) for n, (s, r) in self.seen.items()}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(self.path + ".new", self.path)
