"""The certificate authority: its log, its checkpoints, its landmarks and both kinds of certificate."""
import base64
import os
import time

from . import CA_ID, LOG_NUMBER, cert, client, cosign, log_id, merkle, proof

WEEK = 7 * 86400


class Forbidden(Exception):
    """The authority doesn't issue this."""


class IssuanceLog:
    """Section 5.2: entries are only ever added. The file has one base64 line for each entry."""

    def __init__(self, path=None):
        self.entries, self.tree, self._file = [], merkle.Tree(), None
        if path and os.path.exists(path):
            with open(path, "rb") as f:
                for line in f:
                    self._keep(base64.b64decode(line, validate=False))
        if path:
            self._file = open(path, "ab")

    def __len__(self):
        return len(self.entries)

    def append(self, entry):
        if len(entry) > 0xFFFF:
            raise ValueError("a log entry has at most 65,535 bytes")
        if self._file:  # on disk before anything is signed
            self._file.write(base64.b64encode(entry) + b"\n")
            self._file.flush()
            os.fsync(self._file.fileno())
        return self._keep(entry)

    def _keep(self, entry):
        self.entries.append(entry)
        return self.tree.append(merkle.leaf_hash(entry))


class Checkpoint:
    """The log at one moment, and the subtrees that hold the entries added since the checkpoint before."""

    def __init__(self, since, size, root, subtrees):
        self.since, self.size, self.root = since, size, root
        self.subtrees = subtrees  # {(start, end): {co-signer ID: signature}}
        self.signatures = []  # [co-signer ID, time, signature] over the whole tree


def request_message(name, public_info):
    """What a web server signs with its new key when it asks for a certificate."""
    return b"merkle tree ca lab, certificate request\0" + name.encode("ascii") + b"\0" + public_info


class Authority:
    def __init__(self, allowed, cosigners=(), path=None, lifetime=WEEK, clock=time.time, signer=None, log_number=LOG_NUMBER):
        """allowed: the only names it issues for. cosigners: functions that take a request and return signatures."""
        self.allowed, self.cosigners, self.lifetime, self.clock = set(allowed), list(cosigners), lifetime, clock
        self.signer = signer or cosign.Signer(CA_ID)
        self.log_number, self.log_id = log_number, log_id(log_number)
        self.log = IssuanceLog(path)
        self.keys = {}  # {index: public key}, needed to assemble certificates
        self.checkpoints = [Checkpoint(0, 0, merkle.EMPTY, {})]
        self.landmarks = [(0, 0, 0)]  # Section 6.4.1: number, tree size, expiry
        self.refusals = []

    # ---- steps 1 and 2: a request becomes a log entry ----

    def request(self, name, public_info, signature):
        """Issue only for names on the list, and only to someone who holds the key."""
        if name not in self.allowed:
            raise Forbidden(f"{name} is not on the list")
        try:
            held = cosign.check(client.public_key(public_info), signature, request_message(name, public_info))
        except (ValueError, client.Refused):
            held = False
        if not held:
            raise Forbidden("the request isn't signed with the new key")
        return self.add([name], public_info)

    def add(self, names, public_info, extra=()):
        now = int(self.clock())
        index = self.log.append(cert.log_entry(names, public_info, now - 60, now + self.lifetime, CA_ID, extra))
        self.keys[index] = public_info
        return index

    # ---- steps 3 and 5: checkpoints and co-signatures ----

    def checkpoint(self):
        """Section 6.3. Returns the new checkpoint, or None if there is nothing new or the co-signers refuse."""
        before, tree, size, now = self.checkpoints[-1], self.log.tree, len(self.log), int(self.clock())
        if size == before.size:
            return None
        root = tree.root(0, size)
        new = Checkpoint(before.size, size, root, {})
        own = self.signer.sign(self.log_id, 0, size, root, now)
        new.signatures.append([self.signer.id, now, own])
        parts = [(start, end, tree.root(start, end)) for start, end in merkle.cover(before.size, size) if start < end]
        for start, end, hash_ in parts:
            new.subtrees[start, end] = {self.signer.id: self.signer.sign(self.log_id, start, end, hash_)}
        for ask in self.cosigners:
            try:
                answer = self._ask(ask, size, root, now, own, parts)
            except Exception as problem:  # one co-signer that is down or refuses must not stop the others
                self.refusals.append((size, str(problem)))
                continue
            new.signatures.append([answer["id"], answer["time"], answer["signature"]])
            for (start, end, _), signature in zip(parts, answer["subtrees"]):
                new.subtrees[start, end][answer["id"]] = signature
        if len(new.signatures) - 1 < len(self.cosigners):
            return None  # try again with the next checkpoint; the old one stays the newest
        self.checkpoints.append(new)
        return new

    def _ask(self, ask, size, root, now, own, parts):
        tree = self.log.tree
        seen = ask({"log": self.log_number})["size"]  # how much of the log this co-signer has already checked
        return ask({"log": self.log_number, "size": size, "root": root, "time": now, "signature": own, "seen": seen,
                    "proof": tree.consistency_proof(0, seen, size) if seen <= size else [],
                    "subtrees": [[start, end, hash_, tree.consistency_proof(start, end, size)] for start, end, hash_ in parts]})

    # ---- steps 6 to 8: landmarks and certificates ----

    def add_landmark(self):
        """Section 6.4.2: the newest checkpoint's size becomes a landmark, unless nothing has changed."""
        number, size, expiry = self.landmarks[-1]
        newest = self.checkpoints[-1].size
        if newest == size:
            return None
        self.landmarks.append((number + 1, newest, max(expiry, int(self.clock()) + self.lifetime)))
        return self.landmarks[-1]

    def bundle(self):
        """Everything a client needs to check the active landmarks by itself (Section 7.4)."""
        now, last = self.clock(), self.checkpoints[-1]
        active = [m for m in self.landmarks if m[2] > now]
        marks = self.landmarks[active[0][0] - 1:] if active else []
        proofs = [[start, end, self.log.tree.root(start, end), self.log.tree.consistency_proof(start, end, last.size)]
                  for a, b in zip(marks, marks[1:]) for start, end in merkle.cover(a[1], b[1]) if start < end]
        return {"log": self.log_number, "size": last.size, "root": last.root, "signatures": last.signatures, "landmarks": marks, "proofs": proofs}

    def _certificate(self, index, start, end, signatures):
        path = self.log.tree.inclusion_proof(index, start, end)
        return cert.certificate(self.log.entries[index], self.keys[index], self.log_number, index, proof.encode(start, end, path, signatures))

    def standalone(self, index):
        """Section 6.3: the proof and the co-signatures. None until a checkpoint holds the entry."""
        for c in self.checkpoints:
            if c.since <= index < c.size:
                for (start, end), signatures in c.subtrees.items():
                    if start <= index < end:
                        return self._certificate(index, start, end, signatures)

    def landmark_relative(self, index):
        """Section 6.4.4: only the proof. Returns (landmark number, certificate), or None until a landmark holds it."""
        for a, b in zip(self.landmarks, self.landmarks[1:]):
            if b[1] > index:
                for start, end in merkle.cover(a[1], b[1]):
                    if start <= index < end:
                        return b[0], self._certificate(index, start, end, ())
