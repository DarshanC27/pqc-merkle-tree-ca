"""The monitor: rebuilds the log from its entries, compares it with what was signed, and looks at every name.

Co-signers show that nothing changed. Only somebody who reads the entries can see that a certificate shouldn't exist.
"""
from dataclasses import dataclass

from . import CA_ID, LOG_NUMBER, cosign, log_id, merkle
from .cert import NULL_ENTRY, TBS_CERT_ENTRY
from .client import read_extensions
from .der import OCTETS, SEQ, Reader


@dataclass(frozen=True)
class Alert:
    kind: str
    text: str
    index: int = -1


def read_entry(entry):
    """The names and the key hash in a log entry."""
    if entry[:4] != b"\0\0" + TBS_CERT_ENTRY:
        raise ValueError("a kind of entry that this monitor doesn't know")
    e = Reader(entry[4:])
    for tag in (0xA0, SEQ, SEQ, SEQ, SEQ):  # version, issuer, dates, subject, key algorithm
        e.whole(tag)
    key_hash = e.body(OCTETS)
    names, _ = read_extensions(e.rest())
    return names, key_hash


class Monitor:
    def __init__(self, expected, keys, log_number=LOG_NUMBER):
        """expected: {name: the hash of its only right key, or None if any key will do}. keys: {signer ID: public key}."""
        self.expected, self.keys, self.log_id = expected, keys, log_id(log_number)
        self.tree, self.alerts, self._views = merkle.Tree(), [], {}

    def _alert(self, *what):
        alert = Alert(*what)
        if alert not in self.alerts:
            self.alerts.append(alert)

    def read(self, entries):
        """Add the next entries of the log to this monitor's own tree, and look at each one."""
        for entry in entries:
            index = self.tree.append(merkle.leaf_hash(entry))
            if entry == NULL_ENTRY:
                continue
            try:
                names, key_hash = read_entry(entry)
            except ValueError as problem:
                self._alert("unreadable entry", str(problem), index)
                continue
            for name in names or ("(no name)",):
                if name not in self.expected:
                    self._alert("unexpected name", name, index)
                elif self.expected[name] not in (None, key_hash):
                    self._alert("unexpected key", name, index)

    def compare(self, signer, size, root, time, signature):
        """Check a signed checkpoint against the tree that this monitor built, and against what others signed."""
        if not cosign.verify(self.keys[signer], signer, self.log_id, 0, size, root, signature, time):
            self._alert("bad signature", f"{signer} at size {size}")
            return False
        other, seen_root = self._views.setdefault(size, (signer, root))
        if seen_root != root:
            self._alert("two trees of one size", f"{other} and {signer} signed different trees of size {size}")
        if size <= len(self.tree) and self.tree.root(0, size) != root:
            self._alert("log and checkpoint differ", f"{'the authority' if signer == CA_ID else signer} at size {size}")
            return False
        return size <= len(self.tree) and seen_root == root
