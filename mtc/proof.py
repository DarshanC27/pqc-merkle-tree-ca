"""MTCProof: what sits in the place of a certificate's signature (Section 6.2)."""
from dataclasses import dataclass

from .der import anchor, anchor_text
from .merkle import SIZE


class FormatError(ValueError):
    pass


@dataclass(frozen=True)
class MTCProof:
    extensions: bytes  # the log entry's extensions, still encoded, without their length
    start: int
    end: int
    inclusion_proof: bytes
    cosignatures: tuple  # ((cosigner ID as text, signature), ...)


def vector(data, width):
    """A TLS vector: the length in `width` bytes, then the data."""
    return len(data).to_bytes(width, "big") + data


def encode(start, end, inclusion_proof, cosignatures=(), extensions=b""):
    """cosignatures: {cosigner ID: signature} or pairs. Shorter IDs come first, then in byte order."""
    pairs = cosignatures.items() if isinstance(cosignatures, dict) else cosignatures
    pairs = sorted(((anchor(i), s) for i, s in pairs), key=lambda p: (len(p[0]), p[0]))
    return (vector(extensions, 2) + start.to_bytes(6, "big") + end.to_bytes(6, "big") + vector(b"".join(inclusion_proof), 2)
            + vector(b"".join(vector(i, 1) + vector(s, 2) for i, s in pairs), 3))


class Bytes:
    """Reads fixed and variable-length fields, and never past the end."""

    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, n):
        if self.at + n > len(self.data):
            raise FormatError("the message ends too early")
        self.at += n
        return self.data[self.at - n:self.at]

    def number(self, width):
        return int.from_bytes(self.take(width), "big")

    def vector(self, width):
        return self.take(self.number(width))

    def more(self):
        return self.at < len(self.data)


def read_extensions(data):
    """MTCLogEntryExtension list (Section 5.2.1): types must rise, so none can appear twice."""
    b, out = Bytes(data), []
    while b.more():
        kind = b.number(2)
        if out and kind <= out[-1][0]:
            raise FormatError("log entry extensions out of order")
        out.append((kind, b.vector(2)))
    return out


def decode(data):
    b = Bytes(data)
    extensions = b.vector(2)
    read_extensions(extensions)
    start, end, path, block = b.number(6), b.number(6), b.vector(2), Bytes(b.vector(3))
    if len(path) % SIZE:
        raise FormatError("the inclusion proof is not a whole number of hashes")
    if b.more(): raise FormatError("extra bytes after the proof")  # check: nothing-after-proof
    signatures, last = [], None
    while block.more():
        raw = block.vector(1)
        order = (len(raw), raw)
        if last and order <= last: raise FormatError("co-signers out of order or listed twice")  # check: each-cosigner-once
        last = order
        signatures.append((anchor_text(raw), block.vector(2)))
    return MTCProof(extensions, start, end, path, tuple(signatures))
