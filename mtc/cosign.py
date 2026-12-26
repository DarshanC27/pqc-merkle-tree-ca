"""Co-signatures: ML-DSA-44 over a CosignedSubtree (Section 5.3.1). The arithmetic is OpenSSL's, through `cryptography`."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey, MLDSA44PublicKey

LABEL = b"subtree/v1\n\0"


def _name(anchor_id):
    raw = b"oid/1.3.6.1.4.1." + anchor_id.encode("ascii")
    return bytes((len(raw),)) + raw


def message(cosigner_id, log_id, start, end, subtree_hash, timestamp=0):
    """The exact bytes that are signed. A timestamp other than 0 marks a checkpoint: the whole tree, at that time."""
    if not all(type(n) is int and 0 <= n < 1 << 64 for n in (start, end, timestamp)) or type(subtree_hash) is not bytes or len(subtree_hash) != 32:
        raise ValueError("not a subtree")  # these values come from other machines
    if timestamp and start:
        raise ValueError("only a whole tree can carry a time")
    return (LABEL + _name(cosigner_id) + timestamp.to_bytes(8, "big") + _name(log_id) + start.to_bytes(8, "big") + end.to_bytes(8, "big") + subtree_hash)


class Signer:
    """One co-signer's identity. The key is made when the program starts and never leaves this object."""

    def __init__(self, cosigner_id, key=None):
        self.id = cosigner_id
        self._key = key or MLDSA44PrivateKey.generate()
        self.public = self._key.public_key().public_bytes_raw()

    def sign(self, log_id, start, end, subtree_hash, timestamp=0):
        return self._key.sign(message(self.id, log_id, start, end, subtree_hash, timestamp))


def verify(public, cosigner_id, log_id, start, end, subtree_hash, signature, timestamp=0):
    return check(public, signature, message(cosigner_id, log_id, start, end, subtree_hash, timestamp))


def check(public, signature, data):
    """One ML-DSA-44 verification. public: the 1,312 raw bytes, or a key object that is already loaded."""
    try:
        key = MLDSA44PublicKey.from_public_bytes(public) if isinstance(public, bytes) else public
        key.verify(signature, data)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
