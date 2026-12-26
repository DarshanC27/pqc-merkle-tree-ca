"""Merkle trees, subtrees and the two kinds of proof (Section 4, which extends RFC 9162 section 2.1).

`Tree` belongs to the parties that hold the log. The functions below it need no log: they are what a client, a co-signer
or a monitor uses to check a proof that somebody else made.
"""
from hashlib import sha256

SIZE = 32  # bytes in one SHA-256 hash
EMPTY = sha256(b"").digest()


class ProofError(ValueError):
    """The proof cannot be right, whatever the hashes are."""


def leaf_hash(entry):
    return sha256(b"\x00" + entry).digest()


def node_hash(left, right):
    return sha256(b"\x01" + left + right).digest()


def _split(n):
    """The largest power of two smaller than n (n > 1). This is where RFC 9162 divides a tree of n leaves."""
    return 1 << (n - 1).bit_length() - 1


def valid_subtree(start, end):
    """Section 4.1: start must be a multiple of the smallest power of two that is at least end - start."""
    return 0 <= start <= end and start & ((1 << max(end - start - 1, 0).bit_length()) - 1) == 0


def cover(start, end):
    """Section 4.5.1: two subtrees that together cover [start, end). The first may begin a little early."""
    if end - start <= 1:
        return (start, end), (end, end)
    last = end - 1
    split = (start ^ last).bit_length() - 1  # the height at which the paths to the two ends part
    below = (1 << split) - 1
    mid = last & ~below  # the first leaf of the right-hand branch
    height = (~start & below).bit_length()  # the lowest common ancestor of [start, mid)
    return (start >> height << height, mid), (mid, end)


class Tree:
    """An append-only tree. Each level is one bytearray of the hashes of its complete nodes, so a million leaves take
    about 64 MB and not a million Python objects."""

    def __init__(self):
        self.levels = [bytearray()]

    def __len__(self):
        return len(self.levels[0]) // SIZE

    def append(self, hash_):
        """Add the hash of one entry and return its index."""
        index = len(self)
        for level in range(65):
            if level == len(self.levels):
                self.levels.append(bytearray())
            row = self.levels[level]
            row += hash_
            if len(row) % (2 * SIZE):
                return index
            hash_ = sha256(b"\x01" + row[-2 * SIZE:]).digest()

    def leaf(self, index):
        return bytes(self.levels[0][index * SIZE:(index + 1) * SIZE])

    def root(self, start=0, end=None):
        """MTH(D[start:end]) for a valid subtree, from at most one stored hash for each level."""
        end = len(self) if end is None else end
        if not (valid_subtree(start, end) and end <= len(self)):
            raise ValueError(f"[{start}, {end}) is not a subtree of a tree of {len(self)}")
        parts, at = [], start
        for level in reversed(range((end - start).bit_length())):
            if (end - start) >> level & 1:
                i = (at >> level) * SIZE
                parts.append(bytes(self.levels[level][i:i + SIZE]))
                at += 1 << level
        if not parts:
            return EMPTY
        result = parts.pop()
        while parts:
            result = node_hash(parts.pop(), result)
        return result

    def inclusion_proof(self, index, start=0, end=None):
        """Section 4.3: the hashes that lead from entry `index` to the hash of the subtree [start, end)."""
        end = len(self) if end is None else end
        if not (valid_subtree(start, end) and start <= index < end <= len(self)):
            raise ValueError(f"entry {index} is not in [{start}, {end})")
        proof = []
        while end - start > 1:
            mid = start + _split(end - start)
            if index < mid:
                proof.append(self.root(mid, end))
                end = mid
            else:
                proof.append(self.root(start, mid))
                start = mid
        return proof[::-1]

    def consistency_proof(self, start, end, n=None):
        """Section 4.4.1, SUBTREE_PROOF(start, end, D_n): the subtree [start, end) belongs to the tree of size n."""
        n = len(self) if n is None else n
        if not (valid_subtree(start, end) and end <= n <= len(self)):
            raise ValueError(f"[{start}, {end}) is not a subtree of a tree of {n}")
        if start == end:
            return []
        proof, low, high, known = [], 0, n, True
        while (start, end) != (low, high):
            mid = low + _split(high - low)
            if end <= mid:
                proof.append(self.root(mid, high))
                high = mid
            else:
                proof.append(self.root(low, mid))
                low = mid
                if start < mid:  # the subtree crosses the middle: its own hash is not a node of the big tree
                    start, known = mid, False
        if not known:
            proof.append(self.root(low, high))
        return proof[::-1]


def _hashes(proof):
    """A proof may come as a list of hashes or as their bytes one after another."""
    if isinstance(proof, (bytes, bytearray)):
        if len(proof) % SIZE:
            raise ProofError("the proof is not a whole number of hashes")
        proof = [bytes(proof[i:i + SIZE]) for i in range(0, len(proof), SIZE)]
    if any(len(h) != SIZE for h in proof):
        raise ProofError("a hash has the wrong length")
    return proof


def evaluate_inclusion(proof, index, start, end, entry_hash):
    """Section 4.3.2: the subtree hash that this proof leads to. The caller compares it with the hash it trusts."""
    if not valid_subtree(start, end):
        raise ProofError("not a valid subtree")
    if not start <= index < end: raise ProofError("the entry is outside the subtree")  # check: index-in-subtree
    fn, sn, result = index - start, end - start - 1, entry_hash
    for p in _hashes(proof):
        if sn == 0:
            raise ProofError("the proof is too long")
        if fn & 1 or fn == sn:
            result = node_hash(p, result)
            while not fn & 1:
                fn, sn = fn >> 1, sn >> 1
        else:
            result = node_hash(result, p)
        fn, sn = fn >> 1, sn >> 1
    if sn:
        raise ProofError("the proof is too short")
    return result


def verify_consistency(proof, start, end, n, subtree_hash, root_hash):
    """Section 4.4.3: True if the subtree [start, end) with this hash is part of the tree of size n with this root."""
    if not valid_subtree(start, end) or end > n:
        return False
    try:
        proof = list(_hashes(proof))
    except ProofError:
        return False
    if start == end:
        return not proof and subtree_hash == EMPTY
    fn, sn, tn = start, end - 1, n - 1
    while fn != sn and (sn == tn or sn & 1):
        fn, sn, tn = fn >> 1, sn >> 1, tn >> 1
    if fn == sn:
        first = second = subtree_hash
    elif proof:
        first = second = proof.pop(0)
    else:
        return False
    for c in proof:
        if tn == 0:
            return False
        if sn & 1 or sn == tn:
            if fn < sn:
                first = node_hash(c, first)
            second = node_hash(c, second)
            while not sn & 1:
                fn, sn, tn = fn >> 1, sn >> 1, tn >> 1
        else:
            second = node_hash(second, c)
        fn, sn, tn = fn >> 1, sn >> 1, tn >> 1
    return tn == 0 and first == subtree_hash and second == root_hash
