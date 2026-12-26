"""Stage 1: the tree and both kinds of proof."""
import hashlib
import re
from pathlib import Path

import pytest

from mtc import merkle
from mtc.merkle import ProofError, Tree, cover, evaluate_inclusion, leaf_hash, node_hash, valid_subtree, verify_consistency
from tests.mutants import edited

VECTORS = Path(__file__).parent / "vectors"

# Appendix C.1 of the draft: one SHA-256 over all answers for all trees of up to 130 entries.
SUBTREES = "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81"
INCLUSION = "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f"
CONSISTENCY = "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74"
COVERING = "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0"

# The eight entries and roots that Certificate Transparency software has long shared as test data. RFC 9162 uses this
# kind of tree but prints no hashes. Source: github.com/transparency-dev/merkle, testonly.
CT_ENTRIES = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"]
CT_ROOTS = ["6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
            "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
            "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
            "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
            "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"]


def tree_of(n, m=merkle, entry=lambda i: i.to_bytes(3, "big")):
    t = m.Tree()
    for i in range(n):
        t.append(m.leaf_hash(entry(i)))
    return t


def known_answers(m):
    """The four accumulated hashes from Appendix C.1, computed with module m."""
    t = tree_of(130, m, lambda i: bytes([i]))
    h = [hashlib.sha256() for _ in range(4)]
    line = lambda start, proof: (start + "".join(f" {p.hex()}" for p in proof) + "\n").encode()
    for end in range(131):
        for start in range(end + 1):
            (a, b), (c, d) = m.cover(start, end)
            h[3].update(f"[{a}, {b}) [{c}, {d})\n".encode())
            if m.valid_subtree(start, end):
                h[0].update(line(f"[{start}, {end})", [t.root(start, end)]))
                for i in range(start, end):
                    h[1].update(line(f"{i} [{start}, {end})", t.inclusion_proof(i, start, end)))
    for n in range(131):
        for end in range(n + 1):
            for start in range(end + 1):
                if m.valid_subtree(start, end):
                    h[2].update(line(f"[{start}, {end}) {n}", t.consistency_proof(start, end, n)))
    return [x.hexdigest() for x in h]


def test_the_drafts_accumulated_vectors():
    assert known_answers(merkle) == [SUBTREES, INCLUSION, CONSISTENCY, COVERING]


@pytest.mark.parametrize("n", range(1, 9))
def test_roots_match_published_certificate_transparency_data(n):
    t = tree_of(n, entry=lambda i: bytes.fromhex(CT_ENTRIES[i]))
    assert t.root().hex() == CT_ROOTS[n - 1]


def test_an_empty_tree_hashes_nothing():
    assert Tree().root() == hashlib.sha256(b"").digest()


def test_the_seven_leaf_example_of_rfc_9162():
    """RFC 9162 section 2.1.5 names every node of a tree with 7 leaves. Built here by hand, without the Tree class."""
    data = [bytes([i]) for i in range(7)]
    a, b, c, d, e, f, j = map(leaf_hash, data)
    g, h, i = node_hash(a, b), node_hash(c, d), node_hash(e, f)
    k, l = node_hash(g, h), node_hash(i, j)
    t = tree_of(7, entry=lambda n: data[n])
    assert t.root() == node_hash(k, l)
    assert t.inclusion_proof(0) == [b, h, l]
    assert t.inclusion_proof(3) == [c, g, l]
    assert t.inclusion_proof(4) == [f, j, k]
    assert t.inclusion_proof(6) == [i, k]
    assert t.consistency_proof(0, 3) == [c, d, g, l]
    assert t.consistency_proof(0, 4) == [l]
    assert t.consistency_proof(0, 6) == [i, j, k]


def test_every_entry_verifies_in_every_tree_of_1_to_1000():
    t = tree_of(1000)
    leaves, checked = [t.leaf(i) for i in range(1000)], 0
    for n in range(1, 1001):
        root = t.root(0, n)
        for i in range(n):
            assert evaluate_inclusion(t.inclusion_proof(i, 0, n), i, 0, n, leaves[i]) == root
            checked += 1
    assert checked == 500_500


def test_every_pair_of_sizes_up_to_200_is_consistent_and_a_changed_entry_is_caught():
    t = tree_of(200)
    pairs = 0
    for old in range(1, 201):
        # The same log, but its last old entry was changed afterwards.
        changed = tree_of(200, entry=lambda i: b"changed" if i == old - 1 else i.to_bytes(3, "big"))
        for new in range(old, 201):
            assert verify_consistency(t.consistency_proof(0, old, new), 0, old, new, t.root(0, old), t.root(0, new))
            assert not verify_consistency(changed.consistency_proof(0, old, new), 0, old, new, t.root(0, old), changed.root(0, new))
            pairs += 1
    assert pairs == 20_100


@pytest.mark.parametrize("n", [2, 3, 5, 7, 8, 13, 31, 100, 1000])
def test_changing_any_byte_of_a_proof_makes_it_fail(n):
    t = tree_of(n)
    for i in sorted({0, 1, n // 2, n - 2, n - 1}):
        path = b"".join(t.inclusion_proof(i))
        for at in range(len(path)):
            broken = path[:at] + bytes([path[at] ^ 0x01]) + path[at + 1:]
            assert evaluate_inclusion(broken, i, 0, n, t.leaf(i)) != t.root()
    for old in sorted({1, n // 2, n - 1} - {0}):
        path = b"".join(t.consistency_proof(0, old))
        for at in range(len(path)):
            broken = path[:at] + bytes([path[at] ^ 0x80]) + path[at + 1:]
            assert not verify_consistency(broken, 0, old, n, t.root(0, old), t.root())


def test_shorter_and_longer_proofs_fail():
    """Sections C.1.2 and C.1.3 ask for this: cut or add one byte, and one whole hash."""
    t = tree_of(70)
    for end in range(1, 71):
        for start in range(end):
            if not valid_subtree(start, end):
                continue
            for i in range(start, end):
                path = b"".join(t.inclusion_proof(i, start, end))
                for bad in [path + b"x", path + bytes(32)] + ([path[:-1], path[:-32]] if path else []):
                    with pytest.raises(ProofError):
                        evaluate_inclusion(bad, i, start, end, t.leaf(i))
            for n in range(end, 71, 7):
                path, sub, root = b"".join(t.consistency_proof(start, end, n)), t.root(start, end), t.root(0, n)
                assert verify_consistency(path, start, end, n, sub, root)
                wrong = [(path + b"x", sub, root), (path + bytes(32), sub, root), (path, bytes(32), root), (path, sub, bytes(32))]
                for p, s, r in wrong + ([(path[:-1], sub, root), (path[:-32], sub, root)] if path else []):
                    assert not verify_consistency(p, start, end, n, s, r)


def test_validity_and_covering_of_very_large_trees():
    """Sections C.2.1 and C.2.4, up to the largest log that the draft allows (2^48 - 1 entries)."""
    assert all(valid_subtree(0, 2**47 + 1) and valid_subtree(0, e) for e in (2**48 - 1, 2**62 + 1, 2**63 + 1, 2**64 - 1))
    for start, end in [(2**46, 2**47 + 1), (2**46, 2**48 - 1), (2**61, 2**62 + 1), (2**62, 2**63 + 1), (2**62, 2**64 - 1)]:
        assert not valid_subtree(start, end)
    assert cover(0x500000000000, 0xD00000000000) == ((0x400000000000, 0x800000000000), (0x800000000000, 0xD00000000000))
    assert cover(0x7FFFFFFFFFFF, 0x800000000001) == ((0x7FFFFFFFFFFF, 0x800000000000), (0x800000000000, 0x800000000001))
    assert cover(0xFFFFFFFFFFFE, 0xFFFFFFFFFFFF) == ((0xFFFFFFFFFFFE, 0xFFFFFFFFFFFF), (0xFFFFFFFFFFFF, 0xFFFFFFFFFFFF))


def _cases(name, pattern):
    text = (VECTORS / name).read_text()
    for block in re.split(r"\n(?=%s )" % pattern, text)[1:]:
        yield re.findall(r"0x[0-9a-f]+|\b[0-9a-f]{64}\b", block)


def test_the_working_groups_proofs_for_trees_of_up_to_2_to_the_64():
    done = 0
    for index, leaf, start, end, root, *path in _cases("large_inclusion_proofs.txt", "Entry"):
        index, start, end = (int(x, 16) for x in (index, start, end))
        assert evaluate_inclusion([bytes.fromhex(p) for p in path], index, start, end, bytes.fromhex(leaf)).hex() == root
        done += 1
    for start, end, sub, n, root, *path in _cases("large_consistency_proofs.txt", "Subtree"):
        start, end, n, sub, root, path = int(start, 16), int(end, 16), int(n, 16), bytes.fromhex(sub), bytes.fromhex(root), bytes.fromhex("".join(path))
        assert verify_consistency(path, start, end, n, sub, root)
        assert not path or not verify_consistency(path[:-1] + bytes([path[-1] ^ 1]), start, end, n, sub, root)
        done += 1
    assert done == 45


def test_covering_two_subtrees_are_enough_for_any_interval():
    for end in range(1, 120):
        for start in range(end):
            (a, b), (c, d) = cover(start, end)
            assert a <= start and b == c and d == end and valid_subtree(a, b) and valid_subtree(c, d)
            limit = 1 << (end - start - 1).bit_length()
            assert b - a <= limit and d - c <= limit


BREAKS = {
    "leaves without their own prefix": ('sha256(b"\\x00" + entry)', "sha256(entry)"),
    "inner nodes without their own prefix": ('sha256(b"\\x01" + left + right)', "sha256(left + right)"),
    "a tree that is split in the middle": ("return 1 << (n - 1).bit_length() - 1", "return (n + 1) // 2"),
    "a verifier that forgets the right-hand edge": ("if fn & 1 or fn == sn:", "if fn & 1:"),
    "a consistency check that looks only at the new root": ("first == subtree_hash and ", ""),
}


def works(m):
    """Does this copy of the tree code give the right answers, and refuse a changed past?"""
    try:
        if known_answers(m) != [SUBTREES, INCLUSION, CONSISTENCY, COVERING]:
            return False
        t = tree_of(7, m)
        if any(m.evaluate_inclusion(t.inclusion_proof(i), i, 0, 7, t.leaf(i)) != t.root() for i in range(7)):
            return False
        other = tree_of(9, m, lambda i: b"changed" if i == 2 else i.to_bytes(3, "big"))
        return not m.verify_consistency(other.consistency_proof(0, 7), 0, 7, 9, t.root(), other.root())
    except ValueError:
        return False


@pytest.mark.parametrize("name", BREAKS)
def test_a_tree_that_is_broken_on_purpose_is_caught(name):
    """The checks above are only worth something if they fail for wrong code."""
    old, new = BREAKS[name]

    def change(file, text):
        assert file != "merkle.py" or text.count(old) == 1
        return text.replace(old, new) if file == "merkle.py" else text

    assert works(merkle)
    assert not works(edited(f"mtc_broken_{list(BREAKS).index(name)}", change).merkle)
