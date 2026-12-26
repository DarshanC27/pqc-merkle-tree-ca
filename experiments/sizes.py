"""Experiment (a): how many bytes, measured on real certificates. python -m experiments.sizes [quick]

The ordinary certificates are made by the `cryptography` package, the others by this project. Nothing is typed in: every
size is the length of a part taken out of an encoded certificate.
"""
import datetime
import itertools
import json
import random
import resource
import sys
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
from cryptography.x509.oid import NameOID

from mtc import CA_ID, COSIGNER_A, COSIGNER_B, cert, client, cosign, log_id, merkle, proof, wire
from mtc.der import INT, OCTETS, OID, SEQ, Reader, oid, tlv
from tests.world import DAY, HOUR, NOW, World

HASH = merkle.SIZE
MIB = 1 << 20
LARGEST_AUTHORITY = 5_400_000  # certificates an hour, the estimate in Section 6.5 of the draft for one large authority of today


def ordinary():
    """An ordinary ML-DSA-44 chain as a web server sends it today: its certificate with two SCTs, and an intermediate."""
    keys = {n: MLDSA44PrivateKey.generate() for n in ("root", "intermediate", "server", "log 1", "log 2")}
    name = lambda text: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])
    start, serials = datetime.datetime.fromtimestamp(NOW, datetime.timezone.utc), itertools.count(1 << 152)  # 20 bytes, the longest that RFC 5280 allows
    base = lambda subject, issuer, key: (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
                                         .serial_number(next(serials)).not_valid_before(start).not_valid_after(start + datetime.timedelta(days=7)))
    middle = (base(name("Lab Intermediate"), name("Lab Root"), keys["intermediate"])
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(keys["root"], None))
    # RFC 6962 section 3.3: version, log ID, time, no extensions, signature scheme (0x0904 is ML-DSA-44 in TLS), signature.
    sct = lambda key: proof.vector(b"\0" + bytes(32) + (NOW * 1000).to_bytes(8, "big") + b"\0\0" + b"\x09\x04" + proof.vector(key.sign(b"the log's statement"), 2), 2)
    scts = proof.vector(sct(keys["log 1"]) + sct(keys["log 2"]), 2)
    leaf = (base(x509.Name([]), name("Lab Intermediate"), keys["server"])
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("shop.test")]), critical=True)
            .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2"), tlv(OCTETS, scts)), critical=False)
            .sign(keys["intermediate"], None))
    middle.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes)  # a real chain
    return leaf, middle, keys["server"]


def sct_signatures(leaf):
    """The signatures inside the certificate's timestamps. Read from the bytes, because `cryptography` refuses to parse a
    timestamp that is signed with ML-DSA: RFC 6962 has no code for it."""
    tbs = Reader(Reader(leaf.tbs_certificate_bytes).body(SEQ))
    for tag in (0xA0, INT, SEQ, SEQ, SEQ, SEQ, SEQ):
        tbs.whole(tag)
    extensions, found = Reader(Reader(tbs.body(0xA3)).body(SEQ)), []
    while extensions.peek() is not None:
        one = Reader(extensions.body(SEQ))
        if one.whole(OID) == oid("1.3.6.1.4.1.11129.2.4.2"):
            listed = proof.Bytes(proof.Bytes(Reader(one.body(OCTETS)).body(OCTETS)).vector(2))
            while listed.more():
                stamp = proof.Bytes(listed.vector(2))
                stamp.take(1 + 32 + 8 + 2 + 2)
                found.append(stamp.vector(2))
    return found


def server_flight(key, *certificates):
    """The bytes a server sends in this project's handshake: its certificates, and its signature over the conversation."""
    first = wire.hello(bytes(32), "shop.test", [CA_ID])
    second = wire.certificate_message(bytes(32), *certificates)
    signature = key.sign(client.handshake_message(first + second))
    return len(second) + len(wire.frame(wire.SERVER_PROOF, signature)), len(signature)


def ordinary_parts():
    leaf, middle, key = ordinary()
    der = [c.public_bytes(serialization.Encoding.DER) for c in (leaf, middle)]
    sent, handshake = server_flight(key, *der)
    one, two = (len(s) for s in sct_signatures(leaf))
    parts = [["handshake signature", handshake], ["the server's key", len(leaf.public_key().public_bytes_raw())],
             ["signature on the server's certificate", len(leaf.signature)], ["signed timestamp of log 1", one], ["signed timestamp of log 2", two],
             ["the intermediate's key", len(middle.public_key().public_bytes_raw())], ["signature on the intermediate", len(middle.signature)]]
    return {"parts": parts, "sum": sum(n for _, n in parts), "certificates": [len(d) for d in der], "sent": sent}


def merkle_parts(der, key):
    """The same count for one of this project's certificates."""
    c = client.read_certificate(der)
    p = proof.decode(c.signature)
    sent, handshake = server_flight(key, der)
    parts = [["handshake signature", handshake], ["the server's key", len(client.public_key(c.public_info).public_bytes_raw())], ["inclusion proof", len(p.inclusion_proof)]]
    parts += [[f"signature of {'the authority' if i == CA_ID else 'co-signer ' + i}", len(s)] for i, s in p.cosignatures]
    return {"parts": parts, "sum": sum(n for _, n in parts), "certificates": [len(der)], "sent": sent}


def big_tree(n):
    """A log of n entries, each for its own name. Only the hashes are kept."""
    key = MLDSA44PrivateKey.generate()
    info = cert.spki(key.public_key().public_bytes_raw())
    tree, began, size = merkle.Tree(), time.perf_counter(), 0
    template = cert.log_entry(["site-00000000.test"], info, NOW - 60, NOW + 7 * DAY, CA_ID)
    for i in range(n):  # every entry is a full log entry; only the eight digits differ
        tree.append(merkle.leaf_hash(template.replace(b"00000000", b"%08d" % i)))
    return tree, template, info, key, time.perf_counter() - began, len(template)


def measure(tree, template, info, key, n, sample, signers):
    """Real certificates from a log of n entries. `whole`: one subtree over everything. `draft`: the two landmark subtrees."""
    rng, root = random.Random(n), tree.root(0, n)
    chosen = sorted({0, n - 1, *(rng.randrange(n) for _ in range(sample))})
    out = {"entries": n, "measured": True, "sampled": len(chosen)}
    for shape in ("whole", "draft"):
        lengths, largest = [], None
        for i in chosen:
            start, end = (0, n) if shape == "whole" else next(s for s in merkle.cover(0, n) if s[0] <= i < s[1])
            path = tree.inclusion_proof(i, start, end)
            entry = template.replace(b"00000000", b"%08d" % i)
            assert merkle.evaluate_inclusion(path, i, start, end, merkle.leaf_hash(entry)) == (root if shape == "whole" else tree.root(start, end))
            lengths.append(len(path) * HASH)
            if largest is None or len(path) > largest[0]:
                largest = (len(path), i, start, end, path, entry)
        _, i, start, end, path, entry = largest
        small = cert.certificate(entry, info, 1, i, proof.encode(start, end, path))
        signatures = {s.id: s.sign(log_id(), start, end, tree.root(start, end)) for s in signers}
        large = cert.certificate(entry, info, 1, i, proof.encode(start, end, path, signatures))
        out[shape] = {"proof_max": max(lengths), "proof_mean": round(sum(lengths) / len(lengths), 1), "small": merkle_parts(small, key), "large": merkle_parts(large, key)}
    out["hash_storage_mib"] = round(sum(map(len, tree.levels)) / MIB, 1)
    return out


def calculated(n, known):
    """Too big to build here. A proof in a tree of n entries has at most ceil(log2 n) hashes (Section 4.3)."""
    whole, draft = (n - 1).bit_length(), max((b - a - 1).bit_length() for a, b in merkle.cover(0, n))
    fixed = known["whole"]["small"]["sum"] - known["whole"]["proof_max"]
    return {"entries": n, "measured": False, "whole": {"proof_max": whole * HASH, "small": {"sum": fixed + whole * HASH}},
            "draft": {"proof_max": draft * HASH, "small": {"sum": fixed + draft * HASH}}, "hash_storage_mib": round(2 * n * HASH / MIB, 1)}


def landmark_shapes(n=MIB, tries=2000):
    """The draft's two subtrees depend on where the landmark before ended. How long is the longest proof, for n new entries?"""
    rng, seen = random.Random(9), {}
    for _ in range(tries):
        start = rng.randrange(1 << 30)
        longest = max((b - a - 1).bit_length() if b > a else 0 for a, b in merkle.cover(start, start + n))
        seen[longest * HASH] = seen.get(longest * HASH, 0) + 1
    return {"new_entries": n, "random_starts": tries, "longest_proof_bytes": {str(k): v for k, v in sorted(seen.items())}}


def landmark_update(each_hour=20):
    """What a client downloads to be ready for every valid certificate: a landmark each hour, for certificates that live 7 days."""
    w = World()
    for _ in range(7 * 24 + 1):
        w.now += HOUR
        for i in range(each_hour):
            w.ca.add([w.names[i]], w.site.info)
        assert w.ca.checkpoint()
        w.ca.add_landmark()
    bundle = w.ca.bundle()
    w.client.update(bundle, w.now)
    return {"landmarks": len(bundle["landmarks"]) - 1, "subtrees": len(bundle["proofs"]), "hash_bytes": sum(len(p[2]) for p in bundle["proofs"]),
            "proof_bytes": sum(HASH * len(p[3]) for p in bundle["proofs"]), "signature_bytes": sum(len(s[2]) for s in bundle["signatures"]),
            "sent_as_json": len(wire.dumps(bundle))}


def main(quick=False):
    signers = [cosign.Signer(i) for i in (CA_ID, COSIGNER_A, COSIGNER_B)]
    sizes = [1000, 10_000, 65_536] if quick else [1000, 10_000, 65_536, 100_000, 1_000_000, MIB]
    tree, template, info, key, seconds, entry = big_tree(max(sizes))
    rows = [measure(tree, template, info, key, n, 50 if quick else 400, signers) for n in sizes]
    rows += [calculated(n, rows[0]) for n in ([MIB] if quick else []) + [4 * MIB, LARGEST_AUTHORITY, 16 * MIB]]
    common = ordinary_parts()
    return {"quick": quick, "ordinary": common, "trees": rows, "landmark_shapes": landmark_shapes(), "landmark_update": landmark_update(),
            "log_entry_bytes": entry, "ordinary_certificate_bytes": common["certificates"][0],
            "build": {"entries": max(sizes), "seconds": round(seconds, 1), "peak_memory_mib": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)},
            "expected": {"ordinary": 14_724, "landmark_at_a_million": 4372}}


if __name__ == "__main__":
    print(json.dumps(main("quick" in sys.argv), indent=1))
