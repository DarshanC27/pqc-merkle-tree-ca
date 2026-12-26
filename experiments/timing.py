"""Experiment (c): how long each step takes, in one process and without a network. python -m experiments.timing [quick]"""
import json
import os
import statistics
import sys
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey

from experiments.sizes import big_tree, ordinary
from mtc import authority, client, merkle, monitor
from tests.world import NOW, World


def timed(work, repeats, before=lambda: None):
    """Milliseconds: the middle value, and the values that 5% and 95% of the runs stay under."""
    spent = []
    for _ in range(repeats):
        given = before()
        began = time.perf_counter()
        work(given) if given is not None else work()
        spent.append((time.perf_counter() - began) * 1000)
    spent.sort()
    return {"median_ms": round(statistics.median(spent), 4), "p5_ms": round(spent[int(repeats * 0.05)], 4), "p95_ms": round(spent[min(repeats - 1, int(repeats * 0.95))], 4), "runs": repeats}


def main(quick=False):
    n, repeats = (10_000, 50) if quick else (100_000, 300)
    out = {"quick": quick, "steps": {}, "by_size": [], "log_entries": n}
    w = World()
    path = os.path.join(tempfile.mkdtemp(), "log.txt")
    w.ca = authority.Authority(w.names, [w.a, w.b], path=path, clock=lambda: NOW, signer=w.signer)
    steps = out["steps"]

    # A log of n entries, made with the authority's own code, one group per checkpoint as in Section 6.3.
    began = time.perf_counter()
    w.ca.log._file, file = None, w.ca.log._file  # filling the log needn't wait for the disk
    for i in range(n):
        w.ca.add([f"site-{i % 100}.test"], w.site.info)
    w.ca.log._file = file
    out["fill_seconds"] = round(time.perf_counter() - began, 1)
    w.ca.checkpoint()
    w.ca.add_landmark()
    w.client.update(w.ca.bundle(), NOW)

    ask = lambda: ("shop.test", w.site.info, w.site.key.sign(authority.request_message("shop.test", w.site.info)))
    steps["issue one certificate (check the request, write the entry to disk)"] = timed(lambda r: w.ca.request(*r), repeats, ask)
    w.ca.checkpoint()

    def one_more():
        w.ca.add(["shop.test"], w.site.info)
    steps["make a checkpoint (authority and two co-signers: consistency proofs and signatures)"] = timed(w.ca.checkpoint, repeats, one_more)
    w.ca.add_landmark()
    bundle = w.ca.bundle()
    steps["check a landmark update (client)"] = timed(lambda: w.client.update(bundle, NOW), repeats)

    small, large = w.ca.landmark_relative(n // 3)[1], w.ca.standalone(n // 3)
    name = f"site-{n // 3 % 100}.test"
    empty = client.Client(w.trust())
    leaf, middle, key = ordinary()
    signature = w.site.prove(b"transcript")

    def handshake(c, der, transcript=b"transcript"):
        c.verify_handshake(c.verify(der, name, NOW), transcript, signature)

    # The root and the logs have keys of their own in `ordinary`. Equivalent signatures are made here, to time the same work.
    log_private = MLDSA44PrivateKey.generate()
    log_key, root_key = log_private.public_key(), log_private.public_key()
    stamps = [(log_private.sign(b"the log's statement"), b"the log's statement")] * 2
    own = key.sign(b"transcript")
    root_signature = log_private.sign(middle.tbs_certificate_bytes)

    def chain():
        """What a browser checks in an ordinary connection: five ML-DSA-44 signatures."""
        middle.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes)
        root_key.verify(root_signature, middle.tbs_certificate_bytes)
        for s, statement in stamps:
            log_key.verify(s, statement)
        leaf.public_key().verify(own, b"transcript")

    steps["check the small form (client, with the handshake signature)"] = timed(lambda: handshake(w.client, small), repeats)
    steps["check the large form (client, with the handshake signature)"] = timed(lambda: handshake(empty, large), repeats)
    steps["check the five signatures of an ordinary connection"] = timed(chain, repeats)
    steps["one ML-DSA-44 signature check"] = timed(lambda: log_key.verify(root_signature, middle.tbs_certificate_bytes), repeats)

    watch = monitor.Monitor({n_: None for n_ in w.names}, {})
    took = timed(lambda: watch.read(w.ca.log.entries[:1000]), 20 if quick else 50)
    steps["read and check 1,000 log entries (monitor)"] = took

    sizes = [1000, 10_000] if quick else [1000, 10_000, 100_000, 1_000_000]
    tree, template, *_ = big_tree(max(sizes))
    for size in sizes:
        i, root = size // 3, tree.root(0, size)
        leaf_hash, path, old = tree.leaf(i), tree.inclusion_proof(i, 0, size), size * 9 // 10
        way = tree.consistency_proof(0, old, size)
        old_root = tree.root(0, old)
        out["by_size"].append({"entries": size, "root": timed(lambda: tree.root(0, size), repeats), "make_proof": timed(lambda: tree.inclusion_proof(i, 0, size), repeats),
                               "check_proof": timed(lambda: merkle.evaluate_inclusion(path, i, 0, size, leaf_hash), repeats),
                               "check_consistency": timed(lambda: merkle.verify_consistency(way, 0, old, size, old_root, root), repeats)})
    return out


if __name__ == "__main__":
    print(json.dumps(main("quick" in sys.argv), indent=1))
