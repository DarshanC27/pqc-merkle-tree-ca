"""Everything that the client and the co-signers must refuse.

Each attack builds its own world and plays its trick. It returns a sentence when the victim is fooled. If the victim
notices, `Refused` comes out of the attack. ATTACKS lists for each one: the victim, the kind of cheating, and the check
that is there to stop it.
"""
import dataclasses

from tests.world import DAY, NOW, Site, World

ATTACKS = {}


def attack(title, check, victim="client", kind=""):
    def keep(f):
        ATTACKS[f.__name__] = {"title": title, "check": check, "victim": victim, "kind": kind, "run": f}
        return f
    return keep


def flip(data, i, bit=1):
    return data[:i] + bytes([data[i] ^ bit]) + data[i + 1:]


def rebuilt(w, der, index=None, cosignatures=None, path=None, inner=None, outer=None, tail=b"", info=None):
    """The same certificate with one part exchanged."""
    m, d = w.m, w.m.der
    c = m.client.read_certificate(der)
    p = m.proof.decode(c.signature)
    if cosignatures is None:
        cosignatures = p.cosignatures
    body = m.proof.encode(p.start, p.end, [p.inclusion_proof if path is None else path], cosignatures, p.extensions) + tail
    serial = c.serial if index is None else (c.serial >> 48 << 48) | index
    tbs = d.seq(c.version, d.integer(serial), inner or c.algorithm, c.issuer, c.validity, c.subject, info or c.public_info, c.rest)
    return d.seq(tbs, outer or c.outer_algorithm, d.tlv(d.BITS, b"\0", body))


def signatures_of(w, der):
    return dict(w.m.proof.decode(w.m.client.read_certificate(der).signature).cosignatures)


def forged(w, name="shop.test", signatures=True):
    """A certificate that no log has ever held, with signatures that nobody made."""
    m, thief = w.m, Site(w.m)
    entry = m.cert.log_entry([name], thief.info, NOW - 60, NOW + DAY, m.CA_ID)
    fake = {i: bytes(2420) for i in (m.CA_ID, m.COSIGNER_A, m.COSIGNER_B)} if signatures else {}
    return m.cert.certificate(entry, thief.info, 1, 0, m.proof.encode(0, 4, [bytes(32)] * 2, fake))


# ---- changed proofs and made-up certificates ----

@attack("One byte of the proof is changed (small form)", "proof-reaches-landmark", kind="altered proof")
def altered_proof_small(w):
    w.fill(9)
    w.publish()
    _, der = w.ca.landmark_relative(2)
    path = w.m.proof.decode(w.m.client.read_certificate(der).signature).inclusion_proof
    return w.client.verify(rebuilt(w, der, path=flip(path, 40)), "site-2.test", NOW)


@attack("One byte of the proof is changed (large form)", "signature-is-valid", kind="altered proof")
def altered_proof_large(w):
    w.fill(9)
    w.publish(landmark=False)
    der = w.ca.standalone(2)
    path = w.m.proof.decode(w.m.client.read_certificate(der).signature).inclusion_proof
    return w.client.verify(rebuilt(w, der, path=flip(path, 40)), "site-2.test", NOW)


@attack("A made-up certificate, sent as if it were under a real landmark", "proof-reaches-landmark", kind="wrong root")
def wrong_root(w):
    w.fill(8)
    w.publish()
    return w.client.verify(forged(w, signatures=False), "shop.test", NOW)


@attack("A made-up certificate with made-up signatures", "signature-is-valid", kind="wrong root")
def made_up_signatures(w):
    return w.client.verify(forged(w), "shop.test", NOW)


# ---- old and wrong certificates ----

@attack("A certificate that is valid for ten years, under a landmark that has expired", "landmark-not-expired", kind="old landmark")
def expired_landmark(w):
    w.fill(3)
    w.ca.log.append(w.m.cert.log_entry(["shop.test"], w.site.info, NOW - 60, NOW + 3650 * DAY, w.m.CA_ID))
    w.ca.keys[3] = w.site.info
    w.publish()
    _, der = w.ca.landmark_relative(3)
    return w.client.verify(der, "shop.test", NOW + 8 * DAY)


@attack("An expired certificate", "dates", kind="old certificate")
def expired_certificate(w):
    w.fill(3)
    w.publish()
    return w.client.verify(w.ca.standalone(1), "site-1.test", NOW + 8 * DAY)


@attack("A good certificate, but for another site", "name", kind="stolen identity")
def other_site(w):
    w.fill(3)
    w.publish()
    return w.client.verify(w.ca.landmark_relative(1)[1], "shop.test", NOW)


@attack("A copied certificate, without its private key", "server-holds-key", kind="stolen identity")
def stolen_certificate(w):
    w.fill(3)
    w.publish()
    accepted = w.client.verify(w.ca.landmark_relative(1)[1], "site-1.test", NOW)
    w.client.verify_handshake(accepted, b"transcript", Site(w.m).prove(b"transcript"))
    return "the thief finished the handshake"


@attack("A revoked certificate", "not-revoked", kind="revoked")
def revoked(w):
    w.fill(8)
    w.publish()
    w.client.trust.revoked.append(((1 << 48) + 2, (1 << 48) + 3))
    return w.client.verify(w.ca.landmark_relative(2)[1], "site-2.test", NOW)


@attack("A revoked certificate under another serial number", "index-in-subtree", kind="revoked")
def revoked_with_new_serial(w):
    w.fill(8)
    w.publish()  # landmark 1 has the subtrees [0, 4) and [4, 8)
    w.client.trust.revoked.append(((1 << 48) + 2, (1 << 48) + 3))
    return w.client.verify(rebuilt(w, w.ca.landmark_relative(2)[1], index=2 + 4), "site-2.test", NOW)


# ---- not enough signatures ----

@attack("Only one of the two co-signers has signed", "enough-cosigners", kind="too few co-signatures")
def one_cosigner(w):
    w.fill(5)
    w.publish(landmark=False)
    der = w.ca.standalone(3)
    kept = {i: s for i, s in signatures_of(w, der).items() if i != w.m.COSIGNER_B}
    return w.client.verify(rebuilt(w, der, cosignatures=kept), "site-3.test", NOW)


@attack("One co-signer is listed twice", "each-cosigner-once", kind="too few co-signatures")
def same_cosigner_twice(w):
    w.fill(5)
    w.publish(landmark=False)
    der, m = w.ca.standalone(3), w.m
    s = signatures_of(w, der)
    pairs = [(m.CA_ID, s[m.CA_ID]), (m.COSIGNER_A, s[m.COSIGNER_A]), (m.COSIGNER_A, s[m.COSIGNER_A])]
    return w.client.verify(rebuilt(w, der, cosignatures=pairs), "site-3.test", NOW)


@attack("Both co-signers have signed, but the authority hasn't", "authority-signed", kind="too few co-signatures")
def authority_missing(w):
    w.fill(5)
    w.publish(landmark=False)
    der = w.ca.standalone(3)
    kept = {i: s for i, s in signatures_of(w, der).items() if i != w.m.CA_ID}
    return w.client.verify(rebuilt(w, der, cosignatures=kept), "site-3.test", NOW)


# ---- an authority that cheats ----

def second_history(w, changed, size, name="shop.test"):
    """The authority's log again, with entry `changed` replaced by a certificate that a thief holds."""
    m, thief = w.m, Site(w.m)
    other = m.authority.Authority(w.names, [], clock=lambda: w.now, signer=w.signer)
    for i in range(size):
        if i == changed or i >= len(w.ca.log):
            other.add([name], thief.info)
        else:
            other.keys[other.log.append(w.ca.log.entries[i])] = w.ca.keys[i]
    return other


@attack("The authority changes an old entry. Both co-signers refuse, so it shows its own signature alone", "enough-cosigners", kind="rewritten history")
def rewritten_history(w):
    w.fill(6)
    w.publish(landmark=False)
    fake = second_history(w, changed=2, size=9)
    fake.checkpoint()  # nobody else has signed
    return w.client.verify(fake.standalone(2), "shop.test", NOW)


@attack("Each co-signer is shown a different tree of the same size", "signature-is-valid", kind="two trees of one size")
def two_trees(w):
    m = w.m
    w.fill(6)
    fake = second_history(w, changed=2, size=6)
    w.ca.cosigners, fake.cosigners = [w.a], [w.b]
    w.ca.checkpoint()
    fake.checkpoint()
    good, bad = w.ca.standalone(2), fake.standalone(2)
    pairs = {**signatures_of(w, bad), m.COSIGNER_A: signatures_of(w, good)[m.COSIGNER_A]}  # a real signature, for the other tree
    return w.client.verify(rebuilt(w, bad, cosignatures=pairs), "shop.test", NOW)


@attack("The certificate is in a second log that no monitor watches", "known-log", kind="hidden log")
def hidden_log(w):
    m = w.m
    for c in (w.a, w.b):
        c.logs.add(2)  # these co-signers follow both logs, and honestly
    second = m.authority.Authority(w.names, [w.a, w.b], clock=lambda: w.now, signer=w.signer, log_number=2)
    second.add(["shop.test"], Site(m).info)
    second.checkpoint()
    return w.client.verify(second.standalone(0), "shop.test", NOW)


def logged(w, **changes):
    """An entry that the authority shouldn't have logged, with every signature in order."""
    m = w.m
    args = {"names": ["shop.test"], "public_info": w.site.info, "not_before": NOW - 60, "not_after": NOW + DAY, "ca_id": m.CA_ID, **changes}
    w.fill(3)
    w.ca.keys[w.ca.log.append(m.cert.log_entry(**args))] = w.site.info
    w.publish()
    return w.ca.landmark_relative(3)[1]


@attack("The certificate names another authority as its issuer", "issuer", kind="wrong contents")
def other_issuer(w):
    return w.client.verify(logged(w, ca_id="32473.99"), "shop.test", NOW)


@attack("A critical extension that the client doesn't know", "critical-extensions", kind="wrong contents")
def unknown_critical_extension(w):
    odd = w.m.cert.extension(w.m.der.oid("1.3.6.1.4.1.32473.77"), b"\x05\x00", critical=True)
    return w.client.verify(logged(w, extra=(odd,)), "shop.test", NOW)


# ---- a second encoding of one certificate (Section 12.6) ----

def small(w):
    w.fill(9)
    w.publish()
    return w.ca.landmark_relative(4)[1]


@attack("The algorithm inside the certificate is changed", "inner-algorithm", kind="changed encoding")
def inner_algorithm(w):
    return w.client.verify(rebuilt(w, small(w), inner=w.m.cert.ML_DSA_44), "site-4.test", NOW)


@attack("The algorithm outside the signed part is changed", "outer-algorithm", kind="changed encoding")
def outer_algorithm(w):
    return w.client.verify(rebuilt(w, small(w), outer=w.m.cert.ML_DSA_44), "site-4.test", NOW)


@attack("Extra bytes after the proof", "nothing-after-proof", kind="changed encoding")
def after_proof(w):
    return w.client.verify(rebuilt(w, small(w), tail=b"extra"), "site-4.test", NOW)


@attack("Extra bytes after the certificate", "nothing-after-certificate", kind="changed encoding")
def after_certificate(w):
    return w.client.verify(small(w) + b"extra", "site-4.test", NOW)


# ---- a landmark publisher that cheats ----

@attack("The publisher makes up a whole tree", "landmark-cosigned", kind="false landmark")
def false_tree(w):
    w.fill(6)
    fake = second_history(w, changed=2, size=6)
    fake.checkpoint()
    fake.add_landmark()
    bundle = fake.bundle()
    bundle["signatures"] = [[i, NOW, bytes(2420)] for i in (w.m.CA_ID, w.m.COSIGNER_A, w.m.COSIGNER_B)]
    w.client.update(bundle, NOW)
    return w.client.verify(fake.landmark_relative(2)[1], "shop.test", NOW)


@attack("A real checkpoint with one false landmark", "landmark-in-cosigned-tree", kind="false landmark")
def false_landmark(w):
    w.fill(6)
    w.ca.checkpoint()
    w.ca.add_landmark()
    fake = second_history(w, changed=2, size=6)
    fake.checkpoint()
    fake.add_landmark()
    bundle = w.ca.bundle()
    bundle["proofs"][0][2] = fake.log.tree.root(0, 4)
    w.client.update(bundle, NOW)
    return w.client.verify(fake.landmark_relative(2)[1], "shop.test", NOW)


@attack("A landmark update that lists one co-signer twice", "landmark-cosigner-once", kind="false landmark")
def landmark_cosigner_twice(w):
    w.fill(6)
    w.ca.cosigners = [w.a]  # co-signer B never saw this tree
    w.ca.checkpoint()
    w.ca.add_landmark()
    bundle = w.ca.bundle()
    bundle["signatures"] = bundle["signatures"] + bundle["signatures"][-1:]
    w.client.update(bundle, NOW)
    return w.client.verify(w.ca.landmark_relative(2)[1], "site-2.test", NOW)


# ---- a co-signer that is asked for something wrong ----

def ask(w, authority, cosigner):
    """Send this authority's newest tree to one co-signer, with the best proof that the authority can make."""
    authority.cosigners = [cosigner]
    signed = authority.checkpoint()
    if not signed:
        raise w.m.client.Refused(authority.refusals[-1][1])
    return f"the co-signer signed a tree of {signed.size}"


@attack("A longer tree in which an old entry was changed", "cosigner-history-unchanged", "co-signer", "rewritten history")
def ask_changed_past(w):
    w.fill(6)
    w.publish(landmark=False)
    return ask(w, second_history(w, changed=2, size=9), w.a)


@attack("A different tree of the same size", "cosigner-history-unchanged", "co-signer", "two trees of one size")
def ask_same_size(w):
    w.fill(6)
    w.publish(landmark=False)
    return ask(w, second_history(w, changed=2, size=6), w.a)


@attack("An older, smaller tree", "cosigner-history-unchanged", "co-signer", "rewritten history")
def ask_smaller(w):
    w.fill(6)
    w.publish(landmark=False)
    return ask(w, second_history(w, changed=None, size=4), w.a)


@attack("A tree from a stranger who isn't the authority", "cosigner-authority-signed", "co-signer", "stranger")
def ask_stranger(w):
    stranger = w.m.authority.Authority(w.names, [], clock=lambda: w.now, signer=w.m.cosign.Signer(w.m.CA_ID))
    stranger.add(["shop.test"], w.site.info)
    return ask(w, stranger, w.a)


@attack("A real tree with a subtree that isn't part of it", "cosigner-subtree-in-tree", "co-signer", "false subtree")
def ask_false_subtree(w):
    w.fill(6)
    fake = second_history(w, changed=2, size=6)

    def swap(request):
        if "subtrees" in request:
            request["subtrees"][0][2] = fake.log.tree.root(0, 4)
        return w.a(request)

    return ask(w, w.ca, swap)


@attack("A tree of a log that the co-signer doesn't follow", "cosigner-known-log", "co-signer", "hidden log")
def ask_unknown_log(w):
    second = w.m.authority.Authority(w.names, [], clock=lambda: w.now, signer=w.signer, log_number=2)
    second.add(["shop.test"], w.site.info)
    return ask(w, second, w.a)


def run(name, m):
    """Play one attack against package m. Returns (was it refused?, what happened)."""
    try:
        got = ATTACKS[name]["run"](World(m))
    except m.client.Refused as reason:
        return True, str(reason)
    return False, got if isinstance(got, str) else f"accepted for {', '.join(got.names)} ({got.form} form)" if dataclasses.is_dataclass(got) else str(got)
