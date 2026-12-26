"""Random damage, with fixed seeds. Whatever arrives, it is refused cleanly, or everything believed afterwards is true."""
import random

import pytest

from mtc import client, cosigner, wire
from mtc.der import SEQ, Reader
from tests.world import NOW, World


def damaged(rng, data):
    """One to four random edits: bytes replaced, removed, repeated, or written over other bytes."""
    out = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        a, to, kind = rng.randrange(len(out) + 1), rng.randrange(len(out) + 1), rng.randrange(4)
        b = min(len(out), a + rng.choice((1, 2, 4, 32, 400)))
        piece = bytes(out[a:b])
        if kind == 0:
            out[a:b] = rng.randbytes(b - a)
        elif kind == 1:
            del out[a:b]
        elif kind == 2:
            out[to:to] = piece
        else:
            out[to:to + len(piece)] = piece
    return bytes(out)


def changed(rng, value):
    """A copy of a message with one value inside it changed, removed, repeated or replaced by another type."""
    if isinstance(value, dict) and value:
        key = rng.choice(list(value))
        return {**value, key: changed(rng, value[key])}
    if rng.random() < 0.8:
        if isinstance(value, (list, tuple)) and value:
            i, new, how = rng.randrange(len(value)), list(value), rng.randrange(4)
            if how == 0:
                del new[i]
            elif how == 1:
                new.insert(i, new[rng.randrange(len(new))])
            else:
                new[i] = changed(rng, new[i])
            return new
        if isinstance(value, bytes):
            return damaged(rng, value)
        if isinstance(value, int):
            return value + rng.choice((-1, 1, 2, 256, -value, 1 << 70))
    return rng.choice((None, "x", -1, 0, b"", [], {}, 1.5, True))


@pytest.fixture(scope="module")
def world():
    w = World()
    w.fill(40)
    w.publish()
    w.fill(9, 40)
    w.publish()
    return w


@pytest.mark.parametrize("form, tries", [("small", 5000), ("large", 5000)])
def test_damaged_certificates_are_refused(world, form, tries):
    """The small form at a client with landmarks, and the large form at a client without any."""
    original = world.ca.landmark_relative(20)[1] if form == "small" else world.ca.standalone(20)
    c = world.client if form == "small" else client.Client(world.trust())
    assert c.verify(original, "site-20.test", NOW)
    rng = random.Random(form)
    for _ in range(tries):
        der = damaged(rng, original)
        if der != original:
            with pytest.raises(client.Refused):
                c.verify(der, "site-20.test", NOW)


@pytest.mark.parametrize("tries", [5000])
def test_only_signatures_that_nobody_needs_can_be_damaged(world, tries):
    """A client that trusts the landmark for the same subtree accepts the large form without a look at its signatures
    (Section 7.2, step 11). Section 12.6 says that this part can be altered. All that the log entry covers can't be."""
    original, rng, accepted = world.ca.standalone(20), random.Random(4), 0
    signed_part = lambda der: Reader(Reader(der).body(SEQ)).whole(SEQ)
    for _ in range(tries):
        der = damaged(rng, original)
        try:
            got = world.client.verify(der, "site-20.test", NOW)
        except client.Refused:
            continue
        accepted += 1
        assert got.form == "landmark" and signed_part(der) == signed_part(original)
    assert accepted


@pytest.mark.parametrize("tries", [3000])
def test_a_client_never_trusts_a_false_landmark_from_a_damaged_update(world, tries):
    rng, good, accepted = random.Random(1), world.ca.bundle(), 0
    for _ in range(tries):
        c = client.Client(world.trust())
        try:
            c.update(changed(rng, good), NOW)
        except client.Refused:
            assert not c.subtrees
            continue
        accepted += 1  # the change did no harm, for example an unused proof was repeated
        for (log, start, end), (hash_, _) in c.subtrees.items():
            assert log == 1 and hash_ == world.ca.log.tree.root(start, end)
    assert accepted < tries / 2


@pytest.mark.parametrize("tries", [3000])
def test_a_cosigner_signs_nothing_false_after_a_damaged_request(tries):
    w, asked = World(), []
    w.fill(20)
    w.publish()
    before = dict(w.a.seen)
    w.fill(13, 20)
    w.ca.cosigners = [lambda request: (asked.append(request), w.a(request))[1], w.b]
    assert w.ca.checkpoint()
    good, rng, tree = asked[-1], random.Random(2), w.ca.log.tree
    assert "size" in good
    for _ in range(tries):
        c, request = cosigner.Cosigner(w.a.signer, w.signer.public, (1,), clock=lambda: NOW), changed(rng, good)
        c.seen = dict(before)
        try:
            answer = c(request)
        except client.Refused:
            assert c.seen == before
            continue
        if c.seen != before:
            size, root = c.seen[1]
            assert root == tree.root(0, size)
            assert len(answer["subtrees"]) == len(request["subtrees"]) and all(h == tree.root(a, b) for a, b, h, _ in request["subtrees"])


@pytest.mark.parametrize("tries", [3000])
def test_damaged_handshake_messages_give_an_ordinary_error(world, tries):
    rng = random.Random(3)
    hello, answer = wire.hello(bytes(32), "shop.test", [world.client.offer(NOW)]), wire.certificate_message(bytes(32), world.ca.standalone(20))
    for read, original in ((wire.read_hello, hello), (wire.read_certificate_message, answer)):
        for _ in range(tries):
            try:
                read(damaged(rng, original))
            except ValueError:
                pass  # what the web server and the client expect
