"""Stages 2 to 4: the authority, its log, the co-signers, the monitor, landmarks and the client."""
import pytest

from mtc import CA_ID, COSIGNER_A, COSIGNER_B, authority, client, cosign, cosigner, merkle, monitor
from tests.world import DAY, HOUR, NOW, Site, World


# ---- issuing ----

def test_only_names_on_the_list_are_issued(w):
    assert w.site.ask(w.ca, "shop.test") == 0
    with pytest.raises(authority.Forbidden, match="not on the list"):
        w.site.ask(w.ca, "bank.test")
    assert len(w.ca.log) == 1


def test_a_request_must_be_signed_with_the_new_key(w):
    other = Site()
    signature = other.key.sign(authority.request_message("shop.test", w.site.info))
    with pytest.raises(authority.Forbidden, match="signed"):
        w.ca.request("shop.test", w.site.info, signature)
    with pytest.raises(authority.Forbidden, match="signed"):
        w.ca.request("shop.test", b"not a key", signature)


def test_the_log_survives_a_restart(tmp_path):
    path = tmp_path / "log.txt"
    first = authority.Authority(["shop.test"], path=path)
    for _ in range(5):
        first.add(["shop.test"], Site().info)
    first.log._file.close()
    assert len(path.read_text().splitlines()) == 5  # one line for each entry
    second = authority.IssuanceLog(path)
    assert second.entries == first.log.entries and second.tree.root() == first.log.tree.root()


def test_an_entry_larger_than_the_draft_allows_is_refused(w):
    with pytest.raises(ValueError, match="65,535"):
        w.ca.log.append(bytes(65536))


# ---- checkpoints and both kinds of certificate ----

def test_every_entry_gets_both_forms_and_the_client_accepts_them():
    """Checkpoints and landmarks at uneven sizes, so that every shape of subtree turns up."""
    w, total = World(), 0
    for step in (1, 2, 5, 8, 13, 1, 30, 4):
        w.fill(step, total)
        total += step
        assert w.ca.checkpoint()
        if step != 8:  # one checkpoint without a landmark: the next landmark covers both
            w.ca.add_landmark()
    empty = client.Client(w.trust())
    w.client.update(w.ca.bundle(), NOW)
    for i in range(total):
        name = f"site-{i % 100}.test"
        large, (number, small) = w.ca.standalone(i), w.ca.landmark_relative(i)
        assert empty.verify(large, name, NOW).form == "standalone"
        assert w.client.verify(small, name, NOW).form == "landmark"
        assert w.client.verify(small, name, NOW).serial == 1 << 48 | i
        assert len(small) < len(large) - 3 * 2420 + 64  # three signatures fewer, but up to two hashes more
        with pytest.raises(client.Refused, match="hasn't signed"):
            empty.verify(small, name, NOW)  # a client without landmarks can't use the small form


def test_a_checkpoint_is_not_published_until_both_cosigners_have_signed(w):
    w.fill(3)
    w.ca.cosigners.append(lambda request: (_ for _ in ()).throw(ConnectionError("down")))
    assert w.ca.checkpoint() is None and w.ca.standalone(0) is None
    w.ca.cosigners.pop()
    w.fill(2)
    assert w.ca.checkpoint().size == 5  # the next one covers everything since the last that was published
    assert w.ca.standalone(0) and w.ca.checkpoint() is None  # nothing new: no second checkpoint


def test_landmarks_follow_section_6_4(w):
    assert w.ca.landmarks == [(0, 0, 0)]
    assert w.ca.add_landmark() is None  # nothing in the log yet
    w.fill(5)
    w.ca.checkpoint()
    assert w.ca.add_landmark() == (1, 5, NOW + 7 * DAY)
    assert w.ca.add_landmark() is None  # the tree hasn't grown
    index = w.fill(1)
    assert w.ca.landmark_relative(index) is None  # it must wait for a landmark
    w.ca.checkpoint()
    w.now += HOUR
    assert w.ca.add_landmark() == (2, 6, NOW + HOUR + 7 * DAY)
    assert w.ca.landmark_relative(index)[0] == 2


def test_an_hourly_landmark_and_a_week_of_life_give_at_most_169_landmarks():
    """Section 6.4.2 gives the numbers: 169 landmarks, 338 subtrees and 10,816 bytes of hashes."""
    w = World()
    for hour in range(200):
        w.now = NOW + hour * HOUR
        w.fill(3, hour * 3)
        w.ca.checkpoint()
        w.ca.add_landmark()
    w.client.update(w.ca.bundle(), w.now)
    active = [m for m in w.ca.landmarks if m[2] > w.now]
    assert len(active) == 168 and len(active) <= 169
    assert len(w.client.subtrees) <= 338 and len(w.client.subtrees) * 32 <= 10_816


def test_a_client_uses_a_landmark_until_it_expires(w):
    w.fill(4)
    w.publish()
    assert w.client.offer(NOW) == "32473.10.2.1.1"  # the landmark group of Section 8.2.1
    assert w.client.offer(NOW + 8 * DAY) == CA_ID  # after a week: only the large form


def test_unreadable_landmark_updates_are_refused(w):
    w.fill(6)
    w.ca.checkpoint()
    w.ca.add_landmark()
    good = w.ca.bundle()
    for change in ({"log": 2}, {"size": "6"}, {"root": None}, {"proofs": []}, {"landmarks": [[0, 0, 0], [2, 6, NOW + DAY]]},
                   {"landmarks": [[0, 0, 0], [1, 9, NOW + DAY]]}, {"signatures": []}, {"signatures": good["signatures"][:2]}):
        with pytest.raises(client.Refused):
            w.client.update({**good, **change}, NOW)
        assert w.client.landmark is None and not w.client.subtrees
    assert w.client.update(good, NOW) == 1


# ---- the co-signers ----

def test_a_cosigner_remembers_after_a_restart(tmp_path):
    w = World()
    path = str(tmp_path / "seen.json")
    signer = cosign.Signer(COSIGNER_A)
    w.ca.cosigners = [cosigner.Cosigner(signer, w.signer.public, path=path, clock=lambda: NOW)]
    w.fill(6)
    assert w.ca.checkpoint()
    again = cosigner.Cosigner(signer, w.signer.public, path=path, clock=lambda: NOW)
    assert again.seen == {1: (6, w.ca.log.tree.root())}
    other = authority.Authority(w.names, [again], clock=lambda: NOW, signer=w.signer)
    for i in range(6):
        other.add(["shop.test"], w.site.info)
    assert other.checkpoint() is None and "doesn't contain" in other.refusals[0][1]


def test_a_cosigner_follows_an_honest_log_of_any_shape():
    w, total = World(), 0
    for step in range(1, 25):
        w.fill(step, total)
        total += step
        assert w.ca.checkpoint().size == total
    assert w.a.seen == w.b.seen == {1: (total, w.ca.log.tree.root())} and not w.ca.refusals


def test_a_broken_request_is_refused_and_changes_nothing(w):
    w.fill(3)
    w.publish(landmark=False)
    before = dict(w.a.seen)
    for request in ({"log": 1, "size": 9}, {"log": 1, "size": "x", "root": b"", "signature": b"", "time": 0}, {}):
        with pytest.raises(client.Refused):
            w.a(request)
    assert w.a.seen == before


# ---- the monitor ----

@pytest.fixture
def watch(w):
    keys = {CA_ID: w.signer.public, COSIGNER_A: w.a.signer.public, COSIGNER_B: w.b.signer.public}
    return monitor.Monitor({n: None for n in w.names}, keys)


def test_a_quiet_log_gives_no_alert(w, watch):
    w.fill(20)
    c = w.ca.checkpoint()
    watch.read(w.ca.log.entries)
    assert all(watch.compare(i, c.size, c.root, t, s) for i, t, s in c.signatures)
    assert watch.alerts == []


def test_the_monitor_reports_a_name_that_should_not_be_there(w, watch):
    w.fill(5)
    index = w.ca.add(["bank.test"], Site().info)  # past the allow list: a mistake, or worse
    assert w.ca.checkpoint()  # the co-signers sign, because the log only grew
    watch.read(w.ca.log.entries)
    assert [(a.kind, a.text, a.index) for a in watch.alerts] == [("unexpected name", "bank.test", index)]


def test_the_monitor_reports_an_expected_name_with_a_strange_key(w):
    from hashlib import sha256
    watch = monitor.Monitor({"shop.test": sha256(w.site.info).digest()}, {})
    w.ca.add(["shop.test"], w.site.info)
    w.ca.add(["shop.test"], Site().info)
    watch.read(w.ca.log.entries)
    assert [(a.kind, a.index) for a in watch.alerts] == [("unexpected key", 1)]


def test_the_monitor_reports_entries_it_cannot_read(w, watch):
    from mtc.cert import NULL_ENTRY
    watch.read([NULL_ENTRY, b"\0\0\0\7something new", b""])
    assert [(a.kind, a.index) for a in watch.alerts] == [("unreadable entry", 1), ("unreadable entry", 2)]


def test_the_monitor_sees_that_the_log_is_not_what_was_signed(w, watch):
    w.fill(6)
    c = w.ca.checkpoint()
    entries = list(w.ca.log.entries)
    entries[2] = entries[3]  # the authority serves another history than the one it had signed
    watch.read(entries)
    assert not watch.compare(COSIGNER_A, c.size, c.root, *c.signatures[1][1:])
    assert [a.kind for a in watch.alerts] == ["log and checkpoint differ"]


def test_the_monitor_sees_two_trees_of_one_size(w, watch):
    from tests.attacks import second_history
    w.fill(6)
    fake = second_history(w, changed=2, size=6)
    w.ca.cosigners, fake.cosigners = [w.a], [w.b]
    one, two = w.ca.checkpoint(), fake.checkpoint()
    watch.read(w.ca.log.entries)
    assert watch.compare(COSIGNER_A, 6, one.root, *one.signatures[1][1:])
    assert not watch.compare(COSIGNER_B, 6, two.root, *two.signatures[1][1:])
    assert {a.kind for a in watch.alerts} == {"two trees of one size", "log and checkpoint differ"}


def test_a_signature_the_monitor_cannot_verify_is_reported(w, watch):
    assert not watch.compare(COSIGNER_A, 6, merkle.EMPTY, NOW, bytes(2420))
    assert [a.kind for a in watch.alerts] == ["bad signature"]
