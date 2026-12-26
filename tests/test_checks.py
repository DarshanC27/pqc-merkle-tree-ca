"""Stage 5: the client and the co-signers refuse every attack, and each check is there for a reason."""
import functools

import pytest

import mtc
from tests import attacks, mutants
from tests.world import NOW, World

CHECKS = mutants.checks()
weakened = functools.lru_cache(None)(mutants.without)


@pytest.mark.parametrize("name", attacks.ATTACKS)
def test_every_attack_is_refused(name):
    refused, what = attacks.run(name, mtc)
    assert refused, what


@pytest.mark.parametrize("check", CHECKS)
def test_without_this_check_an_attack_gets_through(check):
    """Delete one check, and at least one attack that names this check must succeed."""
    matching = [n for n, a in attacks.ATTACKS.items() if a["check"] == check]
    assert matching, f"no attack is aimed at {check}"
    for name in matching:
        refused, what = attacks.run(name, weakened(check))
        assert not refused, f"{name} was still refused: {what}"


def test_the_six_kinds_of_cheating_in_the_plan_are_all_tried():
    kinds = {a["kind"] for a in attacks.ATTACKS.values()}
    assert {"altered proof", "wrong root", "old landmark", "rewritten history", "two trees of one size", "too few co-signatures"} <= kinds
    assert any(a["victim"] == "co-signer" for a in attacks.ATTACKS.values())


def test_careless_cosigners_let_a_rewritten_history_reach_an_honest_client():
    """The client can't see the log's past. It depends on the co-signers' consistency check, and this shows how much."""
    def try_it(m):
        w = World(m)
        w.fill(6)
        w.publish(landmark=False)
        fake = attacks.second_history(w, changed=2, size=9)
        fake.cosigners = [w.a, w.b]
        fake.checkpoint()
        honest = mtc.client.Client(mtc.client.Trust(mtc.CA_ID, w.signer.public, {m.COSIGNER_A: w.a.signer.public, m.COSIGNER_B: w.b.signer.public}))
        # Entry 2 is older than this checkpoint, so its new certificate must come from the entries after it.
        der = fake.standalone(6)
        return der and honest.verify(der, "shop.test", NOW).form

    assert try_it(mtc) is None  # both co-signers refused, so there is no certificate at all
    assert try_it(weakened("cosigner-history-unchanged")) == "standalone"
