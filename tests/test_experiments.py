"""Stage 6: the numbers in the report rest on these calculations."""
import pytest

from experiments import simulate, sizes
from mtc import CA_ID, COSIGNER_A, COSIGNER_B, cosign


def test_an_ordinary_connection_carries_14724_bytes_of_signatures_and_keys():
    found = sizes.ordinary_parts()
    assert [n for _, n in found["parts"]] == [2420, 1312, 2420, 2420, 2420, 1312, 2420]
    assert found["sum"] == 5 * 2420 + 2 * 1312 == 14_724


@pytest.fixture(scope="module")
def million():
    n = 1 << 20
    tree, template, info, key, _, _ = sizes.big_tree(n)
    return sizes.measure(tree, template, info, key, n, 40, [cosign.Signer(i) for i in (CA_ID, COSIGNER_A, COSIGNER_B)])


def test_a_landmark_certificate_in_a_tree_of_a_million_carries_4372_bytes(million):
    """The handshake signature, the server's key and 20 hashes, from a real certificate in a real tree of 1,048,576."""
    assert dict(million["whole"]["small"]["parts"]) == {"handshake signature": 2420, "the server's key": 1312, "inclusion proof": 640}
    assert million["whole"]["small"]["sum"] == 4372


def test_the_drafts_two_subtrees_save_one_hash_when_a_landmark_starts_at_zero(million):
    assert million["draft"]["small"]["sum"] == 4340
    assert sizes.landmark_shapes(1 << 20, 200)["longest_proof_bytes"] == {"640": 200}  # but not when it starts anywhere else


def test_the_large_form_adds_three_signatures(million):
    assert million["whole"]["large"]["sum"] == 4372 + 3 * 2420


def test_calculated_sizes_agree_with_measured_ones(million):
    again = sizes.calculated(1 << 20, million)
    for shape in ("whole", "draft"):
        assert again[shape]["proof_max"] == million[shape]["proof_max"] and again[shape]["small"]["sum"] == million[shape]["small"]["sum"]


def test_when_the_small_form_works():
    """Hours, with a landmark every 24. A certificate from hour 30 is in the landmark of hour 48."""
    assert not simulate.usable(now=60, issued=30, updated=47, step=24)
    assert simulate.usable(now=60, issued=30, updated=48, step=24)
    assert not simulate.usable(now=60 + 168, issued=30, updated=200, step=24)  # the certificate has expired
    assert not simulate.usable(now=29, issued=30, updated=29, step=24)


def test_the_simulation_repeats_and_agrees_with_the_calculation():
    first = simulate.main(quick=True)
    assert first == simulate.main(quick=True)
    assert first != simulate.main(quick=True, seed=1)
    for row in first["rows"]:
        if row["calculated"]:
            assert abs(row["share"] - row["calculated"]) < 0.02, row  # four standard errors for 10,000 visits
