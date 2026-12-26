"""The bytes: DER, log entries, certificates and the message that co-signers sign."""
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from mtc import CA_ID, COSIGNER_A, DRAFT, cert, client, cosign, der, log_id, proof
from tests.attacks import flip
from tests.world import DAY, NOW, World


def test_the_code_names_its_draft():
    assert DRAFT == "draft-ietf-plants-merkle-tree-certs-09"


def test_trust_anchor_ids_match_the_examples_in_their_draft():
    """Sections 4 and 4.1 of draft-ietf-tls-trust-anchor-ids-08."""
    assert der.anchor("32473.1") == bytes.fromhex("81fd5901")
    assert der.anchor_text(bytes.fromhex("81fd5901")) == "32473.1"
    name = der.Reader(der.Reader(der.Reader(cert.issuer_name("32473.1")).body(der.SEQ)).body(der.SET)).body(der.SEQ)
    assert name == der.oid("1.3.6.1.5.5.7.25.3") + bytes.fromhex("0d0481fd5901")


@pytest.mark.parametrize("raw", ["", "80", "8001", "81fd", "81fd5980"])
def test_badly_encoded_trust_anchor_ids_are_refused(raw):
    with pytest.raises(der.DerError):
        der.anchor_text(bytes.fromhex(raw))


def test_the_signed_message_is_laid_out_as_in_section_5_3_1():
    got = cosign.message("32473.21", "32473.10.0.1", 4, 6, bytes(range(32)))
    want = (b"subtree/v1\n\0" + b"\x18oid/1.3.6.1.4.1.32473.21" + bytes(8) + b"\x1coid/1.3.6.1.4.1.32473.10.0.1"
            + bytes.fromhex("0000000000000004" "0000000000000006") + bytes(range(32)))
    assert got == want
    assert cosign.message("32473.21", "32473.10.0.1", 0, 6, bytes(32), NOW)[37:45] == NOW.to_bytes(8, "big")
    with pytest.raises(ValueError):
        cosign.message("32473.21", "32473.10.0.1", 4, 6, bytes(32), NOW)  # only a whole tree can carry a time


def test_a_signature_counts_only_for_its_own_signer_log_place_and_time():
    s = cosign.Signer(COSIGNER_A)
    args = [COSIGNER_A, log_id(1), 0, 8, bytes(32)]
    signature = s.sign(*args[1:], NOW)
    assert cosign.verify(s.public, *args, signature, NOW)
    for i, other in enumerate([CA_ID, log_id(2), 8, 16, bytes([1]) * 32]):
        changed = args[:i] + [other] + args[i + 1:]
        assert not cosign.verify(s.public, *changed, signature, 0 if i == 2 else NOW)
    assert not cosign.verify(s.public, *args, signature, NOW + 1)


def test_the_log_entry_follows_section_5_2_1(w):
    e = cert.log_entry(["shop.test"], w.site.info, NOW - 60, NOW + DAY, CA_ID)
    assert e[:4] == bytes.fromhex("00000001")  # no extensions, tbs_cert_entry
    r = der.Reader(e[4:])
    assert r.whole(0xA0) == bytes.fromhex("a003020102")  # X.509 version 3
    assert r.whole(der.SEQ) == cert.issuer_name(CA_ID)
    assert client.read_dates(r.whole(der.SEQ)) == (NOW - 60, NOW + DAY)
    assert r.whole(der.SEQ) == b"\x30\x00"  # an empty subject: the name is in the extension
    assert r.whole(der.SEQ) == cert.ML_DSA_44
    assert len(r.body(der.OCTETS)) == 32
    assert client.read_extensions(r.rest()) == (("shop.test",), ())
    assert w.site.info not in e and len(e) < 250  # the key's hash, not the key


def test_our_public_key_encoding_is_the_library_one(w):
    assert w.site.info == w.site.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


@pytest.fixture
def both():
    w = World()
    w.fill(9)
    w.publish()
    return w, w.ca.standalone(4), w.ca.landmark_relative(4)[1]


def test_both_forms_say_the_same(both):
    """Section 6.1: two proofs for one log entry. Everything but the proof is identical."""
    w, large, small = both
    a, b = client.read_certificate(large), client.read_certificate(small)
    assert (a.serial, a.issuer, a.validity, a.public_info, a.rest) == (b.serial, b.issuer, b.validity, b.public_info, b.rest)
    assert a.serial == 1 << 48 | 4
    assert not proof.decode(b.signature).cosignatures and len(proof.decode(a.signature).cosignatures) == 3


def test_other_software_can_read_the_certificates(both, tmp_path):
    for i, data in enumerate(both[1:]):
        x = x509.load_der_x509_certificate(data)
        assert x.serial_number == 1 << 48 | 4
        assert x.signature_algorithm_oid.dotted_string == "1.3.6.1.5.5.7.6.67"
        assert x.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) == ["site-4.test"]
        path = tmp_path / f"{i}.der"
        path.write_bytes(data)
        text = subprocess.run(["openssl", "x509", "-inform", "DER", "-in", path, "-noout", "-text"], capture_output=True, text=True)
        assert text.returncode == 0, text.stderr
        assert "DNS:site-4.test" in text.stdout and "1.3.6.1.5.5.7.6.67" in text.stdout


def test_the_proof_format_reads_back(w):
    data = proof.encode(4, 6, [bytes(32), b"\1" * 32], {"32473.22": b"bb", "32473.10": b"aa", "32473.100000": b"c"}, b"\0\1\0\2hi")
    p = proof.decode(data)
    assert (p.start, p.end, p.extensions, len(p.inclusion_proof)) == (4, 6, b"\0\1\0\2hi", 64)
    assert [i for i, _ in p.cosignatures] == ["32473.10", "32473.22", "32473.100000"]  # shorter IDs first
    assert len(proof.encode(0, 1, [])) == 19  # what the format costs before any hash or signature
    for cut in range(len(data)):
        with pytest.raises(ValueError):
            proof.decode(data[:cut])


def test_co_signers_in_the_wrong_order_are_refused():
    good = proof.encode(0, 1, [], {"32473.21": b"a", "32473.22": b"b"})
    one, two = good[19:19 + 8], good[19 + 8:]
    assert proof.decode(good[:19] + one + two)
    with pytest.raises(proof.FormatError):
        proof.decode(good[:19] + two + one)


@pytest.mark.parametrize("bad, why", [
    ("3081030201", "a long length where a short one fits"), ("30800201010000", "no length"), ("300402020001", "a padded number"),
    ("3003020101ff", "bytes after the end"), ("30050201", "too short"), ("310302010130", "another tag")])
def test_only_the_shortest_der_is_read(bad, why):
    def read():
        outer = der.Reader(bytes.fromhex(bad))
        inner = der.Reader(outer.body(der.SEQ))
        inner.integer()
        inner.end()
        outer.end()
    with pytest.raises(der.DerError):
        read()


def test_times():
    for t in (NOW, 2524607999, 2524608000, 4102444800):  # up to 2049 in the short form, from 2050 in the long one
        assert der.Reader(der.when(t)).time() == t
    assert der.when(2524607999)[0] == der.UTC and der.when(2524608000)[0] == der.GENERALIZED
    for bad in (b"270230120000Z", b"27011512000Z", b"270115120000+", b"2701151200\xc2\xb2Z"):
        with pytest.raises(der.DerError):
            der.Reader(der.tlv(der.UTC, bad)).time()


@pytest.mark.parametrize("form", ["large", "small"])
def test_changing_any_byte_of_a_certificate_makes_the_client_refuse(both, form):
    w, large, small = both
    data = large if form == "large" else small
    if form == "large":
        w.client.subtrees.clear()  # a client without landmarks: the co-signatures decide
    assert w.client.verify(data, "site-4.test", NOW).form == ("standalone" if form == "large" else "landmark")
    for at in range(len(data)):
        with pytest.raises(client.Refused):
            w.client.verify(flip(data, at, 1 << at % 8), "site-4.test", NOW)
