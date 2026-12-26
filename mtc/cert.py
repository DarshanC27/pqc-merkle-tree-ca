"""Log entries, and the X.509 certificates made from them (Sections 5.2.1 and 6.2). The authority's side."""
from hashlib import sha256

from .der import BITS, BOOL, OCTETS, REL_OID, SEQ, SET, Reader, anchor, integer, oid, seq, tlv, when

MTC_PROOF = seq(oid("1.3.6.1.5.5.7.6.67"))  # id-alg-mtcProof, without parameters
ML_DSA_44 = seq(oid("2.16.840.1.101.3.4.3.17"))
KEY_USAGE, EXT_KEY_USAGE, SUBJECT_ALT_NAME = oid("2.5.29.15"), oid("2.5.29.37"), oid("2.5.29.17")
NULL_ENTRY = b"\0\0" + b"\0\0"  # no log entry extensions, type null_entry
TBS_CERT_ENTRY = b"\0\1"


def issuer_name(ca_id):
    """The CA ID as a distinguished name (section 4.1 of the trust anchor IDs draft)."""
    return seq(tlv(SET, seq(oid("1.3.6.1.5.5.7.25.3"), tlv(REL_OID, anchor(ca_id)))))


def spki(raw_public_key):
    """An ML-DSA-44 key as a SubjectPublicKeyInfo (RFC 9881)."""
    return seq(ML_DSA_44, tlv(BITS, b"\0", raw_public_key))


def extension(kind, value, critical=False):
    return seq(kind, tlv(BOOL, b"\xff") if critical else b"", tlv(OCTETS, value))


def extensions(names, extra=()):
    """The names go in the subject alternative name, which is critical because the subject field is empty."""
    return tlv(0xA3, seq(
        extension(KEY_USAGE, tlv(BITS, b"\x07\x80"), critical=True),  # digitalSignature
        extension(EXT_KEY_USAGE, seq(oid("1.3.6.1.5.5.7.3.1"))),  # serverAuth
        extension(SUBJECT_ALT_NAME, seq(*(tlv(0x82, n.encode("ascii")) for n in names)), critical=True),
        *extra))


def log_entry(names, public_info, not_before, not_after, ca_id, extra=()):
    """An MTCLogEntry of type tbs_cert_entry. It holds the hash of the public key, and no signature."""
    algorithm = Reader(Reader(public_info).body(SEQ)).whole(SEQ)
    return (b"\0\0" + TBS_CERT_ENTRY  # no log entry extensions, then the type
            + tlv(0xA0, integer(2)) + issuer_name(ca_id) + seq(when(not_before), when(not_after)) + seq()
            + algorithm + tlv(OCTETS, sha256(public_info).digest()) + extensions(names, extra))


def certificate(entry, public_info, log_number, index, mtc_proof):
    """The certificate that says exactly what this log entry says. Its serial number is the entry's place in the log."""
    if entry[:4] != b"\0\0" + TBS_CERT_ENTRY:
        raise ValueError("this entry doesn't describe a certificate")
    e = Reader(entry[4:])
    version, issuer, validity, subject = e.whole(0xA0), e.whole(SEQ), e.whole(SEQ), e.whole(SEQ)
    e.whole(SEQ)  # the key's algorithm, which is also inside public_info
    if e.body(OCTETS) != sha256(public_info).digest():
        raise ValueError("this is not the key in the log entry")
    tbs = seq(version, integer(log_number << 48 | index), MTC_PROOF, issuer, validity, subject, public_info, e.rest())
    return seq(tbs, MTC_PROOF, tlv(BITS, b"\0", mtc_proof))
