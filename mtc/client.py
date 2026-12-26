"""The relying party: what a browser would do with these certificates (Section 7).

Every line that ends in "# check: name" is one check. tests/test_checks.py deletes them one at a time and shows which
attack then gets through.
"""
from dataclasses import dataclass, field
from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey

from . import cosign, log_id, merkle, proof
from .cert import EXT_KEY_USAGE, KEY_USAGE, ML_DSA_44, MTC_PROOF, SUBJECT_ALT_NAME, TBS_CERT_ENTRY, issuer_name
from .der import BITS, BOOL, OCTETS, OID, SEQ, DerError, Reader

INDEX_BITS = 48
MAX_LANDMARKS = 169  # Section 6.4.2: a 7-day lifetime with hourly landmarks


class Refused(Exception):
    """The certificate, or the landmark update, is not accepted. The text says why."""


@dataclass(frozen=True)
class Certificate:
    version: bytes
    serial: int
    algorithm: bytes
    issuer: bytes
    validity: bytes
    subject: bytes
    public_info: bytes
    rest: bytes  # everything after the public key: the extensions
    outer_algorithm: bytes
    signature: bytes
    not_before: int
    not_after: int
    names: tuple
    unknown_critical: tuple


def read_dates(validity):
    dates = Reader(Reader(validity).body(SEQ))
    not_before, not_after = dates.time(), dates.time()
    dates.end()
    return not_before, not_after


def read_extensions(rest):
    """The DNS names, and the critical extensions that this client doesn't know."""
    names, unknown, seen = (), [], set()
    wrapper = Reader(rest)
    found = Reader(Reader(wrapper.body(0xA3)).body(SEQ))
    wrapper.end()
    while found.peek() is not None:
        ext = Reader(found.body(SEQ))
        kind = ext.whole(OID)
        critical = ext.peek() == BOOL
        if critical and ext.body(BOOL) != b"\xff" or kind in seen:
            raise DerError("a badly encoded extension")
        seen.add(kind)
        value = ext.body(OCTETS)
        ext.end()
        if kind == SUBJECT_ALT_NAME:
            general, listed = Reader(Reader(value).body(SEQ)), []
            while general.peek() is not None:
                listed.append(general.body(0x82).decode("ascii"))
            names = tuple(listed)
        elif critical and kind not in (KEY_USAGE, EXT_KEY_USAGE):
            unknown.append(kind)
    return names, tuple(unknown)


def read_certificate(der):
    """Strict DER, so that one certificate has only one encoding (Section 12.6)."""
    outer = Reader(der)
    cert = Reader(outer.body(SEQ))
    if outer.peek() is not None: raise DerError("extra bytes after the certificate")  # check: nothing-after-certificate
    tbs, outer_algorithm, bits = Reader(cert.body(SEQ)), cert.whole(SEQ), cert.body(BITS)
    cert.end()
    if bits[:1] != b"\0":
        raise DerError("the signature isn't a whole number of bytes")
    version, serial, algorithm, issuer, validity, subject, public_info = (
        tbs.whole(0xA0), tbs.integer(), tbs.whole(SEQ), tbs.whole(SEQ), tbs.whole(SEQ), tbs.whole(SEQ), tbs.whole(SEQ))
    rest = tbs.rest()
    return Certificate(version, serial, algorithm, issuer, validity, subject, public_info, rest, outer_algorithm, bits[1:],
                       *read_dates(validity), *read_extensions(rest))


def entry_hash(cert, extensions):
    """Section 7.2, steps 7 to 9: rebuild the log entry from the certificate, and hash it as a leaf of the tree."""
    algorithm = Reader(Reader(cert.public_info).body(SEQ)).whole(SEQ)
    return merkle.leaf_hash(proof.vector(extensions, 2) + TBS_CERT_ENTRY + cert.version + cert.issuer + cert.validity + cert.subject
                            + algorithm + b"\x04\x20" + sha256(cert.public_info).digest() + cert.rest)


def public_key(public_info):
    """The ML-DSA-44 key inside a SubjectPublicKeyInfo."""
    outer = Reader(public_info)
    info = Reader(outer.body(SEQ))
    outer.end()
    if info.whole(SEQ) != ML_DSA_44:
        raise Refused("the key isn't ML-DSA-44")
    bits = info.body(BITS)
    info.end()
    return MLDSA44PublicKey.from_public_bytes(bits[1:])


@dataclass
class Trust:
    """What a client is given in advance, as a browser gets it from its maker (Section 7.1)."""
    ca_id: str
    ca_key: bytes
    cosigners: dict  # {co-signer ID: public key}
    quorum: int = 2  # how many co-signers must have signed, besides the authority
    log_number: int = 1  # the only log that this client accepts
    revoked: list = field(default_factory=list)  # [(first serial number, one past the last)]


@dataclass(frozen=True)
class Accepted:
    form: str  # "landmark" or "standalone"
    names: tuple
    public_info: bytes
    serial: int


class Client:
    def __init__(self, trust):
        self.trust = trust
        self.subtrees = {}  # {(log number, start, end): (hash, expiry time)}: the trusted subtrees of Section 7.4
        self.landmark = None  # the number of the newest landmark that this client holds
        self._keys = {i: MLDSA44PublicKey.from_public_bytes(k) for i, k in {trust.ca_id: trust.ca_key, **trust.cosigners}.items()}

    # ---- certificates ----

    def verify(self, der, name, now):
        """Section 7.2, plus the dates, the name and critical extensions, which every X.509 client must also check."""
        try:
            return self._verify(der, name, now)
        except ValueError as problem:  # DerError, FormatError and ProofError are all kinds of ValueError
            raise Refused(str(problem)) from None

    def _verify(self, der, name, now):
        cert = read_certificate(der)
        if cert.algorithm != MTC_PROOF: raise Refused("the certificate names a different signature algorithm")  # check: inner-algorithm
        if cert.outer_algorithm != MTC_PROOF: raise Refused("the outer signature algorithm is different")  # check: outer-algorithm
        mtc = proof.decode(cert.signature)
        if not 0 <= cert.serial < 1 << 64:
            raise Refused("the serial number is out of range")
        if any(first <= cert.serial < stop for first, stop in self.trust.revoked): raise Refused("this serial number was revoked")  # check: not-revoked
        index, log_number = cert.serial & (1 << INDEX_BITS) - 1, cert.serial >> INDEX_BITS
        if log_number != self.trust.log_number: raise Refused("a log that this client doesn't accept")  # check: known-log
        if cert.issuer != issuer_name(self.trust.ca_id): raise Refused("another authority is named as the issuer")  # check: issuer

        computed = merkle.evaluate_inclusion(mtc.inclusion_proof, index, mtc.start, mtc.end, entry_hash(cert, mtc.extensions))
        trusted, expires = self.subtrees.get((log_number, mtc.start, mtc.end), (None, 0))
        if expires <= now: trusted = None  # check: landmark-not-expired
        if trusted:
            if computed != trusted: raise Refused("the proof doesn't lead to the landmark's hash")  # check: proof-reaches-landmark
        else:
            self._enough_signatures(mtc.cosignatures, log_number, mtc.start, mtc.end, computed)

        if not cert.not_before <= now <= cert.not_after: raise Refused("outside the certificate's dates")  # check: dates
        if name not in cert.names: raise Refused(f"the certificate isn't for {name}")  # check: name
        if cert.unknown_critical: raise Refused("a critical extension that this client doesn't know")  # check: critical-extensions
        return Accepted("landmark" if trusted else "standalone", cert.names, cert.public_info, cert.serial)

    def _enough_signatures(self, signatures, log_number, start, end, subtree_hash, times=None):
        """Section 7.3: the authority itself, and enough independent co-signers. Unknown co-signers are ignored."""
        by_authority, others = False, 0
        for i, (cosigner, signature) in enumerate(signatures):
            if cosigner not in self._keys:
                continue
            signed = cosign.message(cosigner, log_id(log_number, self.trust.ca_id), start, end, subtree_hash, times[i] if times else 0)
            if not cosign.check(self._keys[cosigner], signature, signed): continue  # check: signature-is-valid
            if cosigner == self.trust.ca_id:
                by_authority = True
            else:
                others += 1
        if not by_authority: raise Refused("the authority hasn't signed this tree")  # check: authority-signed
        if others < self.trust.quorum: raise Refused(f"{others} of {self.trust.quorum} co-signatures")  # check: enough-cosigners

    # ---- the handshake ----

    def verify_handshake(self, accepted, transcript, signature):
        """The server must hold the private key now. A proof about the tree can't show that."""
        if not cosign.check(public_key(accepted.public_info), signature, handshake_message(transcript)): raise Refused("the server doesn't hold the certificate's key")  # check: server-holds-key

    # ---- landmarks ----

    def offer(self, now):
        """Section 8.2.1: what this client can use, as one trust anchor ID. A landmark group also covers the standalone
        form. The bare CA ID covers only that."""
        fresh = any(expires > now for _, expires in self.subtrees.values())
        return f"{self.trust.ca_id}.2.{self.trust.log_number}.{self.landmark}" if fresh else self.trust.ca_id

    def update(self, bundle, now):
        """Section 7.4: check landmark subtrees, then trust them. Whoever delivers them doesn't have to be trusted.

        bundle: {"log": number, "size": …, "root": …, "signatures": [[co-signer, time, signature]], "landmarks": [[number,
        tree size, expiry]], "proofs": [[start, end, hash, consistency proof]]}. The first landmark in the list only tells
        where the next one starts.
        """
        try:
            return self._update(bundle, now)
        except (ValueError, KeyError, TypeError) as problem:
            raise Refused(f"an unreadable update: {problem!r}") from None

    def _update(self, bundle, now):
        size, root, signed = bundle["size"], bundle["root"], bundle["signatures"]
        if bundle["log"] != self.trust.log_number:
            raise Refused("landmarks of another log")
        if len({i for i, _, _ in signed}) != len(signed): raise Refused("a co-signer is listed twice")  # check: landmark-cosigner-once
        self._enough_signatures([(i, s) for i, _, s in signed], self.trust.log_number, 0, size, root, [t for _, t, _ in signed])  # check: landmark-cosigned
        proofs = {(start, end): (hash_, path) for start, end, hash_, path in bundle["proofs"]}
        found, newest, marks = {}, None, bundle["landmarks"]
        for (n0, size0, expiry0), (n1, size1, expiry1) in zip(marks, marks[1:]):
            if n1 != n0 + 1 or size1 <= size0 or expiry1 < expiry0:
                raise Refused("the landmarks aren't in order")
            if expiry1 <= now or len(found) >= 2 * MAX_LANDMARKS:
                continue
            for start, end in merkle.cover(size0, size1):
                if start == end:
                    continue
                hash_, path = proofs[start, end]
                if not merkle.verify_consistency(path, start, end, size, hash_, root): raise Refused("a landmark isn't part of the co-signed tree")  # check: landmark-in-cosigned-tree
                found[self.trust.log_number, start, end] = (hash_, expiry1)
            newest = n1
        self.subtrees, self.landmark = found, newest
        return newest


def handshake_message(transcript):
    """The same shape as the CertificateVerify of TLS 1.3 (RFC 9846), with a label of its own."""
    return b" " * 64 + b"merkle tree ca lab, server CertificateVerify\0" + sha256(transcript).digest()
