"""The whole system in one process, for tests and experiments: an authority, two co-signers and a client."""
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey

import mtc
import mtc.authority
import mtc.client
import mtc.cosigner
import mtc.monitor

NOW = 1_800_000_000  # a fixed clock: 15 January 2027
HOUR, DAY = 3600, 86400


class Site:
    """A web server's key pair."""

    def __init__(self, m=mtc):
        self.m, self.key = m, MLDSA44PrivateKey.generate()
        self.info = m.cert.spki(self.key.public_key().public_bytes_raw())

    def ask(self, authority, name):
        return authority.request(name, self.info, self.key.sign(self.m.authority.request_message(name, self.info)))

    def prove(self, transcript):
        return self.key.sign(self.m.client.handshake_message(transcript))


class World:
    def __init__(self, m=mtc, logs=(1,), lifetime=7 * DAY):
        """m: the package under test. It is the real one, or a copy with one check deleted."""
        self.m, self.now, self.site = m, NOW, Site(m)
        clock = lambda: self.now
        self.signer = m.cosign.Signer(m.CA_ID)
        self.a = m.cosigner.Cosigner(m.cosign.Signer(m.COSIGNER_A), self.signer.public, logs, clock=clock)
        self.b = m.cosigner.Cosigner(m.cosign.Signer(m.COSIGNER_B), self.signer.public, logs, clock=clock)
        self.names = [f"site-{i}.test" for i in range(100)] + ["shop.test"]
        self.ca = m.authority.Authority(self.names, [self.a, self.b], clock=clock, signer=self.signer, lifetime=lifetime)
        self.client = m.client.Client(self.trust())

    def trust(self, **changes):
        return self.m.client.Trust(self.m.CA_ID, self.signer.public,
                                   {self.m.COSIGNER_A: self.a.signer.public, self.m.COSIGNER_B: self.b.signer.public}, **changes)

    def fill(self, n, first=0):
        """n more certificates, for site-0.test, site-1.test and so on. Returns the index of the last one."""
        for i in range(first, first + n):
            last = self.site.ask(self.ca, f"site-{i % 100}.test")
        return last

    def publish(self, landmark=True):
        """A checkpoint, then a landmark, then an update of the client."""
        assert self.ca.checkpoint(), self.ca.refusals
        if landmark:
            self.ca.add_landmark()
            self.client.update(self.ca.bundle(), self.now)
