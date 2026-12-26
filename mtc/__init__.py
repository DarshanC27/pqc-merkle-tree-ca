"""A small certificate authority built on Merkle Tree Certificates. For learning only: every name ends in .test."""

DRAFT = "draft-ietf-plants-merkle-tree-certs-09"  # 2 December 2026. "Section" in this code means a section of this draft.
ANCHOR_DRAFT = "draft-ietf-tls-trust-anchor-ids-08"  # how the draft writes the names of authorities and co-signers

# Trust anchor IDs (Section 5.1). 32473 is the enterprise number that RFC 5612 sets aside for examples.
CA_ID = "32473.10"
COSIGNER_A = "32473.21"
COSIGNER_B = "32473.22"
LOG_NUMBER = 1


def log_id(log_number=LOG_NUMBER, ca_id=CA_ID):
    """Section 5.2: the CA ID, the constant 0, then the number of the log."""
    return f"{ca_id}.0.{log_number}"
