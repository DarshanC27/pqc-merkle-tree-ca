# How much does a Merkle proof save, and can it be tricked?

*A small certificate authority built on Merkle Tree Certificates. Results from 26 December 2026.*

## The question

Post-quantum signatures are large. An ML-DSA-44 signature has 2,420 bytes, and a normal web connection carries about five of them. The IETF is working on a different kind of certificate. The authority puts all its certificates in one big hash tree. A certificate can then carry a short path through that tree in place of signatures.

This project asks two things. How many bytes does that save? And does the client still refuse every forgery?

## The short answer

- **Size.** 4,372 bytes of keys, signatures and proof in each connection, against 14,724 for an ordinary chain. That is 70% less, in a tree of 1,048,576 certificates.
- **Safety.** All 31 attacks were refused by the client or the co-signers. Each of the 25 checks behind that is needed: deleting any one of them let an attack through.
- **The condition.** The small certificate works only for a client that already has a recent landmark. With hourly landmarks and daily updates that is 90 of 100 visits, or 100 if the server also keeps its previous certificate, as the draft recommends. The others need the large certificate, which has 11,632 bytes of keys, signatures and proof.

## What was built

| Part | What it does | Code |
|---|---|---|
| Authority | Checks requests against a list of allowed names, adds log entries, signs checkpoints, makes both kinds of certificate | [mtc/authority.py](mtc/authority.py) |
| Log | An append-only Merkle tree with inclusion and consistency proofs for any subtree | [mtc/merkle.py](mtc/merkle.py) |
| Two co-signers | Sign a new tree only if it contains the tree that they signed before | [mtc/cosigner.py](mtc/cosigner.py) |
| Monitor | Rebuilds the log, compares the top hash with the signed one, and reports unexpected names | [mtc/monitor.py](mtc/monitor.py) |
| Client | Checks landmarks, certificates and the server's proof that it holds the key | [mtc/client.py](mtc/client.py) |
| Publisher and web server | Pass on landmarks, and pick the smallest certificate that each client can use | [mtc/services.py](mtc/services.py) |

In the live demo these parts run in 10 containers on two closed networks. The clients can reach only the publisher and the web server. The demo checks this too.

## How it was measured

- **Sizes.** Real certificates were issued from real trees of up to 1,048,576 entries. 402 entries in the largest tree were checked, including the first and the last. Every size is the length of a part read back from an encoded certificate. Larger trees are calculated, and marked so.
- **The ordinary certificate** was made with a separate library. It has the shape used on the web today, with ML-DSA-44 in every place: the server's certificate with two signed timestamps from public logs, and one intermediate certificate. The root is not sent.
- **What is counted.** The handshake signature and the server's own key are counted on both sides, because both designs need them.
- **Updates.** A model of time with 10,000 clients and a fixed random seed. There are no sockets in it. Certificates live 7 days and are renewed after 75% of that time, as the draft suggests. The same shares can be calculated without chance. All twelve results agree with the calculation to within 0.1 percentage points.
- **Attacks.** Each attack runs against the complete code, and against 25 copies in which one line, one check, was deleted.
- **Times.** Python in one container, on a laptop that was busy with other work. They show which steps are heavy and which are light. They are no judgement on speed.

## Results

### One connection

| Part | Ordinary chain | Merkle, large form | Merkle, small form |
|---|---:|---:|---:|
| Handshake signature | 2,420 | 2,420 | 2,420 |
| The server's key | 1,312 | 1,312 | 1,312 |
| Other signatures | 9,680 (four) | 7,260 (three) | 0 |
| Intermediate's key | 1,312 | 0 | 0 |
| Inclusion proof | 0 | 640 | 640 |
| **Sum** | **14,724** | **11,632** | **4,372** |
| Everything the server sent, with names, dates and framing | 15,275 | 11,922 | 4,641 |

The plan for this project expected 14,724 and 4,372 bytes. Both came out exactly: 5 × 2,420 + 2 × 1,312 = 14,724, and 2,420 + 1,312 + 640 = 4,372.

**One difference from the expected figure.** 4,372 assumes a proof of 20 hashes through one tree of 1,048,576 entries. The draft (Section 6.4.1) covers the new entries of a landmark with *two* subtrees. If the very first landmark holds exactly 1,048,576 entries, each subtree holds half of them. A proof then has 19 hashes, 608 bytes, and the sum is 4,340. If the landmark starts anywhere else, a proof can have 20 hashes again. All 2,000 random starting points gave a longest proof of 640 bytes. So 4,372 is the right figure to plan with.

### Growth

| Certificates | Longest proof, one tree | Sum | Longest proof, the draft's two subtrees | Sum | |
|---:|---:|---:|---:|---:|---|
| 1,000 | 320 | 4,052 | 288 | 4,020 | measured |
| 10,000 | 448 | 4,180 | 416 | 4,148 | measured |
| 65,536 | 512 | 4,244 | 480 | 4,212 | measured |
| 100,000 | 544 | 4,276 | 512 | 4,244 | measured |
| 1,000,000 | 640 | 4,372 | 608 | 4,340 | measured |
| 1,048,576 | 640 | 4,372 | 608 | 4,340 | measured |
| 4,194,304 | 704 | 4,436 | 672 | 4,404 | calculated |
| 5,400,000 | 736 | 4,468 | 704 | 4,436 | calculated |
| 16,777,216 | 768 | 4,500 | 736 | 4,468 | calculated |

Each doubling adds one hash, 32 bytes. Section 6.5 of the draft estimates 5,400,000 certificates an hour for the largest public authority of today. With hourly landmarks that would mean a proof of 736 bytes and a sum of 4,468.

A log entry has 187 bytes, because it holds only a hash of the server's key. The ordinary certificate for the same name has 8,880 bytes.

### Who can use the small form

Share of visits in which the client already had a landmark for the server's certificate:

| Client updates | Landmarks | Server keeps only its newest certificate | Server also keeps the one before |
|---|---|---:|---:|
| every hour | hourly | 99.2% | 100.0% |
| every hour | daily | 90.1% | 100.0% |
| every day | hourly | 90.1% | 100.0% |
| every day | daily | 81.0% | 99.9% |
| every week | hourly | 37.3% | 62.1% |
| every week | daily | 30.8% | 55.4% |

Two things help: frequent landmarks, and a server that keeps its old certificate until it expires. The draft recommends the second one in Section 10.4.

Updates cost bytes as well. With hourly landmarks and 7-day certificates a client follows 168 landmarks, which are 336 hashes or 10,752 bytes. This project's client doesn't trust the publisher, so it also downloads the proofs that connect them to a co-signed tree: 96,736 bytes more for a full update. A small certificate saves 10,352 bytes per connection.

### Attacks

The complete code refused all 31. Each one got through once the matching check was deleted.

| Attack | Who refused it | The check that stops it |
|---|---|---|
| One byte of the proof is changed (small form) | client | proof reaches landmark |
| One byte of the proof is changed (large form) | client | signature is valid |
| A made-up certificate, sent as if it were under a real landmark | client | proof reaches landmark |
| A made-up certificate with made-up signatures | client | signature is valid |
| A certificate that is valid for ten years, under a landmark that has expired | client | landmark not expired |
| An expired certificate | client | dates |
| A good certificate, but for another site | client | name |
| A copied certificate, without its private key | client | server holds key |
| A revoked certificate | client | not revoked |
| A revoked certificate under another serial number | client | index in subtree |
| Only one of the two co-signers has signed | client | enough cosigners |
| One co-signer is listed twice | client | each cosigner once |
| Both co-signers have signed, but the authority hasn't | client | authority signed |
| The authority changes an old entry. Both co-signers refuse, so it shows its own signature alone | client | enough cosigners |
| Each co-signer is shown a different tree of the same size | client | signature is valid |
| The certificate is in a second log that no monitor watches | client | known log |
| The certificate names another authority as its issuer | client | issuer |
| A critical extension that the client doesn't know | client | critical extensions |
| The algorithm inside the certificate is changed | client | inner algorithm |
| The algorithm outside the signed part is changed | client | outer algorithm |
| Extra bytes after the proof | client | nothing after proof |
| Extra bytes after the certificate | client | nothing after certificate |
| The publisher makes up a whole tree | client | landmark cosigned |
| A real checkpoint with one false landmark | client | landmark in cosigned tree |
| A landmark update that lists one co-signer twice | client | landmark cosigner once |
| A longer tree in which an old entry was changed | co-signer | cosigner history unchanged |
| A different tree of the same size | co-signer | cosigner history unchanged |
| An older, smaller tree | co-signer | cosigner history unchanged |
| A tree from a stranger who isn't the authority | co-signer | cosigner authority signed |
| A real tree with a subtree that isn't part of it | co-signer | cosigner subtree in tree |
| A tree of a log that the co-signer doesn't follow | co-signer | cosigner known log |

The live demo played 8 tricks over the network, with real containers. The clients refused six of them. The monitor reported the seventh, a certificate for a name that isn't on the list. In the eighth, the authority changed entry 5 of its own log. Both co-signers refused to sign that tree, and no new checkpoint could be published until the change was undone.

**Random damage.** With fixed seeds, the tests also altered 15,000 certificates, 3,000 landmark updates, 3,000 co-signing requests and 6,000 handshake messages. Bytes and values were replaced, removed, repeated or moved. Nothing false was believed or signed. One property showed up that the draft describes too (Sections 7.2 and 12.6). A client that already trusts the landmark for a certificate's subtree doesn't look at the signatures in the large form, so damage to those unused signatures goes unnoticed. The name, key, dates and serial number stay protected. Software must therefore not use a hash of the whole certificate as its identity.

### The monitor

The authority issued 20 certificates for names that nobody had asked for. Three monitors watched the same log, and each of them reported all 20. Time from the log entry to the alarm, with a checkpoint every second:

| The monitor looks every | Median | Longest |
|---|---:|---:|
| 1 s | 0.5 s | 1.0 s |
| 5 s | 2.8 s | 5.4 s |
| 10 s | 6.2 s | 10.3 s |

The longest possible time is one checkpoint interval plus one interval of the monitor. In this run the monitor that looks every 1 s always looked within 0.1 s after a checkpoint, so its figures are lucky.

A client can accept such a certificate in the meantime. A monitor makes misuse visible. It doesn't prevent it.

### Time

| Step | Median (ms) | 95% are below (ms) |
|---|---:|---:|
| Issue one certificate (check the request, write the entry to disk) | 0.47 | 1.22 |
| Make a checkpoint (authority and two co-signers: consistency proofs and signatures) | 3.47 | 6.54 |
| Check a landmark update (client) | 0.42 | 0.76 |
| Check the small form (client, with the handshake signature) | 0.41 | 0.87 |
| Check the large form (client, with the handshake signature) | 1.17 | 4.29 |
| Check the five signatures of an ordinary connection | 0.64 | 3.22 |
| One ML-DSA-44 signature check | 0.12 | 0.42 |
| Read and check 1,000 log entries (monitor) | 38.84 | 57.62 |

Checking a proof of 20 hashes took 0.03 ms, and checking one signature took 0.12 ms. A complete check of the small form took 0.41 ms, and the five signatures of an ordinary connection took 0.64 ms. The difference between these last two says little. The first includes decoding the certificate in Python, the second only the signatures in OpenSSL, and both change with the load on the laptop. The advantage that doesn't change is size.

## What follows the draft

The code follows `draft-ietf-plants-merkle-tree-certs-09` of 2 December 2026. The section numbers are those of the draft.

**Implemented**

| Sections | What |
|---|---|
| 4.1 to 4.4.3, 4.5.1 | Subtrees, inclusion proofs, consistency proofs, covering an interval with two subtrees |
| 5.1, 5.2, 5.2.1 | Authority and log identifiers, log entries with a hash of the public key |
| 5.3.1, 5.3.2, 5.4 | The co-signature format and what a co-signature promises |
| 6.1 to 6.3 | Certificate format, and standalone certificates (the large form) |
| 6.4.1, 6.4.2, 6.4.4 | Landmarks, and landmark-relative certificates (the small form) |
| 7.2 to 7.5 | Checking certificates, required co-signers, trusted subtrees, revoked ranges |
| 8.2.1 | Choosing a certificate by the landmark that the client offers |
| 12.6 | Strict decoding, so that a certificate can't be changed into a second valid one |

**Simplified**

| Sections | What this project does instead |
|---|---|
| 5.2.3, 6.4.3 | Its own small JSON messages over HTTP for the log, the landmarks and the co-signers |
| 8 | Its own handshake with a server signature. It isn't TLS and has no key exchange or encryption |
| 9 | A list of allowed names in place of ACME and domain checks |
| 10.4 | Early renewal exists only in the update experiment |
| 5.2 | One log. Moving to a second log isn't covered |

**Left out**

| Sections | What |
|---|---|
| 5.2.2 | The text form of log entries |
| 5.5 | The authority described as a certificate |
| 5.3.3 | Signature algorithms other than ML-DSA-44 |
| 8.2.2 | Landmark groups with timestamps |
| 10.3, 12.2.1 | Mirrors of the log, removing old entries, and recovery after a log failure |

## Limits

- **A draft.** Details can change before the IETF publishes it.
- **Not TLS.** The byte counts leave out TCP, TLS records and the key exchange.
- **The timestamps in the ordinary chain are a model.** Today's certificate logs don't sign with ML-DSA. The signed timestamps have the usual fields with a signature of the right size.
- **Expiry of landmarks isn't signed.** The draft leaves the way landmarks are published open. In this project the client learns the expiry time from the publisher, without a signature. A dishonest publisher could stretch it. That matters only if the authority has also issued a certificate that lives too long, because the certificate's own dates are always checked.
- **The co-signers and the monitor are honest here.** If the authority and both co-signers work together, they can show a client a false tree. The draft has the same limit. More independent co-signers make it harder.
- **The update experiment is simple.** Visits, updates and renewals are spread evenly over time. Real browsers sleep, travel and go offline.
- **31 attacks aren't all attacks.** They cover the cheating that the draft describes. The random damage below them is a sample, and no coverage-guided fuzzer was used.

## Next steps

- Put the certificates in real TLS 1.3 once a library supports the draft.
- Share hashes between the proofs in a landmark update. Many of them are the same.
- Move between two logs, and add a mirror.

## Versions, checked on 26 December 2026

| Item | Version |
|---|---|
| Merkle Tree Certificates | draft-ietf-plants-merkle-tree-certs-09, 2 December 2026 |
| TLS Trust Anchor Identifiers | draft-ietf-tls-trust-anchor-ids-08 |
| Merkle trees and proofs | RFC 9162, Section 2.1 |
| ML-DSA | FIPS 204, and RFC 9881 for its use in certificates |
| Python | 3.13.18 in the `python:3.13-slim` image, pinned by its digest |
| cryptography | 51.0.1, with OpenSSL 4.1.1 |
| pytest | 9.2.0 |
