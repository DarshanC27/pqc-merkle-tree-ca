# A small certificate authority built on Merkle Tree Certificates

A working certificate authority, log, two co-signers, monitor and client. It measures how many bytes a Merkle proof saves in place of post-quantum signatures, and tests whether the client can be tricked.

![How a certificate goes from the request to the client in ten steps](docs/architecture.svg)

**[Results](https://darshanc27.github.io/post-quantum-lab/pqc-merkle-tree-ca/results.html)** · **[The picture story](https://darshanc27.github.io/post-quantum-lab/pqc-merkle-tree-ca/story.html)** · **[Report](REPORT.md)**

## What it found

- The small certificate needs 4,372 bytes of keys, signatures and proof in each connection. An ordinary chain signed with ML-DSA-44 needs 14,724. That is 70% less, in a tree of 1,048,576 certificates.
- All 31 attacks were refused by the client or the co-signers: altered proofs, false hashes, rewritten history, missing co-signatures and more. Deleting any one of the 25 checks let an attack through, so each check is needed.
- The saving needs fresh landmarks. If clients update daily, they can use the small form in 90 of 100 visits. If the server also keeps its previous certificate, as the draft recommends, that becomes 100. With weekly updates the figures are 37 and 62.
- Three monitors, which looked every 1, 5 and 10 seconds, each noticed all 20 certificates that nobody had asked for. The slowest one needed 6.2 seconds in the median and 10.3 at most. A monitor finds misuse. It doesn't prevent it.

## Run it

You need Docker and Python 3.

| Command | What it does |
|---|---|
| `python run.py` | Everything: the live demo, all tests, all experiments and the pages (about 7 minutes) |
| `python run.py quick` | The same with small experiments, kept apart in `results/work` |
| `python run.py tests` | Only the live demo and the tests |
| `python run.py report` | Only rebuild the pages from the saved results |

Only building the container image, the first time, uses the internet. The demo runs on two closed Docker networks. It opens no port on your computer and removes its containers afterwards.

## How it works

1. A web server asks the authority for a certificate and proves that it holds the key.
2. The authority adds one entry to its log. The log is a Merkle tree: every pair of hashes is hashed again, up to one top hash.
3. A checkpoint is the top hash, signed by the authority.
4. A monitor downloads the log, rebuilds the tree and looks for names that shouldn't be there.
5. Two co-signers check that the new tree still contains the old one. Only then do they sign it.
6. Clients fetch landmarks ahead of time. A landmark is a co-signed hash that covers many certificates.
7. The authority reads the inclusion proof from the tree: the hashes on the way from one entry to the top.
8. The web server gets two certificates. The large one carries the proof and three signatures. The small one carries only the proof.
9. The client recomputes the top hash and compares it with its landmark. A client without a recent landmark gets the large certificate.
10. The tests cheat in 31 ways and check that every cheat is refused.

The formats and rules follow [revision 09 of the IETF draft](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09). [REPORT.md](REPORT.md#what-follows-the-draft) lists what is implemented, simplified and left out.

## Tests

`python run.py tests` first plays all ten steps in real containers, then runs 171 tests. The tree must match the worked examples in the draft. Every entry must verify in every tree of 1 to 1,000 entries. Every pair of sizes up to 200 must pass the consistency check. Changing any byte of a proof must make it fail. Each attack must be refused by the complete code, and must succeed against a copy with the matching check deleted. Randomly damaged certificates, updates and requests must never make anyone believe or sign something false. The last output is in [results/tests.txt](results/tests.txt).

## Limits

- The draft can still change. This code follows revision 09 only.
- It uses its own simple handshake in place of TLS, without encryption, and its own messages between the parts.
- The byte counts cover keys, signatures and proofs. The report also gives the full number of bytes that the server sent.
- The update experiment is a model of time and not a measurement of real browsers.
- This is a model for learning. Don't protect real websites with it, and never add its key to a trust store.

## Layout

| Path | Contents |
|---|---|
| [mtc/](mtc) | The tree, the formats, the authority, the co-signer, the monitor and the client |
| [lab/](lab) | The live demo, and the cheats it plays over the network |
| [tests/](tests) | The tests, the 31 attacks, and the published test vectors |
| [experiments/](experiments) | Sizes, update intervals, times, and the attacks against weakened copies |
| [tools/](tools) | The report builder |
| [results/](results) | The saved runs behind every number here |

## Standards and credits

- [Merkle Tree Certificates, draft-ietf-plants-merkle-tree-certs-09](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09), with its test vectors
- [TLS Trust Anchor Identifiers, draft-ietf-tls-trust-anchor-ids-08](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08)
- [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162) (Merkle trees and proofs), [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) (certificates), [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) (ML-DSA in certificates), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA)
- ML-DSA-44 comes from OpenSSL through the Python package [cryptography](https://cryptography.io)

## Licence

[MIT](LICENSE). The two files in [tests/vectors/](tests/vectors) come from the IETF draft and keep their own licence, given there.
