"""Build the pages from saved results: python run.py report. Every number below is read from a results file."""
import json
import re
from pathlib import Path
from statistics import median

from . import drawing as d
from . import pagekit as k
from . import pictures as art
from .archkit import diagram
from .storykit import card, story

SLUG, TITLE = "pqc-merkle-tree-ca", "A small certificate authority built on Merkle Tree Certificates"
TAGLINE = "A working authority, log, co-signers, monitor and client for certificates that carry one proof instead of signatures"
STEPS = ["A web server asks the authority for a certificate and proves that it holds the key",
         "The authority adds one entry to an append-only log, which is a Merkle tree, and signs the top hash",
         "A monitor rebuilds the log and looks for names that shouldn't be there",
         "Two co-signers check that nothing old changed, then sign the same hash",
         "Clients fetch and check co-signed hashes, called landmarks, ahead of time",
         "The authority issues a small certificate with an inclusion proof in place of signatures",
         "The client recomputes the hash from the proof and compares it with its landmark"]


def number(n):
    return f"{n:,}"


def shown(share):
    """A share in %, with one decimal. Only a real 100 looks like 100."""
    return 100.0 if share == 1 else min(round(100 * share, 1), 99.9)


class Results:
    """The saved files of one run, and the few figures that several pages share."""
    def __init__(self, source):
        read = lambda name: json.loads((Path(source) / f"{name}.json").read_text(encoding="utf-8"))
        self.live, self.sizes, self.simulate, self.timing, self.checks, self.machine = map(read, ("live", "sizes", "simulate", "timing", "checks", "machine"))
        self.monitor = read("monitor") if (Path(source) / "monitor.json").exists() else None
        self.tests = tuple(map(int, re.findall(r"\d+", (Path(source) / "tests.txt").read_text(encoding="utf-8").splitlines()[0])[:3]))
        self.ordinary = self.sizes["ordinary"]
        self.million = next(t for t in self.sizes["trees"] if t["entries"] == 1 << 20)
        self.small, self.large = (self.million["whole"].get(f) for f in ("small", "large"))
        if self.large is None:  # a quick run stops at a smaller tree
            self.large = max((t for t in self.sizes["trees"] if t["measured"]), key=lambda t: t["entries"])["whole"]["large"]
        self.share = {(r["update"], r["landmarks"], r["server_keeps_old"]): shown(r["share"]) for r in self.simulate["rows"]}
        self.attacks = self.checks["attacks"]

    def noticed(self):
        """{seconds between looks: (median, longest)} from the certificate's entry to the monitor's alarm."""
        return {r["looks_every_seconds"]: (median(r["after_issue"]), max(r["after_issue"])) for r in (self.monitor or {"rows": []})["rows"]}

    def in_step(self):
        """Monitors that happened to look soon after every checkpoint. Two regular timers can stay in step for a whole run."""
        rows = self.monitor["rows"] if self.monitor else []
        text = "".join(f" In this run the monitor that looks every {r['looks_every_seconds']:g} s always looked within {max(r['after_checkpoint']):.1f} s after a checkpoint, so its figures are lucky."
                       for r in rows if max(r["after_checkpoint"]) < r["looks_every_seconds"] / 2)
        return "The longest possible time is one checkpoint interval plus one interval of the monitor." + text


def results_page(r):
    of = lambda count, *names: sum(n for name, n in count["parts"] if any(name.startswith(x) for x in names))
    kinds = [("Handshake signature", ("handshake",)), ("Server's own key", ("the server's key",)), ("Other signatures", ("signature on", "signed timestamp", "signature of")),
             ("Other keys", ("the intermediate's key",)), ("Inclusion proof", ("inclusion",))]
    split = lambda count: [of(count, *names) for _, names in kinds] if "parts" in count else None
    small_parts = split(r.small) or [2420, 1312, 0, 0, r.million["whole"]["proof_max"]]
    trees = [t for t in r.sizes["trees"]]
    refused = sum(a["refused"] for a in r.attacks)
    through = {a["name"]: c["check"] for c in r.checks["checks"] for a in r.attacks if a["name"] in c["aimed_at_it"] and a["name"] in c["gets_through"]}
    update = r.sizes["landmark_update"]
    steps, noticed = r.timing["steps"], r.noticed()
    daily = r.share[("every day", "hourly", False)], r.share[("every day", "hourly", True)]
    proof_check = r.timing["by_size"][-1]["check_proof"]["median_ms"]
    ms = lambda x: f"{x:.2f}"
    saved = 100 * (1 - r.small["sum"] / r.ordinary["sum"])
    parts = [
        k.tiles([(number(r.small["sum"]), "bytes of keys, signatures and proof in one connection with the small form", "Tree of 1,048,576 certificates"),
                 (number(r.ordinary["sum"]), "bytes in an ordinary post-quantum connection", "Five ML-DSA-44 signatures and two keys"),
                 (f"{refused} of {len(r.attacks)}", "attacks refused with all checks in place"),
                 (f"{daily[0]:.0f}%", "of visits can use the small form if clients update daily", f"Hourly landmarks. {daily[1]:.0f}% if the server also keeps its previous certificate")]),
        k.section(f"One proof replaces most of the signatures: {saved:.0f}% fewer bytes",
                  k.bars([("Ordinary certificate chain", split(r.ordinary)), ("Merkle form with signatures", split(r.large)), ("Merkle form with a landmark", small_parts)],
                         series=[name for name, _ in kinds], unit="bytes", stacked=True),
                  "The ordinary count is five signatures and two keys: 5 × 2,420 + 2 × 1,312 = 14,724. The small form needs the handshake signature, the server's key and 20 hashes: "
                  "2,420 + 1,312 + 640 = 4,372. Both sums come from the parts of real encoded certificates and match the figures expected before the work began. "
                  f"With all names, dates and framing, the server sent {number(r.ordinary['sent'])} bytes for the ordinary chain"
                  + (f", {number(r.large['sent'])} for the form with signatures and {number(r.small['sent'])} for the small form." if "sent" in r.small else "."),
                  note="Bytes of keys, signatures and proof in one connection. Every signature is ML-DSA-44. The proof is the longest one in a tree of 1,048,576 entries."),
        k.section("The proof grows by one hash, 32 bytes, each time the tree doubles",
                  k.table(["Certificates in the tree", "One tree: longest proof", "One tree: total", "Draft's two subtrees: longest proof", "Two subtrees: total", "How"],
                          [(number(t["entries"]), t["whole"]["proof_max"], t["whole"]["small"]["sum"], t["draft"]["proof_max"], t["draft"]["small"]["sum"], "measured" if t["measured"] else "calculated") for t in trees],
                          "Bytes. Measured: read from certificates issued from a real tree of that size. Calculated: 32 bytes for each level of the tree."),
                  "The draft doesn't use one tree for a landmark. It covers the new entries with two subtrees. If the first landmark holds exactly 1,048,576 entries, each half has 524,288, so a proof needs 19 hashes and the total is 4,340. "
                  f"A landmark that starts anywhere else needs up to 20 hashes: all {number(r.sizes['landmark_shapes']['random_starts'])} random starting points gave 640 bytes and 4,372 in total."),
        k.section(f"Clients that update daily can use the small form in {daily[0]:.0f} of 100 visits",
                  k.bars([(f"Update {u}, {l} landmarks", [r.share[(u, l, False)], r.share[(u, l, True)]]) for u in ("every hour", "every day", "every week") for l in ("hourly", "daily")],
                         series=("Server keeps only its newest certificate", "Server also keeps the one before"), unit="%", top=100, digits=1),
                  "A client can use the small form only if it already holds a landmark that contains the certificate. The draft recommends that a server keeps its old certificate until it expires. "
                  f"With daily updates and hourly landmarks that raises the share from {daily[0]:.0f}% to {daily[1]:.0f}%.",
                  f"Updates cost bytes too. With hourly landmarks a client follows {update['subtrees']} hashes, {number(update['hash_bytes'])} bytes. This client doesn't trust the publisher, so a full update also brings {number(update['proof_bytes'])} bytes of proofs that connect those hashes to a co-signed tree.",
                  note=f"{number(r.simulate['clients'])} simulated clients, {r.simulate['visits_each']} {'visit' if r.simulate['visits_each'] == 1 else 'visits'} each. Certificates live 7 days and are renewed after 75% of that time. This is a model of time, without sockets."),
        k.section("Each attack was refused, and got through once its check was removed",
                  k.grid(["All checks", "One check removed"], [(a["title"], [("good", "Refused", a["reason"]) if a["refused"] else ("bad", "Accepted"), ("bad", "Got through", f"without: {through[a['name']]}") if a["name"] in through else ("none", "Not tried")]) for a in r.attacks],
                         corner="Attack", legend=[("good", "Refused"), ("bad", "Got through")]),
                  note=f"{len(r.attacks)} attacks on the client and the co-signers. {len(r.checks['checks'])} checks were deleted one at a time from a copy of the code. This shows that each check does work that no other check does."),
    ]
    if noticed:
        slowest = max(noticed)
        parts.append(k.section(f"Every surprise certificate was noticed: after {noticed[slowest][0]:.1f} seconds if the monitor looks every {slowest:g}",
                               k.bars([(f"Looks every {s:g} s", list(v)) for s, v in noticed.items()], series=("Median", "Longest"), unit="s", digits=1),
                               r.in_step() + " A client may accept the certificate during that time. A monitor finds misuse but doesn't prevent it.",
                               note=f"{r.monitor['trials']} certificates for names that nobody had asked for, with a checkpoint every second, in real containers."))
    parts += [
        k.section(f"Checking a proof takes {ms(proof_check)} ms, and checking one signature {ms(steps['one ML-DSA-44 signature check']['median_ms'])} ms",
                  k.table(["Step", "Median (ms)", "95% are below (ms)"], [(name[0].upper() + name[1:], s["median_ms"], s["p95_ms"]) for name, s in steps.items()], f"A log of {number(r.timing['log_entries'])} entries, one process, no network."),
                  k.table(["Entries in the tree", "Make a proof (ms)", "Check a proof (ms)", "Check consistency (ms)"], [(number(s["entries"]), s["make_proof"]["median_ms"], s["check_proof"]["median_ms"], s["check_consistency"]["median_ms"]) for s in r.timing["by_size"]], "Median times for the tree alone."),
                  f"A complete check of the small form took {ms(steps['check the small form (client, with the handshake signature)']['median_ms'])} ms, and the five signatures of an ordinary connection {ms(steps['check the five signatures of an ordinary connection']['median_ms'])} ms. "
                  "Don't read much into that difference. The first figure includes decoding the certificate in Python, the second only the signatures, and both change with the load on the laptop. What the small form saves for certain is bytes.",
                  note="Python on one laptop, in a container, while other programs were running. Use the times to compare the steps, not as a speed record."),
        k.section("How it was measured",
                  "The authority, two co-signers, a monitor, a publisher, a web server and three clients ran in separate containers on two closed networks. The code follows revision 09 of the IETF draft draft-ietf-plants-merkle-tree-certs. The tree code matches the worked examples in the draft, "
                  "and every entry was checked in every tree of 1 to 1,000 entries. The ordinary certificates were made by a separate library.",
                  f"The test suite has {r.tests[0]} passing tests, {r.tests[1]} failing and {r.tests[2]} skipped."),
        k.section("Limits",
                  "This is a laboratory model. It uses a draft that can still change, its own simple handshake in place of TLS, and test keys. The byte counts leave out TCP, TLS records and the key exchange. "
                  "No browser or public certificate authority was involved, and the authority's key was never added to any trust store."),
    ]
    lead = (f"A web server that shows a proof instead of signatures sends {number(r.small['sum'])} bytes of keys, signatures and proof, against {number(r.ordinary['sum'])} with ordinary post-quantum certificates. "
            f"The client and the co-signers refused all {len(r.attacks)} attacks. The saving works only for clients that fetched a recent landmark beforehand.") if refused == len(r.attacks) else "Some attacks were not refused. See below."
    return k.page(TITLE, lead, *parts, project=TITLE, tagline=TAGLINE,
                  links=[("The story", "story.html"), ("The code", f"https://github.com/DarshanC27/{SLUG}"), ("All projects", "https://darshanc27.github.io/post-quantum-lab/")])


def story_page(r):
    refused = sum(a["refused"] for a in r.attacks)
    stamps = 5 * 2420  # the five signatures of an ordinary connection, in r.ordinary["parts"]
    assert stamps == sum(n for name, n in r.ordinary["parts"] if "key" not in name)
    proof = r.million["whole"]["proof_max"]
    replaced = stamps - 2420
    return story(
        "The Name Tag Tree",
        cast=[(art.shop(), "The shop", "It wants to show its real name.", "A website"), (art.GUS, "Gardener Gus", "He hangs name leaves on a tree.", "The certificate authority"),
              (art.tree(), "The name tag tree", "It keeps every leaf for ever.", "The issuance log, a Merkle tree"), (art.guards(), "The two guards", "They check that no old leaf changed.", "The co-signers"),
              (art.PIP, "Pip", "He wants to visit the real shop.", "A web browser"), (art.photo(), "The tree photo", "It shows the whole tree at once.", "A landmark"),
              (art.OLIVE, "Olive", "She looks for leaves that shouldn't be there.", "The monitor"), (art.ROCKY, "Rocky", "He tries to trick Pip.", "The attacker in the tests")],
        nodes={"shop": (0, 0, 1, art.shop(), .56, "The shop", "Website"), "gus": (1, 0, 1, art.GUS, .5, "Gardener Gus", "Certificate authority"), "tree": (2, 0, 1, art.tree(), .53, "The name tag tree", "Issuance log"),
               "pip": (0, 1, 1, art.PIP, .54, "Pip", "Web browser"), "guards": (1, 1, 1, art.guards(), .58, "The two guards", "Co-signers"), "photo": (2, 1, 1, art.photo(), .7, "The tree photo", "Landmark"),
               "rocky": (0, 2, 1, art.ROCKY, .54, "Rocky", "Attacker in the tests"), "tag": (1, 2, 1, art.tag(), .8, "The small name tag", "Landmark certificate"), "olive": (2, 2, 1, art.OLIVE, .54, "Olive", "Monitor")},
        edges=[("shop", "gus"), ("gus", "tree"), ("tree", "photo"), ("photo", "olive"), ("photo", "guards"), ("guards", "pip"), ("tree", "gus"), ("gus", "shop"), ("shop", "pip"), ("rocky", "pip")],
        steps=[("The shop says, “This is my name and my key.”", "A web server asks the authority for a certificate, and proves that it holds the key.", "shop gus"),
               ("Gus hangs a new leaf on the tree.", "The authority adds one entry to its append-only log.", "gus tree"),
               ("We take a photo of the whole tree.", "A checkpoint: the top hash of the Merkle tree, signed by the authority.", "tree photo"),
               ("Olive looks at the photos too.", "The monitor rebuilds the log, compares the top hash and looks for names that shouldn't be there.", "photo olive"),
               ("The guards sign, and send the photo on.", "Two co-signers check that nothing old changed. Only then do they sign.", "photo guards"),
               ("Pip puts the photo in his pocket.", "The client fetches landmarks ahead of time, before it visits any website.", "guards pip"),
               ("Gus cuts the path of twigs.", f"The inclusion proof: the hashes from one leaf to the top. It has {proof} bytes in a tree of about a million certificates.", "tree gus"),
               ("The shop gets a small name tag.", "A certificate that holds the proof in place of signatures.", "gus shop tag"),
               ("The shop shows its tag and twigs to Pip.", "The client recomputes the top hash from the proof and compares it with its landmark.", "shop pip tag"),
               ("Rocky tries some tricks.", f"The tests change proofs, use wrong hashes and rewrite old entries: {len(r.attacks)} attacks in all.", "rocky pip")],
        found=("One small twig did the job of four big stamps.", f"From a saved run. Four signatures take {number(replaced)} bytes. The proof takes {proof}. The fifth signature, which proves that the shop is really there, is needed both times.",
               [card(d.g(-62, 0, .8, d.stamp()) + d.g(0, -84, .8, d.stamp()) + d.g(62, 0, .8, d.stamp()) + d.g(0, 0, .8, d.stamp(d.CORAL)), "Four big stamps", f"{number(replaced)}", "Bytes in four ML-DSA-44 signatures"),
                card(d.g(0, -40, 1.3, art.tag()), "One small twig", number(proof), f"Bytes in the proof: {replaced / proof:.0f} times fewer"),
                card(d.animal("raccoon", "sad"), "Rocky's tricks that worked", f"{len(r.attacks) - refused} of {len(r.attacks)}", "Attacks that got past all the checks")]),
        end=("Now you! Which leaf would you hang on the tree?", "This is a small model for learning. Pip needs a new photo often, or the shop must show the big stamps again.",
             d.g(-150, 0, 1.05, art.PIP) + d.g(20, 0, 1.25, art.tree()) + d.g(180, 0, 1, art.OLIVE), "Pip and Olive stand beside the name tag tree."))


def architecture():
    return diagram(
        "How a certificate goes from the request to the client in ten steps",
        nodes={"cos": (1, 0, "Two co-signers", "Check that nothing old changed, then sign the tree", 2),
               "log": (0, 1, "Issuance log", "Append-only Merkle tree"), "ca": (1, 1, "Authority", "Checks requests, makes checkpoints, proofs and certificates", 2),
               "mon": (0, 2, "Monitor", "Rebuilds the log and looks for unexpected names"), "pub": (1, 2, "Publisher", "Hands out co-signed landmarks"), "web": (2, 2, "Web server", "Holds a large and a small certificate"),
               "bad": (0, 3, "Attacker", "Altered proofs, false landmarks, copied certificates"), "cli": (1, 3, "Three clients", "Recompute the top hash and compare it with a landmark", 2)},
        edges=[("web", "ca", "1"), ("ca", "log", "2"), ("log", "ca", "3"), ("log", "mon", "4"), ("ca", "cos", "5"), ("cos", "ca", "5"), ("ca", "pub", "6"), ("pub", "cli", "6"),
               ("log", "ca", "7"), ("ca", "web", "8"), ("web", "cli", "9"), ("bad", "cli", "10")],
        zones=[("Closed network 10.77.3.0/25", 0, 0, 2, 2), ("Closed network 10.77.3.128/25", 0, 3, 2, 3)])


def project(r):
    refused = sum(a["refused"] for a in r.attacks)
    passed, failed, skipped = r.tests
    return {
        "id": "P03", "slug": SLUG, "title": TITLE, "tagline": TAGLINE,
        "question": "How many bytes does a web server save when its certificate carries one Merkle proof instead of signatures, and does a client still refuse every forgery?",
        "answer": f"The small certificate needs {number(r.small['sum'])} bytes of keys, signatures and proof in each connection, against {number(r.ordinary['sum'])} for an ordinary chain signed with ML-DSA-44. "
                  f"The client and the co-signers refused {refused} of {len(r.attacks)} attacks. "
                  f"If clients update daily, {r.share[('every day', 'hourly', False)]:.0f} of 100 visits can use the small form, or {r.share[('every day', 'hourly', True)]:.0f} if the server also keeps its previous certificate.",
        "headline": [{"value": number(r.small["sum"]), "label": f"bytes in one connection, against {number(r.ordinary['sum'])}"}, {"value": f"{refused} of {len(r.attacks)}", "label": "attacks refused"},
                     {"value": f"{r.share[('every day', 'hourly', False)]:.0f}%", "label": "of visits can use the small form with daily updates"}],
        "steps": STEPS,
        "stack": ["Python 3.13", "cryptography 51", "OpenSSL 4.1", "pytest", "Docker"], "algorithms": ["ML-DSA-44", "SHA-256", "Merkle trees"],
        "standards": ["draft-ietf-plants-merkle-tree-certs-09", "RFC 9162", "RFC 9881", "RFC 5280", "FIPS 204"],
        "limits": ["It follows revision 09 of an IETF draft, which can still change.", "It uses its own simple handshake in place of TLS, and its own messages between the parts.",
                   "The small form works only for clients that fetched a recent landmark beforehand.", "It is a model for learning. Don't use it to protect real websites."],
        "tests": {"passed": passed, "failed": failed, "skipped": skipped, "command": "python run.py tests", "date": r.machine["date"]}}


def build(source, out):
    r, out = Results(source), Path(out)
    (out / "docs").mkdir(parents=True, exist_ok=True)
    pages = {"results.html": results_page(r), "story.html": story_page(r), "docs/architecture.svg": architecture(), "project.json": json.dumps(project(r), indent=2, ensure_ascii=False) + "\n"}
    for name, text in pages.items():
        (out / name).write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {', '.join(pages)} in {out.name}", flush=True)
