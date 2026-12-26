"""The whole system in real containers on two closed networks, driven from outside with Docker. Standard library only.

It plays the ten steps of the design once and writes what really happened to a JSON file.
"""
import json
import os
import random
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PREFIX = "pqclab-p03-"
NETWORKS = {"ca": "10.77.3.0/25", "clients": "10.77.3.128/25"}
USER = f"{os.getuid()}:{os.getgid()}" if hasattr(os, "getuid") else "10001:10001"  # never root; on Linux and macOS, whoever owns the files
SITES = [f"site-{i:04}.test" for i in range(200)] + ["shop.test"]


def docker(*args, check=True, timeout=120):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check and done.returncode:
        raise RuntimeError(f"docker {' '.join(args[:3])}…: {done.stderr.strip()[-600:]}")
    return done.stdout.strip()


class Live:
    def __init__(self, image, work):
        self.image, self.work, self.started = image, Path(work).resolve(), []
        self.work.mkdir(parents=True, exist_ok=True)

    # ---- containers and networks ----

    def clean(self):
        """Remove only this project's own containers and networks."""
        names = [n for n in docker("ps", "-a", "--filter", f"name=^/{PREFIX}live-", "--format", "{{.Names}}").split() if n.startswith(PREFIX + "live-")]
        if names:
            docker("rm", "-f", *names, check=False)
        for n in NETWORKS:
            docker("network", "rm", PREFIX + n, check=False)

    def networks(self):
        for n, subnet in NETWORKS.items():
            docker("network", "create", "--internal", "--subnet", subnet, PREFIX + n)

    def start(self, name, addresses, *command, trust=True, memory="128m", **env):
        """addresses: {network: IP}. No rights, a read-only disk, and only the source code mounted."""
        (first, ip), *others = addresses.items()
        full = f"{PREFIX}live-{name}"
        docker("create", "--name", full, "--hostname", name, "--network", PREFIX + first, "--ip", ip, "--memory", memory, "--cpus", "1", "--pids-limit", "100",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--user", USER,
               "--tmpfs", "/state:mode=1777,size=32m", "--tmpfs", "/tmp:mode=1777,size=16m",
               "-v", f"{ROOT / 'mtc'}:/work/mtc:ro", "-v", f"{ROOT / 'lab'}:/work/lab:ro",
               *(["-v", f"{self.work / 'trust.json'}:/trust.json:ro"] if trust else []),
               *(x for k, v in env.items() for x in ("-e", f"{k}={v}")), self.image, "python", "-m", *command)
        for network, address in others:
            docker("network", "connect", "--ip", address, PREFIX + network, full)
        docker("start", full)
        self.started.append(name)

    def run(self, name, *command):
        """Run one command inside a container and read its JSON answer."""
        out = docker("exec", f"{PREFIX}live-{name}", "python", "-m", *command)
        return json.loads(out.splitlines()[-1])

    def ask(self, name, url, data=None):
        return self.run(name, "lab.ask", url, *([json.dumps(data)] if data is not None else []))

    def log(self, name):
        """What this container has printed, one JSON object for each line."""
        lines = docker("logs", f"{PREFIX}live-{name}").splitlines()
        return [json.loads(x) for x in lines if x.startswith("{")]

    def wait(self, what, test, seconds=60):
        """Try until the test gives an answer. A test that can't run yet counts as not yet."""
        end, last = time.time() + seconds, None
        while time.time() < end:
            try:
                if got := test():
                    return got
            except (RuntimeError, json.JSONDecodeError, IndexError, KeyError) as problem:
                last = problem
            time.sleep(0.25)
        raise RuntimeError(f"waited {seconds} seconds for {what}. {last or ''}")

    # ---- the demo ----

    def bring_up(self, preload, checkpoint=1.0, landmark=4.0, polls=(1.0,)):
        self.clean()
        self.networks()
        self.start("ca", {"ca": "10.77.3.10"}, "lab.cheat", "authority", trust=False, memory="256m",
                   NAMES=",".join(SITES), PRELOAD=preload, CHECKPOINT_SECONDS=checkpoint, LANDMARK_SECONDS=landmark)
        here = "http://127.0.0.1:8080/public"
        keys = {}
        public = lambda name: self.wait(f"{name}'s public key", lambda: (r := self.ask(name, here)).get("key") and r)
        ca = public("ca")
        keys[ca["id"]] = ca["key"]
        for name, ip, id_ in (("cosigner-a", "10.77.3.21", "32473.21"), ("cosigner-b", "10.77.3.22", "32473.22")):
            self.start(name, {"ca": ip}, "mtc.services", "cosigner", trust=False, ID=id_, CA_KEY=ca["key"])
        for name in ("cosigner-a", "cosigner-b"):
            r = public(name)
            keys[r["id"]] = r["key"]
        (self.work / "trust.json").write_text(json.dumps(keys))
        for i, poll in enumerate(polls):
            self.start("monitor" + (f"-{i + 1}" if i else ""), {"ca": f"10.77.3.{30 + i}"}, "mtc.services", "monitor", NAMES=",".join(SITES), POLL_SECONDS=poll)
        self.start("publisher", {"ca": "10.77.3.40", "clients": "10.77.3.168"}, "mtc.services", "publisher", HOST="10.77.3.168", POLL_SECONDS=1)

    def play(self, preload=1000):
        """The ten steps, then the cheats. Returns the record."""
        began = time.time()
        steps = []
        step = lambda n, title, ok, **evidence: steps.append({"step": n, "title": title, "ok": bool(ok), **evidence})
        self.bring_up(preload)
        for i in (1, 2, 3):
            self.start(f"client-{i}", {"clients": f"10.77.3.{200 + i}"}, "lab.idle", memory="96m")
        old = self.wait("the first landmark", lambda: self.run("client-3", "mtc.services", "client", "update").get("landmark"))  # client 3 updates once, now

        self.start("web", {"ca": "10.77.3.50", "clients": "10.77.3.178"}, "mtc.services", "web", NAME="shop.test", HOST="10.77.3.178")
        both = self.wait("both forms of the certificate", lambda: [x for x in self.log("web") if x["what"] == "certificates" and x["landmark"]])[-1]
        issued = [x for x in self.log("ca") if x["what"] == "issued"][-1]
        step(1, "The web server asked for a certificate", issued["name"] == "shop.test", name=issued["name"], addresses="10.77.3.50 to 10.77.3.10:8080")
        step(2, "The authority added one entry to its log", issued["index"] >= preload, index=issued["index"])
        checkpoints = [x for x in self.log("ca") if x["what"] == "checkpoint"]
        holds = next(x for x in checkpoints if x["size"] > issued["index"])
        step(3, "A checkpoint holds the entry, signed by the authority", "32473.10" in holds["signed_by"], size=holds["size"], root=holds["root"])
        watched = self.wait("the monitor", lambda: (r := self.ask("monitor", "http://127.0.0.1:8080/alerts")).get("size", 0) >= holds["size"] and r["agreed"] == r["views"] and r)
        step(4, "The monitor rebuilt the log and found nothing wrong", not watched["alerts"],
             entries=watched["size"], signed_views_checked=watched["views"], alerts=len(watched["alerts"]))
        signed = {n: [x for x in self.log(n) if x["what"] == "signed"] for n in ("cosigner-a", "cosigner-b")}
        step(5, "Both co-signers checked the old tree, then signed the new one", all(any(x["size"] == holds["size"] for x in s) for s in signed.values()),
             size=holds["size"], had_seen=next(x["after"] for x in signed["cosigner-a"] if x["size"] == holds["size"]))
        newest = self.wait("the landmark at the publisher", lambda: (r := self.run("client-1", "mtc.services", "client", "update"))["landmark"] >= both["landmark"]["number"] and r)
        step(6, "Client 1 fetched and checked the landmarks", newest["landmark"] > old, client_1=newest["landmark"], client_2=None, client_3=old)

        visit = lambda n, port=8443, host="10.77.3.178": self.run(f"client-{n}", "mtc.services", "client", "visit", host, str(port), "shop.test")
        visits = [{"client": 1, "state": "up to date", **visit(1)}, {"client": 2, "state": "never updated", **visit(2)}, {"client": 3, "state": "an old landmark", **visit(3)}]
        self.run("client-3", "mtc.services", "client", "update")
        visits.append({"client": 3, "state": "after an update", **visit(3)})
        forms = [v.get("form") for v in visits]
        step(7, "The proof in the small form was measured", both["landmark"]["bytes"] < 2000, small=both["landmark"]["bytes"], large=both["standalone"])
        step(8, "The server chose the smallest form that each client could use", forms == ["landmark", "standalone", "standalone", "landmark"], forms=forms)
        step(9, "Every client checked its certificate and accepted it", all(v["accepted"] for v in visits), received=[v["received"] for v in visits])

        # ---- who can reach whom ----
        reach = {f"{who} to {what}": self.run(who, "mtc.services", "client", "reach", *address)["reached"] for who, what, address in (
            ("client-1", "the authority", ("10.77.3.10", "8080")), ("client-1", "a co-signer", ("10.77.3.21", "8080")), ("client-1", "the publisher's other side", ("10.77.3.40", "8080")),
            ("client-1", "the publisher", ("10.77.3.168", "8080")), ("client-1", "the web server", ("10.77.3.178", "8443")))}

        # ---- step 10: the cheats ----
        self.start("cheat", {"clients": "10.77.3.230"}, "lab.cheat", "between")
        self.wait("the cheats", lambda: self.log("cheat"))
        cheats = [{"trick": trick, "client": n, **visit(n, port, "10.77.3.230")} for trick, n, port in (
            ("one byte of the proof changed, small form", 1, 9001), ("one byte of the proof changed, large form", 2, 9001),
            ("the shop's certificate without the shop's key", 1, 9002), ("a made-up certificate", 1, 9003), ("the small form for a client without landmarks", 2, 9004))]
        false = self.run("client-2", "mtc.services", "client", "update", "http://10.77.3.230:8080")
        cheats.append({"trick": "a publisher that changes one landmark", "client": 2, "accepted": "landmark" in false, "reason": false.get("refused")})

        inside = "http://127.0.0.1:8081"
        rogue = self.ask("ca", inside + "/rogue", {"name": "bank.test"})
        alert = self.wait("the monitor's alert", lambda: [a for a in self.ask("monitor", "http://127.0.0.1:8080/alerts")["alerts"] if a["text"] == "bank.test"])[0]
        cheats.append({"trick": "the authority issues for a name that isn't on the list", "accepted": False, "reason": f"the monitor reported {alert['text']}",
                       "noticed_after_seconds": round(alert["at"] - rogue["at"], 2)})

        size = lambda: self.ask("ca", "http://127.0.0.1:8080/checkpoint")["size"]
        before = self.ask("ca", inside + "/rewrite", {"index": 5})["published"]
        no = {n: self.wait(f"{n} to refuse", lambda: [x for x in self.log(n) if x["what"] == "refused to sign"])[0]["reason"] for n in ("cosigner-a", "cosigner-b")}
        stuck = size() == before
        cheats.append({"trick": "the authority changes entry 5 of its log", "accepted": not stuck, "reason": no["cosigner-a"], "co_signers_that_refused": len(no)})
        self.ask("ca", inside + "/undo", {})
        again = self.wait("a checkpoint after the repair", lambda: size() > before)
        step(10, "Every cheat was refused or noticed", all(not c["accepted"] for c in cheats) and again, tried=len(cheats))
        return {"seconds": round(time.time() - began, 1), "preloaded_entries": preload, "containers": len(self.started), "steps": steps, "visits": visits, "reach": reach, "cheats": cheats}

    def notice(self, trials, polls=(1.0, 5.0, 10.0), seed=3):
        """How long until each monitor reports a certificate that shouldn't exist? The monitors differ in how often they look."""
        rng = random.Random(seed)
        self.bring_up(1000, landmark=3600, polls=polls)
        monitors = ["monitor" + (f"-{i + 1}" if i else "") for i in range(len(polls))]
        alerts = lambda m: {a["text"]: a["at"] for a in self.ask(m, "http://127.0.0.1:8080/alerts").get("alerts", [])}
        for m in monitors:
            self.wait(m, lambda: self.ask(m, "http://127.0.0.1:8080/alerts").get("size", 0) >= 1000)
        added = {}
        for i in range(trials):
            time.sleep(rng.uniform(1, 5))
            r = self.ask("ca", "http://127.0.0.1:8081/rogue", {"name": f"rogue-{i}.test"})
            added[f"rogue-{i}.test"] = (r["index"], r["at"])
        for m in monitors:
            self.wait(m, lambda: len(alerts(m)) >= trials)
        published = self.ask("ca", "http://127.0.0.1:8081/published")["published"]
        usable = {n: next(t for size, t in published if size > index) for n, (index, _) in added.items()}
        rows = []
        for poll, m in zip(polls, monitors):
            seen = alerts(m)
            rows.append({"looks_every_seconds": poll, "after_issue": [round(seen[n] - at, 3) for n, (_, at) in added.items()],
                         "after_checkpoint": [round(seen[n] - usable[n], 3) for n in added]})
        return {"trials": trials, "checkpoint_seconds": 1.0, "rows": rows}

    def transcript(self):
        """The logs of all containers, in order of time."""
        lines = [(x["at"], name, x) for name in self.started for x in self.log(name)]
        out = []
        t0 = min((a for a, _, _ in lines), default=0)
        for at, name, x in sorted(lines, key=lambda r: r[0]):
            out.append(f"{at - t0:7.2f}  {name:11} {x['what']}" + "".join(f"  {k}={json.dumps(v)}" for k, v in x.items() if k not in ("at", "what")))
        return "\n".join(out) + "\n"


def record(image, out, work, trials=0, preload=1000):
    """Play the demo, save the record and the log, and always remove the containers."""
    live, out = Live(image, work), Path(out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        result = live.play(preload)
        (out / "live.txt").write_text(live.transcript(), encoding="utf-8", newline="\n")
        (out / "live.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
        if trials:
            live.started = []
            (out / "monitor.json").write_text(json.dumps(live.notice(trials), indent=1) + "\n", encoding="utf-8", newline="\n")
        return result
    except Exception:
        for name in live.started:  # say what the containers said, then fail
            print(f"--- {name}\n" + docker("logs", "--tail", "15", f"{PREFIX}live-{name}", check=False)[-2000:])
        raise
    finally:
        live.clean()
