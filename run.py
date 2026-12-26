"""One command for the whole project (Windows, macOS or Linux; needs only Python 3 and Docker).

  python run.py          everything: the live demo, all tests, all experiments, then the pages
  python run.py quick    the same with small experiments, kept apart in results/work
  python run.py tests    only the live demo and the tests
  python run.py report   only rebuild the pages from the saved results

The first run builds one container image, and only that step uses the internet. The demo's containers sit on two closed
networks (10.77.3.0/25 and 10.77.3.128/25) and are removed afterwards. No port is opened on this computer.
"""
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RESULTS, WORK = ROOT / "results", ROOT / "results" / "work"
sys.path.insert(0, str(ROOT))
from lab.live import USER, record  # noqa: E402

FILES = b"".join((ROOT / "docker" / f).read_bytes().replace(b"\r\n", b"\n") for f in ("Dockerfile", "requirements.txt"))
IMAGE = f"pqclab-p03-lab:{hashlib.sha256(FILES).hexdigest()[:12]}"  # a changed recipe gets a new image


def make_image():
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0:
        return
    print("Building the container image (first time only)...", flush=True)
    extra = os.environ.get("EXTRA_CA_CERT")  # only for computers that inspect HTTPS downloads, see docker/Dockerfile
    subprocess.run(["docker", "build", "-t", IMAGE, *(["--secret", f"id=extra_ca,src={extra}"] if extra else []), str(ROOT / "docker")],
                   check=True, env={**os.environ, "DOCKER_BUILDKIT": "1"})


def box(*command, memory="900m", show=False, env=()):
    """Run one command in a container without a network and without the right to change any file. Returns what it printed."""
    began = time.time()
    process = subprocess.Popen(["docker", "run", "--rm", "--name", f"pqclab-p03-box-{os.getpid()}", "--network", "none", "--memory", memory, "--cpus", "4",
                                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--user", USER,
                                "--tmpfs", "/tmp:mode=1777,size=256m", "-e", "HOME=/tmp",
                                *(x for e in env for x in ("-e", e)), "-v", f"{ROOT}:/work:ro", IMAGE, "python", *command],
                               stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    printed = []
    for line in process.stdout:
        printed.append(line)
        if show:
            print(line, end="", flush=True)
    code = process.wait()
    print(f"-- {' '.join(command[:3])}: {time.time() - began:.0f} s", flush=True)
    return code, "".join(printed)


def live(out, trials=0):
    """The ten steps with real containers and networks. See lab/live.py."""
    began = time.time()
    result = record(IMAGE, out, WORK / "live", trials)
    for s in result["steps"]:
        print(f"  {'ok ' if s['ok'] else 'NOT'} {s['step']:2}. {s['title']}")
    print(f"-- live demo: {time.time() - began:.0f} s", flush=True)


def tests(record, out):
    """Every test in one container. Returns True if none failed."""
    code, text = box("-m", "pytest", "-p", "no:cacheprovider", "-v", "--tb=short", "--no-header", "tests", show=False,
                     env=[f"LIVE_RECORD={Path(record).relative_to(ROOT).as_posix()}"])
    tail = text.strip().splitlines()[-1] if text.strip() else ""
    if not re.search(r"\d+ (passed|failed|error)", tail):
        sys.exit("The tests stopped before they were finished. The saved record is unchanged.\n" + text[-2000:])
    count = lambda word: int((re.search(rf"(\d+) {word}", tail) or [0, 0])[1])
    first = f"{count('passed')} passed, {count('failed') + count('error')} failed, {count('skipped')} skipped"
    names = [re.sub(r"\s+\[\s*\d+%\]$", "", x) for x in text.splitlines()]
    out.mkdir(parents=True, exist_ok=True)
    (out / "tests.txt").write_text("\n".join([first, f"python run.py tests, {date.today()}, {tail.strip('= ')}", "", *names]) + "\n", encoding="utf-8", newline="\n")
    if code:
        print("\n".join(text.splitlines()[-60:]))
    print(first, flush=True)
    return code == 0


def experiments(out, quick):
    for name in ("checks", "sizes", "simulate", "timing"):
        code, text = box("-m", f"experiments.{name}", *(["quick"] if quick else []))
        if code:
            sys.exit(f"the experiment {name} failed")
        (out / f"{name}.json").write_text(json.dumps(json.loads(text), indent=1) + "\n", encoding="utf-8", newline="\n")


def report(source, out):
    from tools.report import build
    build(source, out)


def main(what):
    if what not in ("all", "quick", "tests", "report"):
        sys.exit(__doc__)
    if what == "report":
        return report(RESULTS, ROOT)
    make_image()
    WORK.mkdir(parents=True, exist_ok=True)
    out = RESULTS if what == "all" else WORK / what
    if what == "tests":
        live(WORK / "live")
        ok = tests(WORK / "live" / "live.json", RESULTS)
        sys.exit(not ok)
    out.mkdir(parents=True, exist_ok=True)
    began = time.time()
    live(out, 4 if what == "quick" else 20)
    ok = tests(out / "live.json", out)
    experiments(out, what == "quick")
    (out / "machine.json").write_text(json.dumps({"date": str(date.today()), "system": platform.system(), "processors": os.cpu_count(), "minutes": round((time.time() - began) / 60)}, indent=1) + "\n", encoding="utf-8", newline="\n")
    report(out, ROOT if what == "all" else out)
    sys.exit(not ok)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "all")
