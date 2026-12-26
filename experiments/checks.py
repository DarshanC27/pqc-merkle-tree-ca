"""Every attack against the intact code, and against copies in which one check was deleted. python -m experiments.checks"""
import json

import mtc
from tests import attacks, mutants


def main():
    intact = {n: attacks.run(n, mtc) for n in attacks.ATTACKS}
    rows = []
    for check, file in mutants.checks().items():
        weak = mutants.without(check)
        got = [n for n in attacks.ATTACKS if not attacks.run(n, weak)[0]]
        rows.append({"check": check, "file": file, "gets_through": got, "aimed_at_it": [n for n, a in attacks.ATTACKS.items() if a["check"] == check]})
    listed = [{"name": n, "title": a["title"], "kind": a["kind"], "victim": a["victim"], "refused": intact[n][0], "reason": intact[n][1]} for n, a in attacks.ATTACKS.items()]
    return {"attacks": listed, "refused": sum(a["refused"] for a in listed), "checks": rows}


if __name__ == "__main__":
    print(json.dumps(main(), indent=1))
