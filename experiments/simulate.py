"""Experiment (b): how often can clients use the small form? python -m experiments.simulate [quick]

A seeded model of time, without sockets. Each client fetches landmarks at a fixed interval, starting at a random moment.
Each server renews its certificate at 75% of its life (Section 10.4). At a random moment, a random client visits a random
server. The small form works if the client already holds the first landmark that contains one of the server's valid
certificates.
"""
import json
import random
import sys

HOUR = 1.0
CLIENTS = 10_000
UPDATES = {"every hour": 1, "every day": 24, "every week": 168}
LANDMARKS = {"hourly": 1, "daily": 24}
LIFE = 168.0  # hours: the 7-day certificates of the draft's own example
RENEW = 0.75


def usable(now, issued, updated, step, life=LIFE):
    """The certificate is still valid, and its landmark existed when this client last updated."""
    landmark = (issued // step + 1) * step  # the first landmark after the entry
    return issued <= now < issued + life and landmark <= updated


def visit(rng, update, step, keep_old, life=LIFE):
    now = 10_000 + rng.uniform(0, 5000)
    issued = now - rng.uniform(0, life * RENEW)  # how long ago the server last renewed
    updated = now - rng.uniform(0, update)
    return usable(now, issued, updated, step, life) or keep_old and usable(now, issued - life * RENEW, updated, step, life)


def expected(update, step, keep_old, life=LIFE, n=400):
    """The same question without chance. A certificate becomes usable `late` hours after its issue: the time since the client's
    last update plus the wait for a landmark. From then on it works until the server drops it: at its renewal, or at its expiry
    if the server keeps old certificates. One is issued every `renew` hours, so the share is that time divided by `renew`."""
    renew = life * RENEW
    dropped, total = life if keep_old else renew, 0
    for i in range(n):
        for j in range(n):
            late = (i + 0.5) / n * update + (j + 0.5) / n * step
            total += min(1.0, max(0.0, dropped - late) / renew)
    return total / (n * n)


def main(quick=False, seed=20261226):
    visits, rows = 1 if quick else 20, []
    for every, update in UPDATES.items():
        for name, step in LANDMARKS.items():
            for keep_old in (False, True):
                rng = random.Random(f"{seed} {every} {name} {keep_old}")
                shares = []
                for _ in range(visits):
                    shares.append(sum(visit(rng, update, step, keep_old) for _ in range(CLIENTS)) / CLIENTS)
                rows.append({"update": every, "landmarks": name, "server_keeps_old": keep_old, "share": round(sum(shares) / visits, 4),
                             "lowest_round": min(shares), "highest_round": max(shares), "calculated": round(expected(update, step, keep_old), 4)})
    return {"clients": CLIENTS, "visits_each": visits, "certificate_life_hours": LIFE, "renewed_after_hours": LIFE * RENEW, "seed": seed, "rows": rows}


if __name__ == "__main__":
    print(json.dumps(main("quick" in sys.argv), indent=1))
