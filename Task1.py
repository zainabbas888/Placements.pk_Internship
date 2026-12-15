#!/usr/bin/env python3
"""Deterministic synthetic auth/API security log generator (JSON Lines).

All data is fake. IPs come from private and documentation ranges.
The `label` field is ground truth for testing detections.
"""
import argparse
import json
import random
from datetime import datetime, timedelta, timezone

START = datetime(2026, 1, 15, 8, 0, tzinfo=timezone.utc)
USERS = {f"user{i:02d}": 1000 + i for i in range(1, 21)}
BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) Safari/604.1",
]


def event(t, label, kind, user, ip, method, path, status, agent):
    return {
        "timestamp": t, "event_type": kind, "user": user, "src_ip": ip,
        "method": method, "path": path, "status": status,
        "user_agent": agent, "label": label,
    }


def baseline(rng, n):
    names = list(USERS)
    for _ in range(n):
        user = rng.choice(names)
        uid = USERS[user]
        ip = f"10.0.{uid % 5}.{uid - 990}"  # stable per user
        agent = BROWSERS[uid % len(BROWSERS)]
        t = START + timedelta(seconds=rng.randrange(3600))
        roll = rng.random()
        if roll < 0.15:
            yield event(t, "normal", "auth.login.success", user, ip, "POST", "/api/login", 200, agent)
        elif roll < 0.19:  # benign typo
            yield event(t, "normal", "auth.login.failure", user, ip, "POST", "/api/login", 401, agent)
        else:
            path = rng.choice([f"/api/users/{uid}/profile", f"/api/users/{uid}/orders", "/api/products"])
            yield event(t, "normal", "api.request", user, ip, "GET", path, 200, agent)


def brute_force(rng):
    t = START + timedelta(seconds=rng.randrange(600, 1200))
    for _ in range(30):
        t += timedelta(seconds=rng.randint(1, 3))
        yield event(t, "brute_force", "auth.login.failure", "user07", "203.0.113.45",
                    "POST", "/api/login", 401, "python-requests/2.32")


def password_spray(rng):
    t = START + timedelta(seconds=rng.randrange(1500, 2100))
    for user in USERS:
        t += timedelta(seconds=rng.randint(8, 20))
        yield event(t, "password_spray", "auth.login.failure", user, "198.51.100.23",
                    "POST", "/api/login", 401, "curl/8.5.0")


def idor_probe(rng):
    t = START + timedelta(seconds=rng.randrange(2400, 3200))
    for target in range(1001, 1021):
        if target == USERS["user13"]:
            continue
        t += timedelta(seconds=rng.randint(1, 5))
        # Mostly denied; some 200s simulate a broken access check.
        status = 200 if rng.random() < 0.15 else 403
        yield event(t, "idor_probe", "api.request", "user13", "192.0.2.77",
                    "GET", f"/api/users/{target}/orders", status, "python-requests/2.32")


def generate(seed=42, normal=500):
    rng = random.Random(seed)
    events = list(baseline(rng, normal))
    for scenario in (brute_force, password_spray, idor_probe):
        events.extend(scenario(rng))
    events.sort(key=lambda e: e["timestamp"])
    for i, e in enumerate(events, 1):
        e["timestamp"] = e["timestamp"].strftime("%Y-%m-%dT%H:%M:%SZ")
        e["event_id"] = f"evt-{i:05d}"
    return events


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--normal", type=int, default=500, help="number of baseline events")
    p.add_argument("--out", default="-", help="output file, - for stdout")
    args = p.parse_args()
    text = "".join(json.dumps(e) + "\n" for e in generate(args.seed, args.normal))
    if args.out == "-":
        print(text, end="")
    else:
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


if __name__ == "__main__":
    main()