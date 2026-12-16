"""Draft labels from the attack run log, for you to review by hand.

Alerts on the lab host inside an Atomic test's time window are marked as attacks with
that technique; everything else is marked benign. Always check the draft before using it.

Usage:
  python evals/build_labels.py --run-log lab/run_log.csv --host lab-ubuntu --out evals/labels.csv
"""

import argparse
import csv
import hashlib
from datetime import datetime, timedelta

import httpx


def parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def split_for(alert_id: int, dev_share: float = 0.3) -> str:
    """Stable dev/test split so the same alert always lands in the same set."""
    bucket = int(hashlib.sha256(str(alert_id).encode()).hexdigest(), 16) % 100
    return "dev" if bucket < dev_share * 100 else "test"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-log", default="lab/run_log.csv")
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--host", required=True, help="Wazuh agent name of the lab host")
    ap.add_argument("--slack-seconds", type=int, default=60)
    ap.add_argument("--out", default="evals/labels.csv")
    args = ap.parse_args()

    slack = timedelta(seconds=args.slack_seconds)
    with open(args.run_log, newline="") as f:
        windows = [
            (parse(r["start_utc"]) - slack, parse(r["end_utc"]) + slack, r["technique"])
            for r in csv.DictReader(f)
            if r["kind"] == "attack"
        ]

    alerts = httpx.get(f"{args.api}/alerts", params={"limit": 1000}, timeout=30).json()
    with open(args.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["alert_id", "is_attack", "technique_run", "split", "note"])
        for a in sorted(alerts, key=lambda x: x["id"]):
            t = parse(a["event_time"]) if a.get("event_time") else None
            hit = next(
                (tech for start, end, tech in windows if t and start <= t <= end and a["host"] == args.host),
                None,
            )
            w.writerow([a["id"], 1 if hit else 0, hit or "", split_for(a["id"]), "auto: review me"])
    print(f"wrote {len(alerts)} draft labels to {args.out}")


if __name__ == "__main__":
    main()
