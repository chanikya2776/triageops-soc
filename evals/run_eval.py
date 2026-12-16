"""Score TriageOps against labeled alerts.

Usage:
  python evals/run_eval.py --labels evals/labels.csv --split test
  python evals/run_eval.py --labels evals/labels.csv --split test --retriage

labels.csv columns: alert_id,is_attack,technique_run,split,note
"""

import argparse
import csv
import time
from pathlib import Path

import httpx

from triageops.eval.metrics import LabeledResult, compute_metrics, to_markdown


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", default="evals/labels.csv")
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--split", default="test", help="dev, test or all")
    ap.add_argument("--level-threshold", type=int, default=7)
    ap.add_argument("--retriage", action="store_true", help="re-run triage before scoring")
    ap.add_argument("--out", default="evals/results.md")
    args = ap.parse_args()

    with open(args.labels, newline="") as f:
        labels = [r for r in csv.DictReader(f) if args.split == "all" or r["split"] == args.split]
    if not labels:
        raise SystemExit("no labeled rows for that split")

    with httpx.Client(base_url=args.api, timeout=30) as client:
        if args.retriage:
            for row in labels:
                client.post(f"/alerts/{row['alert_id']}/retriage").raise_for_status()
            print(f"re-triage queued for {len(labels)} alerts; waiting for results...")
            time.sleep(max(10, len(labels) * 2))

        rows = []
        for row in labels:
            a = client.get(f"/alerts/{row['alert_id']}").raise_for_status().json()
            rows.append(
                LabeledResult(
                    alert_id=int(row["alert_id"]),
                    is_attack=row["is_attack"].strip() == "1",
                    technique_run=row.get("technique_run") or None,
                    rule_level=a.get("rule_level"),
                    verdict=a.get("verdict"),
                    technique=a.get("technique"),
                    duration_ms=a.get("duration_ms"),
                )
            )

    metrics = compute_metrics(rows, args.level_threshold)
    report = to_markdown(metrics)
    Path(args.out).write_text(report)
    print(report)


if __name__ == "__main__":
    main()
