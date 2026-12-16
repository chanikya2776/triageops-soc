"""Evaluation metrics: TriageOps vs a Wazuh rule-level baseline.

An alert counts as "escalated" by the agent when its verdict is true_positive or
needs_human, because both put it in front of an analyst. Missing an attack means the
agent closed it as benign.
"""

from dataclasses import dataclass
from statistics import median

ESCALATED = {"true_positive", "needs_human"}


@dataclass
class LabeledResult:
    alert_id: int
    is_attack: bool
    technique_run: str | None
    rule_level: int | None
    verdict: str | None
    technique: str | None
    duration_ms: int | None = None


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def technique_match(predicted: str | None, actual: str | None) -> tuple[bool, bool]:
    """Return (exact match, parent technique match), e.g. T1136.001 vs T1136."""
    if not predicted or not actual:
        return False, False
    p, a = predicted.strip().upper(), actual.strip().upper()
    return p == a, p.split(".")[0] == a.split(".")[0]


def compute_metrics(rows: list[LabeledResult], level_threshold: int = 7) -> dict:
    attacks = [r for r in rows if r.is_attack]
    benign = [r for r in rows if not r.is_attack]

    agent_tp = sum(1 for r in attacks if r.verdict in ESCALATED)
    agent_closed_benign = sum(1 for r in benign if r.verdict == "benign")
    base_tp = sum(1 for r in attacks if (r.rule_level or 0) >= level_threshold)
    base_closed_benign = sum(1 for r in benign if (r.rule_level or 0) < level_threshold)

    exact = parent = 0
    for r in attacks:
        e, p = technique_match(r.technique, r.technique_run)
        exact += e
        parent += p

    durations = [r.duration_ms for r in rows if r.duration_ms is not None]

    return {
        "n_total": len(rows),
        "n_attacks": len(attacks),
        "n_benign": len(benign),
        "level_threshold": level_threshold,
        "agent": {
            "recall": _ratio(agent_tp, len(attacks)),
            "benign_closed_rate": _ratio(agent_closed_benign, len(benign)),
            "missed_attacks": [r.alert_id for r in attacks if r.verdict not in ESCALATED],
            "needs_human": sum(1 for r in rows if r.verdict == "needs_human"),
        },
        "baseline": {
            "recall": _ratio(base_tp, len(attacks)),
            "benign_closed_rate": _ratio(base_closed_benign, len(benign)),
        },
        "attack_accuracy_exact": _ratio(exact, len(attacks)),
        "attack_accuracy_parent": _ratio(parent, len(attacks)),
        "median_triage_seconds": round(median(durations) / 1000, 2) if durations else None,
    }


def to_markdown(m: dict) -> str:
    def pct(v):
        return "n/a" if v is None else f"{v * 100:.1f}%"

    return "\n".join(
        [
            "# TriageOps evaluation results",
            "",
            f"Alerts: {m['n_total']} ({m['n_attacks']} attack, {m['n_benign']} benign). "
            f"Baseline: Wazuh rule level >= {m['level_threshold']} counts as an attack.",
            "",
            "| Metric | Rule-only baseline | TriageOps |",
            "| --- | --- | --- |",
            f"| Recall (attacks escalated) | {pct(m['baseline']['recall'])} | {pct(m['agent']['recall'])} |",
            f"| Benign alerts closed | {pct(m['baseline']['benign_closed_rate'])} "
            f"| {pct(m['agent']['benign_closed_rate'])} |",
            "",
            f"- ATT&CK accuracy: {pct(m['attack_accuracy_exact'])} exact, "
            f"{pct(m['attack_accuracy_parent'])} at parent-technique level",
            f"- Sent to a human (needs_human): {m['agent']['needs_human']}",
            f"- Missed attacks (alert IDs): {m['agent']['missed_attacks'] or 'none'}",
            f"- Median triage time: {m['median_triage_seconds']} s",
            "",
        ]
    )
