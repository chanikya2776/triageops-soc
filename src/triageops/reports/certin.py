"""Render a CERT-In-style incident report draft from an incident and its alerts.

CERT-In's April 2022 directions require reporting covered incidents within 6 hours of
noticing them. This draft pre-fills the facts TriageOps knows; a human must verify
every field against CERT-In's current reporting form before anything is submitted.
"""

from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

TEMPLATES = Path(__file__).parent / "templates"

# Rough mapping from ATT&CK tactic to a CERT-In incident category. Review per incident.
TACTIC_TO_CATEGORY = {
    "persistence": "Unauthorised access of IT systems / data",
    "privilege escalation": "Unauthorised access of IT systems / data",
    "credential access": "Unauthorised access of IT systems / data",
    "initial access": "Compromise of critical systems / information",
    "execution": "Malicious code attacks",
    "defense evasion": "Malicious code attacks",
    "discovery": "Targeted scanning / probing of critical networks / systems",
    "command and control": "Malicious code attacks",
    "exfiltration": "Data breach",
    "impact": "Attacks on critical infrastructure / systems",
}
DEFAULT_CATEGORY = "Unauthorised access of IT systems / data"


def category_for(tactic: str | None) -> str:
    return TACTIC_TO_CATEGORY.get((tactic or "").strip().lower(), DEFAULT_CATEGORY)


def render_report(incident: dict, alerts: list[dict], org: dict) -> str:
    env = Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=select_autoescape(enabled_extensions=()),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.get_template("certin_report.md.j2")
    first_seen = min((a["event_time"] for a in alerts if a.get("event_time")), default=None)
    tactic = next((a.get("tactic") for a in alerts if a.get("tactic")), None)
    return template.render(
        incident=incident,
        alerts=alerts,
        org=org,
        category=category_for(tactic),
        first_seen=first_seen,
        generated_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
    )
