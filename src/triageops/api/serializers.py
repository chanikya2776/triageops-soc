"""Convert ORM rows into plain dicts for JSON responses and reports."""

from triageops.db.models import Alert, Incident


def _iso(value) -> str | None:
    return value.isoformat() if value else None


def alert_out(alert: Alert, include_raw: bool = False) -> dict:
    t = alert.triage
    out = {
        "id": alert.id,
        "received_at": _iso(alert.received_at),
        "event_time": _iso(alert.event_time),
        "host": alert.host,
        "rule_id": alert.rule_id,
        "rule_level": alert.rule_level,
        "description": alert.description,
        "user": alert.user,
        "process": alert.process,
        "src_ip": alert.src_ip,
        "wazuh_mitre_ids": alert.wazuh_mitre_ids,
        "status": alert.status,
        "verdict": t.verdict if t else None,
        "severity": t.severity if t else None,
        "confidence": t.confidence if t else None,
        "technique": t.technique if t else None,
        "technique_name": t.technique_name if t else None,
        "tactic": t.tactic if t else None,
        "reason": t.reason if t else None,
        "next_steps": t.next_steps if t else [],
        "duration_ms": t.duration_ms if t else None,
        "analyst_verdict": alert.feedback.analyst_verdict if alert.feedback else None,
    }
    if include_raw:
        out["evidence"] = t.evidence if t else {}
        out["triage_error"] = t.error if t else None
        out["full_log"] = alert.full_log
        out["raw"] = alert.raw
    return out


def incident_out(incident: Incident) -> dict:
    return {
        "id": incident.id,
        "title": incident.title,
        "alert_ids": incident.alert_ids,
        "severity": incident.severity,
        "status": incident.status,
        "created_at": _iso(incident.created_at),
        "has_report": bool(incident.report_markdown),
        "report_markdown": incident.report_markdown,
    }
