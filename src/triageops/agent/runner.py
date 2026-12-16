"""Run the graph for one stored alert and save the result."""

import time
from datetime import UTC, datetime

from sqlalchemy import select

from triageops.agent.graph import triage_graph
from triageops.config import get_settings
from triageops.db.models import Alert, TriageResult
from triageops.db.session import SessionLocal


def alert_to_state(alert: Alert) -> dict:
    return {
        "event_time": (alert.event_time or alert.received_at or datetime.now(UTC)).isoformat(),
        "host": alert.host,
        "rule_id": alert.rule_id,
        "rule_level": alert.rule_level,
        "description": alert.description,
        "user": alert.user,
        "process": alert.process,
        "src_ip": alert.src_ip,
        "wazuh_mitre_ids": alert.wazuh_mitre_ids,
        "full_log": alert.full_log,
    }


async def run_triage(alert_id: int) -> None:
    with SessionLocal() as db:
        alert = db.get(Alert, alert_id)
        if alert is None:
            return
        state_in = {"alert": alert_to_state(alert), "errors": []}

    started = time.perf_counter()
    state = await triage_graph.ainvoke(state_in)
    duration_ms = int((time.perf_counter() - started) * 1000)

    verdict = state.get("verdict", {})
    mapping = state.get("mapping", {})
    with SessionLocal() as db:
        existing = db.scalar(select(TriageResult).where(TriageResult.alert_id == alert_id))
        if existing:
            db.delete(existing)
            db.flush()
        db.add(
            TriageResult(
                alert_id=alert_id,
                verdict=verdict.get("verdict", "needs_human"),
                severity=verdict.get("severity"),
                confidence=verdict.get("confidence"),
                technique=mapping.get("technique_id"),
                technique_name=mapping.get("technique_name"),
                tactic=mapping.get("tactic"),
                reason=verdict.get("reason"),
                next_steps=verdict.get("next_steps", []),
                evidence=state.get("evidence", {}),
                model=get_settings().llm_model,
                duration_ms=duration_ms,
                error="; ".join(state.get("errors", [])) or None,
            )
        )
        alert = db.get(Alert, alert_id)
        if alert and alert.status == "new":
            alert.status = "triaged"
        db.commit()
