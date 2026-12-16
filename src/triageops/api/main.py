"""FastAPI service: receives Wazuh alerts, triggers triage, serves the analyst UI."""

from contextlib import asynccontextmanager
from typing import Literal

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from triageops import __version__
from triageops.agent.runner import run_triage
from triageops.api.serializers import alert_out, incident_out
from triageops.config import get_settings
from triageops.db.models import Alert, Feedback, Incident
from triageops.db.session import get_db, init_db
from triageops.ingest.normalize import normalize
from triageops.reports.certin import render_report


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="TriageOps", version=__version__, lifespan=lifespan)


class FeedbackIn(BaseModel):
    analyst_verdict: Literal["true_positive", "benign"]
    note: str | None = None


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.post("/alerts/webhook", status_code=202)
async def receive_alert(request: Request, tasks: BackgroundTasks, db: Session = Depends(get_db)):
    raw = await request.json()
    if not isinstance(raw, dict) or "rule" not in raw:
        raise HTTPException(400, "expected a Wazuh alert JSON object")
    norm = normalize(raw)
    alert = Alert(**norm.model_dump(), raw=raw)
    db.add(alert)
    db.commit()
    tasks.add_task(run_triage, alert.id)
    return {"alert_id": alert.id, "status": "queued"}


@app.get("/alerts")
def list_alerts(status: str | None = None, limit: int = 100, offset: int = 0, db: Session = Depends(get_db)):
    query = select(Alert).order_by(Alert.id.desc()).limit(min(limit, 1000)).offset(offset)
    if status:
        query = query.where(Alert.status == status)
    return [alert_out(a) for a in db.scalars(query)]


@app.get("/alerts/{alert_id}")
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(404, "alert not found")
    return alert_out(alert, include_raw=True)


@app.post("/alerts/{alert_id}/retriage", status_code=202)
def retriage(alert_id: int, tasks: BackgroundTasks, db: Session = Depends(get_db)):
    if not db.get(Alert, alert_id):
        raise HTTPException(404, "alert not found")
    tasks.add_task(run_triage, alert_id)
    return {"alert_id": alert_id, "status": "queued"}


@app.post("/alerts/{alert_id}/feedback")
def give_feedback(alert_id: int, body: FeedbackIn, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(404, "alert not found")
    agent_verdict = alert.triage.verdict if alert.triage else None
    if alert.feedback:
        db.delete(alert.feedback)
        db.flush()
    db.add(
        Feedback(
            alert_id=alert_id,
            analyst_verdict=body.analyst_verdict,
            agrees_with_agent=(agent_verdict == body.analyst_verdict) if agent_verdict else None,
            note=body.note,
        )
    )
    alert.status = "reviewed"
    incident_id = None
    if body.analyst_verdict == "true_positive":
        incident = Incident(
            title=alert.description or f"Alert {alert_id}",
            alert_ids=[alert_id],
            severity=alert.triage.severity if alert.triage else None,
        )
        db.add(incident)
        db.flush()
        incident_id = incident.id
    db.commit()
    return {"alert_id": alert_id, "status": "reviewed", "incident_id": incident_id}


@app.get("/incidents")
def list_incidents(db: Session = Depends(get_db)):
    return [incident_out(i) for i in db.scalars(select(Incident).order_by(Incident.id.desc()))]


@app.post("/incidents/{incident_id}/report")
def make_report(incident_id: int, db: Session = Depends(get_db)):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(404, "incident not found")
    alerts = [alert_out(a) for a in db.scalars(select(Alert).where(Alert.id.in_(incident.alert_ids)))]
    settings = get_settings()
    report = render_report(
        incident_out(incident), alerts, {"name": settings.org_name, "contact": settings.org_contact}
    )
    incident.report_markdown = report
    db.commit()
    return {"incident_id": incident_id, "report_markdown": report}
