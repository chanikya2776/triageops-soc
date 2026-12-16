"""Streamlit analyst console: alert queue, verdicts with evidence, approve/override, reports."""

import os

import httpx
import pandas as pd
import streamlit as st

API = os.getenv("TRIAGEOPS_API", "http://localhost:8000")
VERDICT_ICON = {"true_positive": "🔴", "needs_human": "🟠", "benign": "🟢", None: "⚪"}

st.set_page_config(page_title="TriageOps", page_icon="🛡️", layout="wide")
st.title("TriageOps analyst console")


def api(method: str, path: str, **kwargs):
    resp = httpx.request(method, f"{API}{path}", timeout=30, **kwargs)
    resp.raise_for_status()
    return resp.json()


queue_tab, incidents_tab = st.tabs(["Alert queue", "Incidents"])

with queue_tab:
    status = st.selectbox("Status", ["all", "new", "triaged", "reviewed"], index=2)
    alerts = api("GET", "/alerts", params={} if status == "all" else {"status": status})
    if not alerts:
        st.info("No alerts yet. Run an Atomic Red Team test in the lab.")
    else:
        df = pd.DataFrame(alerts)
        df["v"] = df["verdict"].map(lambda v: VERDICT_ICON.get(v, "⚪"))
        st.dataframe(
            df[
                [
                    "id",
                    "v",
                    "event_time",
                    "host",
                    "rule_level",
                    "description",
                    "verdict",
                    "confidence",
                    "technique",
                ]
            ],
            hide_index=True,
            width="stretch",
        )
        alert_id = st.selectbox("Open alert", df["id"].tolist())
        a = api("GET", f"/alerts/{alert_id}")

        left, right = st.columns([3, 2])
        with left:
            st.subheader(f"{VERDICT_ICON.get(a['verdict'])} {a['description']}")
            st.write(
                f"**Host:** {a['host']}  |  **User:** {a['user']}  |  **Process:** {a['process']}  "
                f"|  **Rule:** {a['rule_id']} (level {a['rule_level']})"
            )
            st.write(
                f"**Verdict:** {a['verdict']}  |  **Severity:** {a['severity']}  "
                f"|  **Confidence:** {a['confidence']}"
            )
            st.write(f"**ATT&CK:** {a['technique']} {a['technique_name'] or ''} ({a['tactic'] or ''})")
            st.info(a["reason"] or "Triage pending...")
            if a["next_steps"]:
                st.markdown("**Suggested next steps**\n" + "\n".join(f"- {s}" for s in a["next_steps"]))
            if a.get("triage_error"):
                st.warning(f"Triage notes: {a['triage_error']}")
        with right:
            st.markdown("**Analyst decision**")
            note = st.text_input("Note (optional)", key=f"note-{alert_id}")
            c1, c2 = st.columns(2)
            if c1.button("Confirm attack", type="primary", key=f"tp-{alert_id}"):
                r = api(
                    "POST",
                    f"/alerts/{alert_id}/feedback",
                    json={"analyst_verdict": "true_positive", "note": note},
                )
                st.success(f"Saved. Incident {r['incident_id']} created.")
            if c2.button("Mark benign", key=f"bn-{alert_id}"):
                api(
                    "POST",
                    f"/alerts/{alert_id}/feedback",
                    json={"analyst_verdict": "benign", "note": note},
                )
                st.success("Saved as benign.")
            if st.button("Re-run triage", key=f"rt-{alert_id}"):
                api("POST", f"/alerts/{alert_id}/retriage")
                st.info("Queued. Refresh in a few seconds.")

        with st.expander("Evidence gathered by the agent"):
            st.json(a.get("evidence") or {})
        with st.expander("Raw Wazuh alert"):
            st.json(a.get("raw") or {})

with incidents_tab:
    incidents = api("GET", "/incidents")
    if not incidents:
        st.info("No incidents yet. Confirm an attack in the alert queue.")
    for inc in incidents:
        with st.expander(f"INC-{inc['id']:05d}: {inc['title']} ({inc['severity']})"):
            if st.button("Generate CERT-In draft", key=f"rep-{inc['id']}"):
                inc["report_markdown"] = api("POST", f"/incidents/{inc['id']}/report")["report_markdown"]
            if inc.get("report_markdown"):
                st.markdown(inc["report_markdown"])
                st.download_button(
                    "Download Markdown",
                    inc["report_markdown"],
                    file_name=f"INC-{inc['id']:05d}-certin-draft.md",
                    key=f"dl-{inc['id']}",
                )
