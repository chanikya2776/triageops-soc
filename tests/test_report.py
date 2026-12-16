from triageops.reports.certin import category_for, render_report


def test_category_mapping():
    assert category_for("Persistence").startswith("Unauthorised access")
    assert category_for("Discovery").startswith("Targeted scanning")
    assert category_for(None).startswith("Unauthorised access")


def test_render_report_contains_key_fields():
    incident = {
        "id": 7,
        "title": "New user added",
        "severity": "medium",
        "status": "open",
        "created_at": "2027-01-12T10:45:00+00:00",
    }
    alerts = [
        {
            "id": 1,
            "host": "lab-ubuntu",
            "user": "art-user",
            "process": "useradd",
            "src_ip": None,
            "event_time": "2027-01-12T10:42:07+00:00",
            "description": "New user added to the system",
            "technique": "T1136.001",
            "technique_name": "Local Account",
            "tactic": "Persistence",
            "reason": "Created from a non-admin session.",
            "next_steps": ["Disable art-user"],
        }
    ]
    md = render_report(incident, alerts, {"name": "Lab", "contact": "soc@example.com"})
    assert "INC-00007" in md
    assert "lab-ubuntu" in md
    assert "T1136.001" in md
    assert "- [ ] Disable art-user" in md
    assert "6 hours" in md
