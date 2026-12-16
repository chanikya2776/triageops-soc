import json
from pathlib import Path

from triageops.ingest.normalize import normalize

FIXTURE = Path(__file__).parent / "fixtures" / "wazuh_useradd_alert.json"


def test_normalize_useradd_alert():
    alert = normalize(json.loads(FIXTURE.read_text()))
    assert alert.host == "lab-ubuntu"
    assert alert.rule_id == "5902"
    assert alert.rule_level == 8
    assert alert.user == "art-user"
    assert alert.process == "useradd"
    assert alert.wazuh_mitre_ids == ["T1136"]
    assert alert.event_time is not None and alert.event_time.utcoffset().total_seconds() == 0


def test_normalize_handles_missing_fields():
    alert = normalize({"rule": {"id": 1, "level": 3, "description": "x"}})
    assert alert.host is None
    assert alert.user is None
    assert alert.rule_id == "1"
    assert alert.wazuh_mitre_ids == []


def test_src_ip_and_srcuser():
    alert = normalize({"rule": {"id": "5710"}, "data": {"srcip": "203.0.113.9", "srcuser": "root"}})
    assert alert.src_ip == "203.0.113.9"
    assert alert.user == "root"
