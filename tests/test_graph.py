"""Run the full LangGraph flow with fake tools and a fake LLM."""

from triageops.agent import graph as g
from triageops.agent.schemas import TechniqueMapping, TriageVerdict

ALERT = {
    "event_time": "2027-01-12T10:42:07+00:00",
    "host": "lab-ubuntu",
    "rule_id": "5902",
    "rule_level": 8,
    "description": "New user added to the system",
    "user": "art-user",
    "process": "useradd",
    "src_ip": "203.0.113.9",
    "wazuh_mitre_ids": ["T1136"],
    "full_log": "useradd[2241]: new user: name=art-user",
}


class FakeTool:
    def __init__(self, name, result):
        self.name, self.result, self.calls = name, result, []

    async def ainvoke(self, args):
        self.calls.append(args)
        return self.result


async def test_graph_happy_path(monkeypatch):
    siem = FakeTool("query_siem", '{"events": [{"description": "pwsh started"}]}')
    ip = FakeTool("lookup_ip", '{"abuse_score": 90}')

    async def fake_tools():
        return {"query_siem": siem, "lookup_ip": ip}

    async def fake_structured(schema, system, user):
        if schema is TechniqueMapping:
            return TechniqueMapping(
                technique_id="T1136.001", technique_name="Local Account", tactic="Persistence", rationale="r"
            )
        assert "pwsh started" in user  # evidence reaches the verdict step
        return TriageVerdict(verdict="true_positive", severity="medium", confidence=0.85, reason="r")

    monkeypatch.setattr(g, "_tools", fake_tools)
    monkeypatch.setattr(g, "_structured", fake_structured)

    state = await g.build_graph().ainvoke({"alert": ALERT, "errors": []})

    assert siem.calls[0]["host"] == "lab-ubuntu"
    assert ip.calls[0] == {"ip": "203.0.113.9"}
    assert state["evidence"]["ip_reputation"] == {"abuse_score": 90}
    assert state["mapping"]["technique_id"] == "T1136.001"
    assert state["verdict"]["verdict"] == "true_positive"
    assert state["errors"] == []


async def test_graph_escalates_when_llm_fails(monkeypatch):
    async def no_tools():
        raise ConnectionError("mcp down")

    async def broken(schema, system, user):
        raise ValueError("bad json")

    monkeypatch.setattr(g, "_tools", no_tools)
    monkeypatch.setattr(g, "_structured", broken)

    state = await g.build_graph().ainvoke({"alert": ALERT, "errors": []})

    assert state["verdict"]["verdict"] == "needs_human"
    assert len(state["errors"]) == 3
