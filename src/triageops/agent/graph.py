"""Three-step LangGraph triage flow: enrich -> map_attack -> verdict.

Enrichment calls the MCP tools deterministically (always query the SIEM, look up the
IP only when there is one), so every alert gets the same investigation. The two LLM
steps return validated Pydantic objects; a failed parse is retried once and then the
alert is escalated to a human.
"""

import json
import logging
from typing import Any, TypedDict

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, ValidationError

from triageops.agent import prompts
from triageops.agent.schemas import TechniqueMapping, TriageVerdict
from triageops.config import get_settings

log = logging.getLogger(__name__)


class TriageState(TypedDict, total=False):
    alert: dict[str, Any]
    evidence: dict[str, Any]
    mapping: dict[str, Any]
    verdict: dict[str, Any]
    errors: list[str]


def _llm() -> ChatOpenAI:
    s = get_settings()
    return ChatOpenAI(model=s.llm_model, api_key=s.llm_api_key, base_url=s.llm_base_url, temperature=0)


async def _structured(schema: type[BaseModel], system: str, user: str) -> BaseModel:
    """Call the LLM for a structured object, retrying once on invalid output."""
    method = get_settings().llm_structured_method
    chain = _llm().with_structured_output(schema, method=method)
    messages = [SystemMessage(system), HumanMessage(user)]
    last_error: Exception | None = None
    for _ in range(2):
        try:
            result = await chain.ainvoke(messages)
            if isinstance(result, dict):
                result = schema.model_validate(result)
            return result
        except (ValidationError, ValueError, json.JSONDecodeError) as exc:
            last_error = exc
            messages.append(HumanMessage(f"Your last answer was invalid ({exc}). Return valid output."))
    raise ValueError(f"LLM output invalid after retry: {last_error}")


async def _tools() -> dict[str, Any]:
    """Load MCP tools by name. Imported lazily so tests don't need a running server."""
    from langchain_mcp_adapters.client import MultiServerMCPClient

    client = MultiServerMCPClient(
        {"triageops": {"url": get_settings().mcp_url, "transport": "streamable_http"}}
    )
    return {tool.name: tool for tool in await client.get_tools()}


def _as_data(result: Any) -> Any:
    """MCP tool results arrive as JSON text (or a list of content parts); decode when possible."""
    if isinstance(result, tuple):
        result = result[0]
    if isinstance(result, list) and result and isinstance(result[0], dict) and "text" in result[0]:
        result = result[0]["text"]
    if isinstance(result, str):
        try:
            return json.loads(result)
        except json.JSONDecodeError:
            return result
    return result


async def enrich(state: TriageState) -> TriageState:
    alert = state["alert"]
    evidence: dict[str, Any] = {}
    errors = list(state.get("errors", []))
    try:
        tools = await _tools()
        if alert.get("host") and alert.get("event_time"):
            evidence["siem_context"] = _as_data(
                await tools["query_siem"].ainvoke({"host": alert["host"], "end_time": alert["event_time"]})
            )
        if alert.get("src_ip"):
            evidence["ip_reputation"] = _as_data(await tools["lookup_ip"].ainvoke({"ip": alert["src_ip"]}))
    except Exception as exc:  # tools are best-effort; triage continues without them
        log.warning("enrichment failed: %s", exc)
        errors.append(f"enrich: {exc}")
    return {"evidence": evidence, "errors": errors}


async def map_attack(state: TriageState) -> TriageState:
    errors = list(state.get("errors", []))
    try:
        mapping = await _structured(TechniqueMapping, prompts.MAP_SYSTEM, prompts.alert_block(state["alert"]))
        return {"mapping": mapping.model_dump(), "errors": errors}
    except Exception as exc:
        errors.append(f"map_attack: {exc}")
        return {"mapping": {}, "errors": errors}


async def decide(state: TriageState) -> TriageState:
    errors = list(state.get("errors", []))
    user = "\n\n".join(
        [
            prompts.alert_block(state["alert"]),
            "<attack_mapping>\n" + json.dumps(state.get("mapping", {})) + "\n</attack_mapping>",
            "<evidence>\n" + json.dumps(state.get("evidence", {}), default=str)[:6000] + "\n</evidence>",
        ]
    )
    try:
        verdict = (await _structured(TriageVerdict, prompts.VERDICT_SYSTEM, user)).model_dump()
    except Exception as exc:
        errors.append(f"verdict: {exc}")
        verdict = {
            "verdict": "needs_human",
            "severity": "medium",
            "confidence": 0.0,
            "reason": "Automatic triage failed; escalated for manual review.",
            "next_steps": ["Review the alert manually"],
        }
    verdict = apply_confidence_gate(verdict, get_settings().confidence_threshold)
    return {"verdict": verdict, "errors": errors}


def apply_confidence_gate(verdict: dict[str, Any], threshold: float) -> dict[str, Any]:
    """Low-confidence decisions go to a human instead of being auto-closed or auto-raised."""
    if verdict.get("verdict") != "needs_human" and verdict.get("confidence", 0) < threshold:
        verdict = {**verdict, "verdict": "needs_human"}
        verdict["reason"] = f"{verdict.get('reason', '')} (confidence below {threshold})".strip()
    return verdict


def build_graph():
    graph = StateGraph(TriageState)
    graph.add_node("enrich", enrich)
    graph.add_node("map_attack", map_attack)
    graph.add_node("verdict", decide)
    graph.add_edge(START, "enrich")
    graph.add_edge("enrich", "map_attack")
    graph.add_edge("map_attack", "verdict")
    graph.add_edge("verdict", END)
    return graph.compile()


triage_graph = build_graph()
