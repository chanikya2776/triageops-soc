"""Turn a raw Wazuh alert into the small, flat schema the agent works with."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

# Wazuh puts the acting user in different fields depending on the decoder.
_USER_FIELDS = ("dstuser", "srcuser", "user", "uid")


class NormalizedAlert(BaseModel):
    event_time: datetime | None = None
    host: str | None = None
    rule_id: str | None = None
    rule_level: int | None = None
    description: str | None = None
    user: str | None = None
    process: str | None = None
    src_ip: str | None = None
    wazuh_mitre_ids: list[str] = Field(default_factory=list)
    full_log: str | None = None


def _first(data: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = data.get(key)
        if value not in (None, ""):
            return str(value)
    return None


def _parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    text = str(value)
    # Wazuh uses "2027-01-12T10:42:07.123+0000"; fromisoformat needs "+00:00".
    if len(text) >= 5 and text[-5] in "+-" and text[-3] != ":":
        text = f"{text[:-2]}:{text[-2:]}"
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def normalize(raw: dict[str, Any]) -> NormalizedAlert:
    rule = raw.get("rule") or {}
    agent = raw.get("agent") or {}
    data = raw.get("data") or {}
    audit = data.get("audit") or {}
    predecoder = raw.get("predecoder") or {}
    decoder = raw.get("decoder") or {}
    mitre = rule.get("mitre") or {}

    process = (
        predecoder.get("program_name") or audit.get("exe") or audit.get("command") or decoder.get("name")
    )
    user = _first(data, _USER_FIELDS) or _first(audit, ("auid", "euid"))
    level = rule.get("level")

    return NormalizedAlert(
        event_time=_parse_time(raw.get("timestamp")),
        host=agent.get("name"),
        rule_id=str(rule["id"]) if rule.get("id") is not None else None,
        rule_level=int(level) if level is not None else None,
        description=rule.get("description"),
        user=user,
        process=str(process) if process else None,
        src_ip=data.get("srcip"),
        wazuh_mitre_ids=[str(t) for t in mitre.get("id", [])],
        full_log=(raw.get("full_log") or "")[:4000] or None,
    )
