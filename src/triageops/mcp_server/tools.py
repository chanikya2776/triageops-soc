"""Plain async functions behind the MCP tools, kept separate so they can be unit-tested."""

import ipaddress
from datetime import datetime, timedelta
from typing import Any

import httpx

from triageops.config import get_settings

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def build_siem_query(host: str, end_time: datetime, minutes: int, size: int = 20) -> dict:
    """OpenSearch query for alerts on one host in the window before an alert."""
    start = end_time - timedelta(minutes=minutes)
    return {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"agent.name": host}},
                    {"range": {"timestamp": {"gte": start.isoformat(), "lte": end_time.isoformat()}}},
                ]
            }
        },
        "_source": ["timestamp", "rule.id", "rule.level", "rule.description", "data", "full_log"],
    }


def summarize_hits(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    events = []
    for hit in hits:
        src = hit.get("_source", {})
        rule = src.get("rule", {})
        data = src.get("data", {}) or {}
        events.append(
            {
                "time": src.get("timestamp"),
                "rule_id": rule.get("id"),
                "level": rule.get("level"),
                "description": rule.get("description"),
                "user": data.get("dstuser") or data.get("srcuser"),
                "src_ip": data.get("srcip"),
                "log": (src.get("full_log") or "")[:300],
            }
        )
    return events


async def query_siem(host: str, end_time: str, minutes: int | None = None) -> dict[str, Any]:
    settings = get_settings()
    minutes = minutes or settings.context_window_minutes
    end = datetime.fromisoformat(end_time.replace("Z", "+00:00"))
    body = build_siem_query(host, end, minutes)
    try:
        async with httpx.AsyncClient(
            verify=settings.wazuh_indexer_verify_tls,
            auth=(settings.wazuh_indexer_user, settings.wazuh_indexer_password),
            timeout=15,
        ) as client:
            resp = await client.post(f"{settings.wazuh_indexer_url}/wazuh-alerts-*/_search", json=body)
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
    except httpx.HTTPError as exc:
        return {"host": host, "window_minutes": minutes, "error": str(exc), "events": []}
    return {"host": host, "window_minutes": minutes, "events": summarize_hits(hits)}


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved)


async def lookup_ip(ip: str) -> dict[str, Any]:
    if not is_public_ip(ip):
        return {"ip": ip, "skipped": "private, loopback or invalid address"}
    settings = get_settings()
    if not settings.abuseipdb_api_key:
        return {"ip": ip, "skipped": "no AbuseIPDB key configured"}
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(
                ABUSEIPDB_URL,
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
    except httpx.HTTPError as exc:
        return {"ip": ip, "error": str(exc)}
    return {
        "ip": ip,
        "abuse_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
    }
