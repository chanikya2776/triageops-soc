from datetime import UTC, datetime

from triageops.mcp_server.tools import build_siem_query, is_public_ip, summarize_hits


def test_siem_query_window():
    q = build_siem_query("lab-ubuntu", datetime(2027, 1, 12, 10, 42, tzinfo=UTC), 15)
    rng = q["query"]["bool"]["filter"][1]["range"]["timestamp"]
    assert rng["gte"].startswith("2027-01-12T10:27")
    assert q["query"]["bool"]["filter"][0] == {"term": {"agent.name": "lab-ubuntu"}}


def test_summarize_hits():
    hits = [
        {
            "_source": {
                "timestamp": "t",
                "rule": {"id": "1", "level": 3, "description": "d"},
                "data": {"srcuser": "bob"},
                "full_log": "x" * 500,
            }
        }
    ]
    out = summarize_hits(hits)
    assert out[0]["user"] == "bob" and len(out[0]["log"]) == 300


def test_public_ip_filter():
    assert is_public_ip("8.8.8.8")
    assert not is_public_ip("10.0.0.5")
    assert not is_public_ip("127.0.0.1")
    assert not is_public_ip("not-an-ip")
