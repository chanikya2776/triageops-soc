# TriageOps

**AI-assisted SOC alert triage for Wazuh.** TriageOps receives Wazuh alerts, investigates each one with a LangGraph agent that calls SIEM and threat-intel tools over MCP, maps it to MITRE ATT&CK, and returns a verdict with evidence. An analyst approves or overrides every decision, and confirmed incidents get a CERT-In-format report draft.

> TriageOps only recommends. It never blocks, isolates or deletes anything on its own.

## How it works

```mermaid
flowchart LR
    A[Atomic Red Team test] --> B[Linux host<br/>Wazuh agent]
    B --> C[Wazuh manager<br/>rules + levels]
    C -- custom integration --> D[FastAPI webhook<br/>normalize + store]
    D --> E
    subgraph Agent[LangGraph agent]
        E[Enrich] --> F[Map ATT&CK] --> G[Verdict]
    end
    E <-- MCP --> T[MCP tools<br/>query_siem, lookup_ip]
    G --> H[Analyst review<br/>Streamlit]
    H --> I[CERT-In draft]
```

1. **Enrich:** pulls alerts on the same host from the preceding 15 minutes (`query_siem`) and checks any public source IP on AbuseIPDB (`lookup_ip`).
2. **Map ATT&CK:** narrows Wazuh's technique tag to the most specific sub-technique the log supports.
3. **Verdict:** `true_positive`, `benign` or `needs_human`, with severity, confidence, a short evidence-based reason and next steps. Output is validated with Pydantic; invalid output is retried once, then escalated.

Low-confidence verdicts (below `CONFIDENCE_THRESHOLD`) are always sent to a human, and alert fields are treated as untrusted data in every prompt.

## Results

Evaluated on labeled alerts from Atomic Red Team runs and scripted admin activity, against a rule-only baseline (Wazuh level ≥ 7 = attack). Full output: [`evals/results.md`](evals/results.md).

| Metric | Rule-only baseline | TriageOps |
| --- | --- | --- |
| Recall (attacks escalated) | _pending_ | _pending_ |
| Benign alerts closed | _pending_ | _pending_ |
| ATT&CK accuracy (exact / parent) | n/a | _pending_ |
| Median triage time | n/a | _pending_ |

## Quick start

Requirements: Docker, a running Wazuh 4.x single-node deployment ([lab setup](lab/README.md)), an OpenAI-compatible LLM key, and optionally an AbuseIPDB key.

```bash
cp .env.example .env          # fill in LLM, Wazuh indexer and AbuseIPDB settings
docker compose up --build     # API :8000, MCP tools :8001, UI :8501, Postgres
```

Then point Wazuh at the webhook ([lab/README.md](lab/README.md#3-connect-wazuh-to-triageops)), run an Atomic test, and open http://localhost:8501.

Local development without Docker:

```bash
uv sync
uv run uvicorn triageops.api.main:app --reload       # API
uv run python -m triageops.mcp_server.server         # MCP tools
uv run streamlit run ui/app.py                       # UI
uv run pytest && uv run ruff check .
```

## API

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | `/alerts/webhook` | Receive a Wazuh alert, store it, queue triage |
| GET | `/alerts` | List alerts (filter with `?status=`) |
| GET | `/alerts/{id}` | Alert with verdict, evidence and raw JSON |
| POST | `/alerts/{id}/retriage` | Re-run triage (after prompt or model changes) |
| POST | `/alerts/{id}/feedback` | Analyst confirms attack or marks benign |
| GET | `/incidents` | List incidents |
| POST | `/incidents/{id}/report` | Generate the CERT-In draft |

## Evaluation

```bash
pwsh lab/run_atomics.ps1 -Rounds 3        # on the lab host: attacks + time windows
./lab/benign_activity.sh 3                # on the lab host: normal admin noise
uv run python evals/build_labels.py --host lab-ubuntu --run-log lab/run_log.csv
# review evals/labels.csv by hand, then:
uv run python evals/run_eval.py --split test
```

Prompts are tuned on the `dev` split only; the `test` split is held back for the reported numbers.

## Project structure

```
src/triageops/
  api/          FastAPI app and serializers
  ingest/       Wazuh alert normalization
  agent/        LangGraph graph, prompts, Pydantic schemas, runner
  mcp_server/   MCP tools: query_siem, lookup_ip
  db/           SQLAlchemy models and session
  reports/      CERT-In report template and renderer
  eval/         evaluation metrics
ui/             Streamlit analyst console
lab/            Wazuh integration, Atomic runner, benign activity script
evals/          labeling and evaluation scripts, results
docs/           threat model
tests/          unit tests
```

## Detection gaps

Techniques from `lab/techniques.md` that produced no Wazuh alert with default rules: _to be filled after lab runs_.

## Limitations and next steps

- Single lab host and Linux-only techniques; Windows + Sysmon is the next lab addition.
- Triage runs as a FastAPI background task; a queue (Celery/Redis) is needed at production volumes.
- The CERT-In report is a draft for a human to verify, not a submission.
- Planned: vulnerability context from a prioritization service as a third MCP tool, and an LLM security gateway in front of the agent.

## License

MIT, see [LICENSE](LICENSE).
