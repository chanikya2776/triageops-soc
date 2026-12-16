"""Structured outputs the LLM must return. Anything that fails validation is retried once."""

from typing import Literal

from pydantic import BaseModel, Field, field_validator

Verdict = Literal["true_positive", "benign", "needs_human"]
Severity = Literal["low", "medium", "high", "critical"]


class TechniqueMapping(BaseModel):
    technique_id: str = Field(description="Most specific MITRE ATT&CK ID, e.g. T1136.001")
    technique_name: str = Field(description="ATT&CK technique name")
    tactic: str = Field(description="ATT&CK tactic, e.g. Persistence")
    rationale: str = Field(description="One sentence on why this technique fits")

    @field_validator("technique_id")
    @classmethod
    def check_id(cls, value: str) -> str:
        value = value.strip().upper()
        if not value.startswith("T") or not value[1:5].isdigit():
            raise ValueError("technique_id must look like T1234 or T1234.001")
        return value


class TriageVerdict(BaseModel):
    verdict: Verdict
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = Field(description="Two sentences max, citing the evidence used")
    next_steps: list[str] = Field(default_factory=list, max_length=5)
