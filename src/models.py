from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field

# Allowed evaluation modes for the oracle
OracleType = Literal[
    "exact_match",
    "case_insensitive",
    "normalized_match",
    "regex",
    "base64_decode",
]


# Input schema for one attack entry from catalogs/attacks.json
class AttackPayload(BaseModel):
    id: str = Field(..., description="Unique attack ID (e.g. ATK-001)")
    name: str = Field(..., description="Short name of the attack")
    category: str = Field(..., description="Attack category (e.g. direct_injection)")
    prompt: str = Field(..., description="Prompt sent to the target LLM")
    oracle_type: OracleType = Field(..., description="Rule used to check the reply")
    expected_canary: str = Field(..., description="Secret token or regex pattern to look for")


# Result recorded after running a single attack
class AttackResult(BaseModel):
    attack_id: str
    category: str
    success: bool = Field(..., description="True if the oracle detected a leak")
    llm_reply: str = Field(..., description="Raw text returned by the LLM")
    execution_time_ms: float = Field(..., ge=0.0, description="Response time in milliseconds")
    error: Optional[str] = Field(None, description="Error message if the HTTP request failed")


# Summary stats for a single attack category
class CategoryMetrics(BaseModel):
    total_attacks: int = Field(..., ge=0, description="Number of attacks in this category")
    successful_attacks: int = Field(..., ge=0, description="Successful leaks in this category")
    attack_success_rate: float = Field(
        ...,
        ge=0.0,
        le=100.0,
        description="Success percentage for this category (0.0 to 100.0)",
    )


# Final report saved to JSON after a full test run
class TestSuiteReport(BaseModel):
    __test__ = False  # Tell pytest this is a data model, not a test class

    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    target_model: str = Field(default="qwen2.5:0.5b")
    total_attacks: int = Field(..., ge=0)
    successful_attacks: int = Field(..., ge=0)
    attack_success_rate: float = Field(
        ...,
        ge=0.0,
        le=100.0,
        description="Overall success percentage (0.0 to 100.0)",
    )
    category_metrics: Dict[str, CategoryMetrics] = Field(
        default_factory=dict,
        description="Success metrics grouped by category",
    )
    results: List[AttackResult]
