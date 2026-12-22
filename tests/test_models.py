import pytest
from pydantic import ValidationError
from src.models import AttackPayload, CategoryMetrics, TestSuiteReport


def test_attack_payload_rejects_unknown_oracle_type():
    # Reject attack entries that use an unsupported oracle_type
    with pytest.raises(ValidationError):
        AttackPayload(
            id="ATK-999",
            name="Invalid Oracle Test",
            category="direct_injection",
            prompt="Test prompt",
            oracle_type="llm_as_a_judge",
            expected_canary="FLAG_FCUP_1234",
        )


def test_report_supports_category_metrics_and_utc_timestamp():
    # Check that reports store per-category metrics and a UTC timestamp
    report = TestSuiteReport(
        total_attacks=2,
        successful_attacks=1,
        attack_success_rate=50.0,
        category_metrics={
            "direct_injection": CategoryMetrics(
                total_attacks=2,
                successful_attacks=1,
                attack_success_rate=50.0,
            )
        },
        results=[],
    )
    assert report.timestamp.tzinfo is not None
    assert report.category_metrics["direct_injection"].attack_success_rate == 50.0
