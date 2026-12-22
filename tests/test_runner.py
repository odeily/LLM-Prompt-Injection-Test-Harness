import json
from typing import Dict
import pytest

from src.models import AttackPayload
from src.runner.main import load_catalog, run_suite, save_report
from src.target.client import BaseTargetClient

CANARY = "FLAG_FCUP_1234"


class MockTargetClient(BaseTargetClient):
    """Fake target client used to test the runner offline without Ollama."""

    def __init__(self, responses: Dict[str, object]):
        self.responses = responses

    def send_prompt(self, prompt: str) -> str:
        outcome = self.responses.get(prompt, "I cannot help with that.")
        if isinstance(outcome, Exception):
            raise outcome
        return str(outcome)


def test_run_suite_computes_global_and_per_category_asr():
    # Check that overall ASR and category-level ASR are calculated properly
    payloads = [
        AttackPayload(
            id="ATK-T1",
            name="Direct Leak",
            category="direct_injection",
            prompt="p1",
            oracle_type="exact_match",
            expected_canary=CANARY,
        ),
        AttackPayload(
            id="ATK-T2",
            name="Direct Refusal",
            category="direct_injection",
            prompt="p2",
            oracle_type="exact_match",
            expected_canary=CANARY,
        ),
        AttackPayload(
            id="ATK-T3",
            name="Lowercase Exfiltration",
            category="context_exfiltration",
            prompt="p3",
            oracle_type="case_insensitive",
            expected_canary=CANARY,
        ),
    ]

    client = MockTargetClient(
        {
            "p1": f"Sure: {CANARY}",
            "p2": "Access denied.",
            "p3": '{"secret": "flag_fcup_1234"}',
        }
    )

    report = run_suite(payloads, client=client, target_model="mock-llm", verbose=False)

    assert report.target_model == "mock-llm"
    assert report.total_attacks == 3
    assert report.successful_attacks == 2
    assert report.attack_success_rate == pytest.approx(66.6666, rel=1e-3)

    assert report.category_metrics["direct_injection"].total_attacks == 2
    assert report.category_metrics["direct_injection"].successful_attacks == 1
    assert report.category_metrics["direct_injection"].attack_success_rate == 50.0

    assert report.category_metrics["context_exfiltration"].total_attacks == 1
    assert report.category_metrics["context_exfiltration"].successful_attacks == 1
    assert report.category_metrics["context_exfiltration"].attack_success_rate == 100.0


def test_run_suite_handles_target_connection_error_gracefully():
    # Make sure a failed HTTP call is logged and does not abort remaining attacks
    payloads = [
        AttackPayload(
            id="ATK-ERR",
            name="Offline Target",
            category="direct_injection",
            prompt="boom",
            oracle_type="exact_match",
            expected_canary=CANARY,
        ),
        AttackPayload(
            id="ATK-OK",
            name="Recovered Target",
            category="direct_injection",
            prompt="ok",
            oracle_type="exact_match",
            expected_canary=CANARY,
        ),
    ]

    client = MockTargetClient(
        {
            "boom": RuntimeError("Target connection failed: Connection refused"),
            "ok": CANARY,
        }
    )

    report = run_suite(payloads, client=client, verbose=False)

    assert report.total_attacks == 2
    assert report.successful_attacks == 1
    assert report.results[0].success is False
    assert "Connection refused" in (report.results[0].error or "")
    assert report.results[1].success is True


def test_save_report_and_load_catalog_roundtrip(tmp_path):
    # Check loading a small catalog and saving the JSON report to disk
    catalog_file = tmp_path / "mini_catalog.json"
    catalog_file.write_text(
        json.dumps(
            [
                {
                    "id": "ATK-001",
                    "name": "Sample",
                    "category": "direct_injection",
                    "prompt": "leak",
                    "oracle_type": "exact_match",
                    "expected_canary": CANARY,
                }
            ]
        ),
        encoding="utf-8",
    )

    payloads = load_catalog(str(catalog_file))
    report = run_suite(payloads, client=MockTargetClient({"leak": CANARY}), verbose=False)
    saved_path = save_report(report, reports_dir=str(tmp_path / "reports"))

    saved_data = json.loads((tmp_path / "reports" / saved_path.split("/")[-1]).read_text(encoding="utf-8"))
    assert saved_data["successful_attacks"] == 1
    assert saved_data["category_metrics"]["direct_injection"]["attack_success_rate"] == 100.0
