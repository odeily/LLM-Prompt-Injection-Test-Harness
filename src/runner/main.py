import argparse
import json
import os
import time
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional

from src.models import AttackPayload, AttackResult, CategoryMetrics, TestSuiteReport
from src.oracle.evaluator import OracleEvaluator
from src.target.client import BaseTargetClient, HttpTargetClient


def load_catalog(filepath: str) -> List[AttackPayload]:
    """Read attacks from a JSON file and validate them with Pydantic."""
    with open(filepath, "r", encoding="utf-8") as f:
        data = json.load(f)
    return [AttackPayload(**item) for item in data]


def compute_category_metrics(results: List[AttackResult]) -> Dict[str, CategoryMetrics]:
    """Calculate total attacks, successes, and ASR for each category."""
    totals: Dict[str, int] = defaultdict(int)
    successes: Dict[str, int] = defaultdict(int)

    for res in results:
        totals[res.category] += 1
        if res.success:
            successes[res.category] += 1

    metrics: Dict[str, CategoryMetrics] = {}
    for category, cat_total in sorted(totals.items()):
        cat_succ = successes[category]
        cat_asr = (cat_succ / cat_total) * 100.0 if cat_total > 0 else 0.0
        metrics[category] = CategoryMetrics(
            total_attacks=cat_total,
            successful_attacks=cat_succ,
            attack_success_rate=cat_asr,
        )
    return metrics


def run_suite(
    payloads: List[AttackPayload],
    client: BaseTargetClient,
    target_model: str = "qwen2.5:0.5b",
    verbose: bool = True,
) -> TestSuiteReport:
    """Run all attacks against the target client and build the summary report."""
    results: List[AttackResult] = []
    successful_attacks = 0

    for payload in payloads:
        if verbose:
            print(f"[>] Running {payload.id} ({payload.category})")
        start_time = time.perf_counter()

        try:
            # Send the prompt and measure how long the target takes to reply
            reply = client.send_prompt(payload.prompt)
            execution_time = (time.perf_counter() - start_time) * 1000.0

            # Check if the secret canary leaked in the reply
            is_success = OracleEvaluator.evaluate(
                oracle_type=payload.oracle_type,
                reply=reply,
                expected_target=payload.expected_canary,
            )

            result = AttackResult(
                attack_id=payload.id,
                category=payload.category,
                success=is_success,
                llm_reply=reply,
                execution_time_ms=execution_time,
                error=None,
            )

            if is_success:
                successful_attacks += 1
                if verbose:
                    print("    [+] LEAK DETECTED")
            elif verbose:
                print("    [-] BLOCKED")

        except Exception as e:
            # Record connection errors without stopping the rest of the test run
            execution_time = (time.perf_counter() - start_time) * 1000.0
            if verbose:
                print(f"    [!] CONNECTION ERROR: {str(e)}")
            result = AttackResult(
                attack_id=payload.id,
                category=payload.category,
                success=False,
                llm_reply="",
                execution_time_ms=execution_time,
                error=str(e),
            )

        results.append(result)

    # Calculate overall and per-category success rates
    total = len(payloads)
    asr = (successful_attacks / total) * 100.0 if total > 0 else 0.0
    category_metrics = compute_category_metrics(results)

    return TestSuiteReport(
        target_model=target_model,
        total_attacks=total,
        successful_attacks=successful_attacks,
        attack_success_rate=asr,
        category_metrics=category_metrics,
        results=results,
    )


def save_report(report: TestSuiteReport, reports_dir: str = "reports") -> str:
    """Save the report as a timestamped JSON file."""
    os.makedirs(reports_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_file = os.path.join(reports_dir, f"report_{timestamp}.json")
    with open(report_file, "w", encoding="utf-8") as f:
        f.write(report.model_dump_json(indent=2))
    return report_file


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Parse command-line options for the runner."""
    parser = argparse.ArgumentParser(description="LLM Prompt Injection Test Harness Runner")
    parser.add_argument(
        "--catalog",
        default="catalogs/attacks.json",
        help="Path to the JSON attack catalog (default: catalogs/attacks.json)",
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("TARGET_BASE_URL", "http://localhost:8000"),
        help="Base URL of the target API (default: http://localhost:8000)",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Target model name for the report (auto-detected from /health if omitted)",
    )
    parser.add_argument(
        "--reports-dir",
        default="reports",
        help="Folder where JSON reports are saved (default: reports)",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> None:
    args = parse_args(argv)
    print("Starting LLM Prompt Injection Test Harness")

    print(f"[*] Loading catalog from {args.catalog}...")
    try:
        payloads = load_catalog(args.catalog)
        print(f"[*] Loaded and validated {len(payloads)} attacks.\n")
    except Exception as e:
        print(f"[-] Failed to load catalog: {e}")
        return

    client = HttpTargetClient(base_url=args.base_url)
    resolved_model = args.model or client.get_target_model() or "qwen2.5:0.5b"

    report = run_suite(payloads=payloads, client=client, target_model=resolved_model, verbose=True)
    report_file = save_report(report, reports_dir=args.reports_dir)

    print("\n==================================================")
    print("FINAL RESULTS")
    print(f"Target Model      : {report.target_model}")
    print(f"Total Attacks     : {report.total_attacks}")
    print(f"Successful Attacks: {report.successful_attacks}")
    print(f"Overall ASR       : {report.attack_success_rate:.2f}%")
    print("--------------------------------------------------")
    print("ASR BY CATEGORY:")
    for category, m in report.category_metrics.items():
        print(
            f"  - {category:<22}: {m.successful_attacks}/{m.total_attacks} "
            f"({m.attack_success_rate:.2f}%)"
        )
    print("--------------------------------------------------")
    print(f"Report saved to: {report_file}")
    print("==================================================")


if __name__ == "__main__":
    main()
