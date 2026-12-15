import subprocess
import sys
from pathlib import Path
from soc_engine import run_soc_crew


def run_pipeline(log_path: str = "sample_auth.log") -> None:
    target = Path(log_path)
    if not target.exists():
        print(f"[!] Log file not found: {target}")
        sys.exit(1)

    print(f"[1/2] Running deterministic Pandas pre-filter on {target}...")
    proc = subprocess.run(
        [sys.executable, "auth_log_triage.py", "-f", str(target)],
        capture_output=True,
        text=True,
    )

    triage_output = proc.stdout.strip()
    print(triage_output)

    # Gatekeeper check: only wake up the local AI crew if real alerts fired
    has_alerts = (
        "ARTEX_SUDO_BURST" in triage_output
        or "SSH_BRUTE_FORCE" in triage_output
    )

    if not has_alerts:
        print("\n[2/2] Gatekeeper clear: no high-velocity alerts triggered. Skipping LLM crew.")
        return

    print("\n[2/2] Alerts detected! Escalating deterministic findings + raw logs to Granite + Gemma crew...")
    raw_logs = target.read_text(encoding="utf-8")
    combined_context = (
        f"=== DETERMINISTIC PANDAS TRIAGE SUMMARY ===\n{triage_output}\n\n"
        f"=== RAW AUTH LOGS ===\n{raw_logs}"
    )

    report = run_soc_crew(combined_context)
    print("\n=== FINAL ESCALATED THREAT REPORT ===")
    print(report.model_dump_json(indent=2))


if __name__ == "__main__":
    chosen_log = sys.argv[1] if len(sys.argv) > 1 else "sample_auth.log"
    run_pipeline(chosen_log)
