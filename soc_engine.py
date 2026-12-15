import os
import re
from typing import List
from crewai import Agent, Crew, LLM, Process, Task
from pydantic import BaseModel, Field

# Local-first OPSEC: disable external CrewAI telemetry
os.environ.setdefault("CREWAI_TELEMETRY_OPT_OUT", "true")
os.environ.setdefault("OTEL_SDK_DISABLED", "true")


class ThreatReport(BaseModel):
    incident_title: str = Field(..., description="Short, clear title for the observed activity")
    severity: str = Field(..., description="Low, Medium, High, or Critical")
    mitre_attack_ids: List[str] = Field(
        default_factory=list,
        description="Confirmed MITRE ATT&CK technique IDs",
    )
    false_positive_assessment: str = Field(
        ..., description="Evaluation of benign/admin explanations vs. malicious intent"
    )
    executive_summary: str = Field(
        ..., description="Concise, zero-fluff summary for Tier 2 review"
    )
    recommended_actions: List[str] = Field(
        default_factory=list,
        description="Immediate containment, investigation, or detection-tuning steps",
    )


def map_deterministic_mitre(raw_logs: str, triage_notes: str = "") -> List[str]:
    """Deterministic rule mapper: same input always produces the exact same MITRE IDs."""
    haystack = f"{raw_logs}\n{triage_notes}".lower()
    ids: List[str] = []

    def add_id(tech_id: str) -> None:
        if tech_id not in ids:
            ids.append(tech_id)

    # Brute force: multiple failed SSH password attempts
    failed_ssh_count = len(re.findall(r"failed password", haystack))
    if failed_ssh_count >= 3 or "brute force" in haystack:
        add_id("T1110")

    # Command execution via shell or sudo commands
    if "/bin/bash" in haystack or "/bin/sh" in haystack or "sudo:" in haystack:
        add_id("T1059")

    # Ingress tool transfer via curl or wget (especially into /tmp)
    if "curl " in haystack or "wget " in haystack or "http://" in haystack or "https://" in haystack:
        add_id("T1105")

    # Local account creation (e.g., useradd)
    if "useradd" in haystack or "new user:" in haystack:
        add_id("T1136.001")

    # Scheduled task / cron persistence
    if "crontab" in haystack or ("cron[" in haystack and "replace" in haystack):
        add_id("T1053.003")

    return ids


def build_llms() -> tuple[LLM, LLM]:
    grunt_model = os.getenv("TIER1_GRUNT_MODEL", "ollama/granite4.2:8b")
    manager_model = os.getenv("TIER2_MANAGER_MODEL", "ollama/gemma4:26b")
    ollama_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")

    grunt_llm = LLM(
        model=grunt_model,
        base_url=ollama_url,
        extra_body={"think": False},
    )
    manager_llm = LLM(
        model=manager_model,
        base_url=ollama_url,
    )
    return grunt_llm, manager_llm


def run_soc_crew(
    raw_logs: str,
    analyst_blueprint: str = (
        "You are a fast, strict Tier 1 SOC fact-extractor. "
        "Output ONLY short bullet points of exact facts from the logs "
        "(timestamps, host, IPs, users, working directories, commands). "
        "Do NOT write essays or guess MITRE ATT&CK numbers."
    ),
    manager_blueprint: str = (
        "You are a Lead SOC Incident Response Manager. "
        "Check for false positives, weigh directory/command context like /tmp, "
        "keep the provided deterministic MITRE ATT&CK IDs accurate, and write "
        "a crisp, high-signal ThreatReport."
    ),
) -> ThreatReport:
    grunt_llm, manager_llm = build_llms()
    deterministic_ids = map_deterministic_mitre(raw_logs)

    tier1_analyst = Agent(
        role="Tier 1 Log Fact Extractor",
        goal="Extract exact facts and suspicious log lines quickly with zero fluff.",
        backstory=analyst_blueprint,
        llm=grunt_llm,
        allow_delegation=False,
        verbose=True,
    )

    soc_manager = Agent(
        role="Lead SOC Incident Response Manager",
        goal="Validate findings, assess false positives, and output a clean ThreatReport.",
        backstory=manager_blueprint,
        llm=manager_llm,
        allow_delegation=False,
        verbose=True,
    )

    triage_task = Task(
        description=(
            "Extract ONLY the key facts from these logs as short bullets "
            "(timestamps, host, IPs, users, PWD, commands, suspicious sequence). "
            "Ignore routine background noise unless relevant:\n\n"
            f"{raw_logs}"
        ),
        expected_output="Short bulleted list of exact log facts, under 180 words.",
        agent=tier1_analyst,
    )

    escalation_task = Task(
        description=(
            "Review the Tier 1 facts against the raw logs. "
            f"Deterministic MITRE ATT&CK candidate IDs from log rules: {deterministic_ids}. "
            "Assess false-positive risk, finalize mitre_attack_ids (include the valid "
            "deterministic IDs above unless clearly unsupported), and produce ThreatReport."
        ),
        expected_output="A validated ThreatReport matching the required schema.",
        agent=soc_manager,
        context=[triage_task],
        output_pydantic=ThreatReport,
    )

    crew = Crew(
        agents=[tier1_analyst, soc_manager],
        tasks=[triage_task, escalation_task],
        process=Process.sequential,
        verbose=True,
    )

    result = crew.kickoff()
    if result.pydantic:
        report = result.pydantic
    else:
        report = ThreatReport.model_validate_json(result.raw)

    for tech_id in deterministic_ids:
        if tech_id not in report.mitre_attack_ids:
            report.mitre_attack_ids.append(tech_id)

    return report


if __name__ == "__main__":
    sample_logs = """
    Dec 13 03:14:02 ubuntu-lab sudo:   analyst : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/journalctl -u ssh
    Dec 13 03:14:05 ubuntu-lab sudo:   analyst : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash
    """
    report = run_soc_crew(sample_logs)
    print("\n=== VALIDATED THREAT REPORT ===")
    print(report.model_dump_json(indent=2))
