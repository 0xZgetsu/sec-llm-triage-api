from app.schemas.alert import AlertPayload
from app.schemas.triage import Citation, TriageResponse


SUSPICIOUS_KEYWORDS = {
    "powershell",
    "rundll32",
    "cmd.exe",
    "wmic",
    "certutil",
    "regsvr32",
    "encodedcommand",
}

SEVERITY_ORDER = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def triage_alert(payload: AlertPayload) -> TriageResponse:
    suspicious_signals = _collect_suspicious_signals(payload)
    base_severity = payload.severity.strip().lower()
    final_severity = _derive_final_severity(base_severity, suspicious_signals)
    likely_category = (
        "Suspicious Execution" if suspicious_signals else "Security Alert Review"
    )
    confidence = 0.88 if suspicious_signals else 0.71
    summary = _build_summary(payload, suspicious_signals, final_severity)

    reasoning = [
        f"Alert source {payload.source} reported '{payload.title}'.",
        f"Base severity was provided as {payload.severity}.",
    ]
    if payload.hostname:
        reasoning.append(f"Impacted host: {payload.hostname}.")
    if payload.username:
        reasoning.append(f"Associated user: {payload.username}.")
    if suspicious_signals:
        reasoning.append(
            "Observed execution indicators suggest hands-on-keyboard or scripted activity."
        )
    if payload.indicators:
        reasoning.append(
            f"Indicators supplied with the alert: {', '.join(payload.indicators[:3])}."
        )

    recommended_actions = _recommended_actions(payload, suspicious_signals)
    false_positive_signals = _false_positive_signals(payload, suspicious_signals)
    attack_techniques = (
        ["T1059 Command and Scripting Interpreter", "T1204 User Execution"]
        if suspicious_signals
        else ["T1599 None Identified"]
    )

    citations = [
        Citation(
            source="mock-knowledge-base",
            chunk_id="kb-suspicious-execution-001",
            excerpt=(
                "Unexpected command interpreters, script engines, or encoded commands "
                "are common signals for suspicious execution triage."
            ),
        )
    ]

    return TriageResponse(
        summary=summary,
        final_severity=final_severity,
        confidence=confidence,
        likely_category=likely_category,
        attack_techniques=attack_techniques,
        reasoning=reasoning,
        recommended_actions=recommended_actions,
        false_positive_signals=false_positive_signals,
        citations=citations,
    )


def _collect_suspicious_signals(payload: AlertPayload) -> list[str]:
    fields = [
        payload.process_name or "",
        payload.parent_process or "",
        payload.command_line or "",
        payload.log_excerpt or "",
        " ".join(payload.indicators),
    ]
    observed_text = " ".join(fields).lower()
    return [keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in observed_text]


def _derive_final_severity(base_severity: str, suspicious_signals: list[str]) -> str:
    current = SEVERITY_ORDER.get(base_severity, SEVERITY_ORDER["medium"])
    if suspicious_signals:
        current = min(current + 1, SEVERITY_ORDER["critical"])

    for severity, value in SEVERITY_ORDER.items():
        if value == current:
            return severity.upper()
    return "MEDIUM"


def _build_summary(
    payload: AlertPayload,
    suspicious_signals: list[str],
    final_severity: str,
) -> str:
    host = payload.hostname or "an unknown host"
    if suspicious_signals:
        return (
            f"{payload.title} on {host} appears consistent with suspicious execution. "
            f"Mock triage elevated the outcome to {final_severity}."
        )
    return (
        f"{payload.title} on {host} requires analyst review. "
        f"Mock triage retained a {final_severity} outcome pending more context."
    )


def _recommended_actions(
    payload: AlertPayload, suspicious_signals: list[str]
) -> list[str]:
    actions = [
        "Validate the execution chain and confirm whether the triggering process was expected.",
        "Review recent host activity and isolate the system if suspicious behavior continues.",
        "Collect related telemetry for the user, parent process, and command line.",
    ]
    if payload.indicators:
        actions.append("Search for the provided indicators across endpoint and SIEM telemetry.")
    if suspicious_signals:
        actions.append("Reset potentially exposed credentials if the execution path appears malicious.")
    return actions


def _false_positive_signals(
    payload: AlertPayload, suspicious_signals: list[str]
) -> list[str]:
    signals = [
        "The command line maps to an approved administrative script or software deployment.",
        "The activity aligns with a scheduled task, sanctioned maintenance window, or known EDR test.",
    ]
    if not suspicious_signals:
        signals.append("No clearly malicious execution markers were present in the submitted payload.")
    if payload.parent_process and payload.parent_process.lower() in {"explorer.exe", "services.exe"}:
        signals.append(
            f"Parent process {payload.parent_process} can be benign depending on the software context."
        )
    return signals

