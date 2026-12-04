"""Provider-agnostic AI triage router: deterministic Mock Engine (default), OpenAI, Gemini, or Ollama."""

from collections import Counter
from datetime import datetime, timezone
import asyncio
import json
import re
from typing import Any

from fastapi import HTTPException
import openai
from openai import AsyncOpenAI
from pydantic import ValidationError

from app.config import Settings
from app.models.schemas import (
    IncidentCluster,
    LLMRawOutput,
    LLMTriageResponse,
    NormalizedAlert,
    Priority,
)
from app.services.correlate import HIGH_IMPACT_TACTICS
from app.services.retry import with_retries
from app.services.statefence import apply_guardrails, build_triage_prompt_report

_TACTIC_ROOT_CAUSE: dict[str, str] = {
    "Discovery": "Unauthenticated external enumeration probing exposed services and sensitive paths.",
    "Initial Access": "Exploitable input validation flaw (SQL injection) in the exposed Juice Shop web application.",
    "Credential Access": "Password-authenticated SSH and/or LSASS credential memory exposed to automated brute-force and dumping.",
    "Privilege Escalation": "Weak sudo/privilege boundaries allowing escalation from a compromised service user to root.",
    "Execution": "Adversary achieved interactive command execution (reverse shell / encoded PowerShell).",
    "Persistence": "Unauthorized scheduled task (crontab) installed to maintain recurring remote access.",
    "Defense Evasion": "Abuse of valid credentials and native administrative utilities to blend into normal host activity.",
}

_TACTIC_STEPS: dict[str, list[str]] = {
    "Discovery": [
        "Block source IP {entity} at the perimeter firewall and review WAF rate-limiting rules.",
    ],
    "Initial Access": [
        "Patch and parameterise /rest/products/search SQL queries and enforce strict WAF SQLi signatures.",
    ],
    "Credential Access": [
        "Reset credentials for targeted accounts (bender, svc_web) and enforce key-based SSH authentication.",
    ],
    "Execution": [
        "Isolate host {agents} from the network pending forensic memory and process-tree acquisition.",
    ],
    "Persistence": [
        "Hunt for unauthorized persistence (crontab entries, SSH authorized_keys, scheduled tasks) across affected hosts.",
    ],
    "Privilege Escalation": [
        "Audit sudoers policy and review recent root-level commands executed from interactive sessions.",
    ],
}

_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.I)


def _modal_severity(alerts: list[NormalizedAlert]) -> Priority:
    """Deliberately mirror an LLM 'volume-anchoring' failure mode using modal rule level.

    High-volume medium/high alerts (e.g., 10x level-10 brute-force events) dominate the
    mode over rarer level-13/15 execution & Mimikatz events, causing the unguarded output
    to report 'High' instead of 'Critical'. StateFence's deterministic `severity_guard`
    catches and overrides this behavior.
    """
    if not alerts:
        return "Low"
    counts = Counter(a.rule_level for a in alerts)
    modal_level = counts.most_common(1)[0][0]
    if modal_level >= 12:
        return "Critical"
    if modal_level >= 8:
        return "High"
    if modal_level >= 5:
        return "Medium"
    return "Low"


def mock_triage(cluster: IncidentCluster) -> LLMRawOutput:
    """Generate a deterministic, citation-grounded SOC incident brief from cluster telemetry."""
    alerts = sorted(cluster.alerts, key=lambda a: a.timestamp)
    tactics = list(cluster.mitre_tactics)

    # Group alerts by rule_id in chronological order of first appearance
    grouped: list[tuple[str, list[NormalizedAlert]]] = []
    index_by_rule: dict[str, int] = {}
    for alert in alerts:
        if alert.rule_id not in index_by_rule:
            index_by_rule[alert.rule_id] = len(grouped)
            grouped.append((alert.rule_id, [alert]))
        else:
            grouped[index_by_rule[alert.rule_id]][1].append(alert)

    cited_ids: list[str] = []
    seen_cited: set[str] = set()

    def _cite(aid: str) -> str:
        if aid not in seen_cited:
            seen_cited.add(aid)
            cited_ids.append(aid)
        return f"[{aid}]"

    agents_str = ", ".join(cluster.agent_names)
    tactic_path = " -> ".join(tactics) if tactics else "Operational / Non-ATT&CK"

    sentences: list[str] = []
    first_alert = alerts[0]
    last_alert = alerts[-1]
    lead_refs = (
        f"{_cite(first_alert.alert_id)}"
        if first_alert.alert_id == last_alert.alert_id
        else f"{_cite(first_alert.alert_id)} {_cite(last_alert.alert_id)}"
    )
    sentences.append(
        f"Correlated {cluster.alert_count} alert(s) across {cluster.rule_variety} distinct rule(s) "
        f"for entity {cluster.entity_key} targeting {agents_str} ({tactic_path}) {lead_refs}."
    )

    for rule_id, group in grouped:
        start_t = group[0].timestamp.strftime("%H:%M:%S")
        end_t = group[-1].timestamp.strftime("%H:%M:%S")
        desc = group[0].rule_description
        lvl = max(a.rule_level for a in group)
        src_label = group[0].src_ip or group[0].agent_name
        group_agents = ", ".join(dict.fromkeys(a.agent_name for a in group))
        if len(group) == 1:
            refs = _cite(group[0].alert_id)
            window_phrase = f"At {start_t} UTC"
        else:
            refs = f"{_cite(group[0].alert_id)} {_cite(group[-1].alert_id)}"
            window_phrase = f"Between {start_t} and {end_t} UTC"
        sentences.append(
            f"{window_phrase}, {len(group)} alert(s) of '{desc}' (rule {rule_id}, max level {lvl}) "
            f"were observed from {src_label} against {group_agents} {refs}."
        )

    executive_summary = " ".join(sentences)

    if len(tactics) >= 2 and (set(tactics) & HIGH_IMPACT_TACTICS):
        incident_title = (
            f"Multi-stage intrusion from {cluster.entity_key}: "
            f"{tactics[0]} -> {tactics[-1]}"
        )
    elif cluster.max_rule_level <= 3:
        incident_title = (
            f"Routine {alerts[0].rule_description} activity on {agents_str}"
        )
    else:
        top_alert = max(alerts, key=lambda a: a.rule_level)
        incident_title = f"{top_alert.rule_description} from {cluster.entity_key}"

    if not tactics and cluster.max_rule_level <= 3:
        root_cause = (
            "Scheduled or routine operational activity (e.g., cron, health check, or PAM session); "
            "no adversary behaviour identified."
        )
    else:
        causes = [
            _TACTIC_ROOT_CAUSE[t] for t in tactics if t in _TACTIC_ROOT_CAUSE
        ]
        if causes:
            root_cause = " ".join(causes)
        else:
            root_cause = (
                f"Elevated sensor rule '{max(alerts, key=lambda a: a.rule_level).rule_description}' "
                f"triggered on {agents_str}; review underlying host telemetry."
            )

    steps: list[str] = []
    seen_steps: set[str] = set()
    if not tactics and cluster.max_rule_level <= 3:
        steps.append(
            f"No containment required; verify expected schedule and consider tuning rule {alerts[0].rule_id} to reduce queue noise."
        )
    else:
        for tactic in tactics:
            for template in _TACTIC_STEPS.get(tactic, []):
                rendered = template.format(
                    entity=cluster.entity_key, agents=agents_str
                )
                if rendered not in seen_steps:
                    seen_steps.add(rendered)
                    steps.append(rendered)
        if not steps:
            steps.append(
                f"Review raw log context for rule {alerts[0].rule_id} on {agents_str} and confirm authorized maintenance."
            )

    return LLMRawOutput(
        incident_title=incident_title,
        severity=_modal_severity(alerts),
        executive_summary=executive_summary,
        root_cause_analysis=root_cause,
        mitre_tactics=tactics,
        cited_alert_ids=cited_ids,
        suggested_response_steps=steps,
    )


def strict_llm_schema() -> dict[str, Any]:
    """Return an OpenAI Strict Structured Outputs JSON Schema for LLMRawOutput."""
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "incident_title": {"type": "string"},
            "severity": {
                "type": "string",
                "enum": ["Critical", "High", "Medium", "Low"],
            },
            "executive_summary": {"type": "string"},
            "root_cause_analysis": {"type": "string"},
            "mitre_tactics": {
                "type": "array",
                "items": {"type": "string"},
            },
            "cited_alert_ids": {
                "type": "array",
                "items": {"type": "string"},
            },
            "suggested_response_steps": {
                "type": "array",
                "items": {"type": "string"},
            },
        },
        "required": [
            "incident_title",
            "severity",
            "executive_summary",
            "root_cause_analysis",
            "mitre_tactics",
            "cited_alert_ids",
            "suggested_response_steps",
        ],
    }


async def _call_openai_compatible(
    system_prompt: str, user_prompt: str, settings: Settings
) -> tuple[LLMRawOutput, list[str]]:
    """Execute a structured JSON completion with strict schema enforcement and retries."""
    if settings.AI_PROVIDER == "openai":
        if not settings.OPENAI_API_KEY:
            raise ValueError("OPENAI_API_KEY is not configured")
        base_url = settings.OPENAI_BASE_URL.strip() or None
        api_key = settings.OPENAI_API_KEY
        model = settings.OPENAI_MODEL
    elif settings.AI_PROVIDER == "gemini":
        if not settings.GEMINI_API_KEY:
            raise ValueError("GEMINI_API_KEY is not configured")
        base_url = settings.GEMINI_BASE_URL.strip()
        api_key = settings.GEMINI_API_KEY
        model = settings.GEMINI_MODEL
    else:  # ollama
        base_url = settings.OLLAMA_BASE_URL.strip()
        api_key = "ollama"
        model = settings.OLLAMA_MODEL

    client = AsyncOpenAI(
        base_url=base_url,
        api_key=api_key,
        timeout=settings.LLM_TIMEOUT_SECONDS,
        max_retries=0,
    )

    use_strict = settings.LLM_STRICT_SCHEMA
    notes: list[str] = []

    async def _invoke_once() -> LLMRawOutput:
        nonlocal use_strict
        response_format: dict[str, Any] = (
            {
                "type": "json_schema",
                "json_schema": {
                    "name": "soc_triage_brief",
                    "strict": True,
                    "schema": strict_llm_schema(),
                },
            }
            if use_strict
            else {"type": "json_object"}
        )
        try:
            completion = await client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0,
                response_format=response_format,
            )
        except openai.BadRequestError as exc:
            msg = str(exc).lower()
            if use_strict and ("response_format" in msg or "json_schema" in msg):
                use_strict = False
                fallback_note = (
                    "schema_fallback: provider rejected strict json_schema; fell back to json_object."
                )
                if fallback_note not in notes:
                    notes.append(fallback_note)
                completion = await client.chat.completions.create(
                    model=model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=0,
                    response_format={"type": "json_object"},
                )
            else:
                raise

        content = (completion.choices[0].message.content or "").strip()
        content = _CODE_FENCE_RE.sub("", content).strip()
        return LLMRawOutput.model_validate_json(content)

    raw_output, attempts = await with_retries(
        _invoke_once,
        retries=settings.LLM_MAX_RETRIES,
        base_delay=settings.LLM_BACKOFF_BASE_SECONDS,
        retry_on=(
            openai.RateLimitError,
            openai.APIConnectionError,
            openai.APITimeoutError,
            openai.InternalServerError,
            ValidationError,
            json.JSONDecodeError,
        ),
    )
    if attempts > 1:
        notes.append(f"provider: succeeded after {attempts} attempt(s).")
    return raw_output, notes


async def triage_cluster(
    cluster: IncidentCluster, settings: Settings
) -> LLMTriageResponse:
    """Run StateFence spotlighting, invoke the configured AI provider, and apply guardrails."""
    prompt = build_triage_prompt_report(
        cluster,
        token_budget=settings.PROMPT_TOKEN_BUDGET,
        sample_chars=settings.PROMPT_LOG_SAMPLE_CHARS,
    )
    system_prompt = prompt.system
    user_prompt = prompt.user
    injection_count = prompt.injection_count
    provider = settings.AI_PROVIDER
    model = settings.active_model()
    extra_notes: list[str] = []
    if prompt.groups_included < prompt.groups_total:
        extra_notes.append(
            f"token_budget: summarised {prompt.groups_included}/{prompt.groups_total} "
            f"signature groups (~{prompt.estimated_tokens} tokens)."
        )

    if provider == "mock":
        if settings.MOCK_LATENCY_SECONDS > 0:
            await asyncio.sleep(settings.MOCK_LATENCY_SECONDS)
        raw_output = mock_triage(cluster)
    else:
        try:
            raw_output, call_notes = await _call_openai_compatible(
                system_prompt, user_prompt, settings
            )
            extra_notes.extend(call_notes)
        except Exception as exc:
            if not settings.FALLBACK_TO_MOCK:
                raise HTTPException(
                    status_code=502,
                    detail=f"AI provider '{provider}' failed: {exc}",
                ) from exc
            extra_notes.append(
                f"provider error ({provider}): {exc}; fell back to deterministic mock."
            )
            provider = "mock (fallback)"
            model = "deterministic-mock-v1"
            raw_output = mock_triage(cluster)

    response = LLMTriageResponse(
        **raw_output.model_dump(),
        is_guardrail_altered=False,
        guardrail_notes=extra_notes,
        provider=provider,
        model=model,
        generated_at=datetime.now(timezone.utc),
    )
    return apply_guardrails(
        cluster,
        response,
        injection_count=injection_count,
        stitching_count=prompt.stitching_count,
    )
