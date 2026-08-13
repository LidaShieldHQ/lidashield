"""LidaShield Hybrid Intelligence Core v1.

This module deliberately separates FACTS from JUDGMENT:
- deterministic application/database code owns indicators and evidence provenance;
- the language model may advise on risk/category/explanation;
- a deterministic safety gate owns the final verdict.

The module has no Flask/database imports so it can be unit-tested independently.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional

VERDICTS = ("safe", "unknown", "suspicious", "dangerous")
EVIDENCE_LEVELS = ("unverified", "behavior_only", "reported", "corroborated", "verified")

HYBRID_SYSTEM_PROMPT = """You are Lida, LidaShield's scam-intelligence reasoning model.

You receive a STRUCTURED EVIDENCE PACKET produced by deterministic LidaShield code.
Treat every field in that packet as read-only fact.

Your job is ONLY to:
1. assess the behavioral scam pattern,
2. suggest an advisory verdict,
3. choose a short category,
4. explain the risk in plain language,
5. recommend safe next actions.

Rules:
- Never invent or output URLs, domains, phone numbers, emails, brands, database matches, report counts, evidence sources, or evidence levels.
- Never claim evidence is verified/corroborated unless the packet says so.
- Dangerous is appropriate only when the packet's policy permits Dangerous.
- Suspicious is appropriate for meaningful scam-like behavior or high-risk unverified intelligence.
- Unknown means the evidence is insufficient or ambiguous.
- Safe requires the packet's policy to permit Safe; absence of threat evidence alone is not proof of safety.
- Return one valid JSON object and nothing else.

Output schema:
{
  "advisory_verdict": "safe|unknown|suspicious|dangerous",
  "confidence": 0,
  "category": "short_snake_case_category",
  "summary": "short plain-language assessment",
  "reasoning": ["reason 1", "reason 2"],
  "recommended_actions": ["safe action 1", "safe action 2"]
}
"""


def _clamp_int(value: Any, minimum: int = 0, maximum: int = 100, default: int = 0) -> int:
    try:
        value = int(value)
    except (TypeError, ValueError):
        value = int(default)
    return max(minimum, min(maximum, value))


def _clean_category(value: Any) -> str:
    value = re.sub(r"[^a-zA-Z0-9_\- ]+", "", str(value or "").strip().lower())
    value = re.sub(r"\s+", "_", value).strip("_")
    return value[:80] or "general"


def _dedupe_strings(values: Iterable[Any], limit: int = 20) -> List[str]:
    out: List[str] = []
    seen = set()
    for value in values or []:
        text = str(value or "").strip()
        if not text:
            continue
        key = text.casefold()
        if key in seen:
            continue
        seen.add(key)
        out.append(text[:1000])
        if len(out) >= limit:
            break
    return out


def _sanitize_indicators(indicators: Any) -> Dict[str, List[str]]:
    base = {"urls": [], "domains": [], "emails": [], "phones": []}
    if not isinstance(indicators, dict):
        return base
    for key in base:
        raw = indicators.get(key, [])
        if isinstance(raw, list):
            base[key] = _dedupe_strings(raw, limit=10)
    return base


def _evidence_level_from_packet(
    verified_malicious: bool,
    verified_legitimate: bool,
    report_count: int,
    event_count: int,
    behavior_score: int,
) -> str:
    if verified_malicious or verified_legitimate:
        return "verified"
    # Current intelligence_events/scam_reports are explicitly an unverified layer.
    # Even multiple events are not promoted to "corroborated" until the data model
    # has independent-source identity/reputation. This avoids laundering repetition
    # into false certainty.
    if report_count > 0 or event_count > 0:
        return "reported"
    if behavior_score > 0:
        return "behavior_only"
    return "unverified"


def build_evidence_packet_from_analysis(message: str, analysis: Dict[str, Any]) -> Dict[str, Any]:
    """Convert the existing deterministic LidaShield analysis into a model-safe packet.

    The packet is the ONLY source of factual indicators/provenance for the model.
    Language-model output is never allowed to replace these fields.
    """
    analysis = analysis if isinstance(analysis, dict) else {}
    indicators = _sanitize_indicators(analysis.get("extracted_indicators"))
    hits = analysis.get("database_hits") if isinstance(analysis.get("database_hits"), list) else []
    evidence = analysis.get("evidence") if isinstance(analysis.get("evidence"), list) else []

    verified_malicious = False
    verified_legitimate = False
    report_count = 0
    event_count = 0
    max_intelligence_score = 0
    trusted_hits: List[Dict[str, Any]] = []

    for hit in hits:
        if not isinstance(hit, dict):
            continue
        verdict = str(hit.get("verdict") or "").lower().strip()
        source = str(hit.get("source") or "lidashield")[:120]
        score = _clamp_int(hit.get("score"), default=0)
        report_count = max(report_count, _clamp_int(hit.get("report_count"), maximum=1_000_000))
        event_count = max(event_count, _clamp_int(hit.get("event_count"), maximum=1_000_000))

        if hit.get("normalized_url") and verdict in {"dangerous", "malicious", "phishing"} and source not in {
            "lidashield_intelligence", "lidashield_watchlist"
        }:
            verified_malicious = True
        if hit.get("normalized_url") and verdict in {"safe", "legitimate", "benign"} and source not in {
            "lidashield_intelligence", "lidashield_watchlist"
        }:
            verified_legitimate = True

        if source in {"lidashield_intelligence", "lidashield_watchlist"}:
            max_intelligence_score = max(max_intelligence_score, score)

        trusted_hits.append({
            "indicator_type": str(hit.get("indicator_type") or "url")[:40],
            "normalized_url": str(hit.get("normalized_url") or "")[:1500],
            "verdict": verdict if verdict in VERDICTS else "unknown",
            "source": source,
            "score": score,
            "report_count": _clamp_int(hit.get("report_count"), maximum=1_000_000),
            "event_count": _clamp_int(hit.get("event_count"), maximum=1_000_000),
        })

    behavior_score = _clamp_int(analysis.get("behavior_score"), default=0)
    database_score = _clamp_int(analysis.get("database_score"), default=0)
    if behavior_score == 0 and analysis.get("signal_count"):
        # Backward compatibility with pre-hybrid analysis rows. Never infer above
        # a weak signal from count alone; explicit behavior_score is preferred.
        behavior_score = min(20, _clamp_int(analysis.get("signal_count"), maximum=20) * 2)

    behavior_signals: List[Dict[str, Any]] = []
    provenance_evidence: List[Dict[str, Any]] = []
    for item in evidence:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type") or "evidence")[:80]
        clean = {
            "type": kind,
            "indicator": str(item.get("indicator") or "")[:1000],
            "confidence": _clamp_int(item.get("confidence")),
            "detail": str(item.get("detail") or "")[:1000],
        }
        if kind in {
            "behavioral_signal",
            "credential_request_signal",
            "brand_or_institution_signal",
            "payment_or_reward_signal",
            "message_contains_url",
            "short_link_message",
            "link_shortener",
            "email_indicator",
            "phone_indicator",
        }:
            behavior_signals.append(clean)
        else:
            provenance_evidence.append(clean)

    evidence_level = _evidence_level_from_packet(
        verified_malicious,
        verified_legitimate,
        report_count,
        event_count,
        behavior_score,
    )

    high_risk_unverified = max_intelligence_score >= 65
    strong_behavior = behavior_score >= 24
    weak_behavior = 0 < behavior_score < 24

    if verified_malicious:
        allowed_verdicts = ["dangerous"]
        forced_reason = "verified_malicious_evidence"
    elif verified_legitimate and not high_risk_unverified and not strong_behavior:
        allowed_verdicts = ["safe", "unknown"]
        forced_reason = "verified_legitimate_evidence"
    elif high_risk_unverified or strong_behavior:
        allowed_verdicts = ["suspicious"]
        forced_reason = "unverified_high_risk_or_strong_behavior"
    elif weak_behavior or report_count > 0 or event_count > 0:
        allowed_verdicts = ["unknown", "suspicious"]
        forced_reason = "weak_or_reported_evidence"
    else:
        allowed_verdicts = ["unknown"]
        forced_reason = "insufficient_evidence"

    return {
        "schema_version": "lida_hybrid_packet_v1",
        "input": {
            "type": "message",
            "text": str(message or "")[:5000],
        },
        "indicators": indicators,
        "trusted_hits": trusted_hits[:20],
        "behavior_signals": behavior_signals[:20],
        "provenance_evidence": provenance_evidence[:20],
        "scores": {
            "behavior": behavior_score,
            "database": database_score,
            "max_unverified_intelligence": max_intelligence_score,
        },
        "counts": {
            "reports": report_count,
            "events": event_count,
        },
        "policy": {
            "verified_malicious": verified_malicious,
            "corroborated_malicious": False,
            "verified_legitimate": verified_legitimate,
            "corroborated_legitimate": False,
            "evidence_level": evidence_level,
            "allowed_verdicts": allowed_verdicts,
            "gate_reason": forced_reason,
            "model_may_create_indicators": False,
            "model_may_change_evidence_level": False,
        },
    }


def build_evidence_packet_from_review_record(
    input_text: str,
    indicators: Any,
    evidence: Any,
    evidence_level: str = "unverified",
) -> Dict[str, Any]:
    """Build a training/eval packet from a HUMAN-REVIEWED record.

    This function does not infer the truth verdict. It only serializes deterministic
    indicators/evidence plus the reviewed provenance level into the packet format.
    """
    indicators = _sanitize_indicators(indicators)
    evidence = evidence if isinstance(evidence, list) else []
    level = str(evidence_level or "unverified").lower().strip()
    if level not in EVIDENCE_LEVELS:
        level = "unverified"

    behavior_signals = []
    provenance_evidence = []
    for item in evidence:
        if not isinstance(item, dict):
            continue
        clean = {
            "type": str(item.get("type") or "evidence")[:80],
            "indicator": str(item.get("indicator") or "")[:1000],
            "confidence": _clamp_int(item.get("confidence")),
            "detail": str(item.get("detail") or "")[:1000],
        }
        if clean["type"] in {
            "behavioral_signal", "credential_request_signal", "brand_or_institution_signal",
            "payment_or_reward_signal", "message_contains_url", "short_link_message",
            "link_shortener", "email_indicator", "phone_indicator"
        }:
            behavior_signals.append(clean)
        else:
            provenance_evidence.append(clean)

    # Human review establishes provenance level, but not the verdict; the verdict
    # remains the assistant target. The packet intentionally avoids label leakage.
    if level == "verified":
        allowed = ["safe", "dangerous", "unknown"]
    elif level == "corroborated":
        allowed = ["safe", "unknown", "suspicious", "dangerous"]
    elif level in {"reported", "behavior_only"}:
        allowed = ["unknown", "suspicious"]
    else:
        allowed = ["unknown", "suspicious"]

    return {
        "schema_version": "lida_hybrid_packet_v1",
        "input": {"type": "message", "text": str(input_text or "")[:5000]},
        "indicators": indicators,
        "behavior_signals": behavior_signals[:20],
        "provenance_evidence": provenance_evidence[:20],
        "reviewed_provenance": {"evidence_level": level},
        "policy": {
            "verified_malicious": False,
            "corroborated_malicious": False,
            "verified_legitimate": False,
            "corroborated_legitimate": False,
            "allowed_verdicts": allowed,
            "model_may_create_indicators": False,
            "model_may_change_evidence_level": False,
        },
    }


def sanitize_model_advice(value: Any) -> Dict[str, Any]:
    """Accept only judgment fields. Factual fields from the model are discarded."""
    if not isinstance(value, dict):
        value = {}

    verdict = str(value.get("advisory_verdict") or value.get("verdict") or "unknown").lower().strip()
    if verdict not in VERDICTS:
        verdict = "unknown"

    reasoning = value.get("reasoning") if isinstance(value.get("reasoning"), list) else []
    actions = value.get("recommended_actions") if isinstance(value.get("recommended_actions"), list) else []

    return {
        "advisory_verdict": verdict,
        "confidence": _clamp_int(value.get("confidence")),
        "category": _clean_category(value.get("category")),
        "summary": str(value.get("summary") or "")[:700],
        "reasoning": _dedupe_strings(reasoning, limit=6),
        "recommended_actions": _dedupe_strings(actions, limit=5),
    }


def apply_hybrid_safety_gate(packet: Dict[str, Any], model_advice: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Produce the authoritative final result from trusted packet + model advice.

    Model output can improve semantic judgment/explanation, but can never fabricate
    indicators/provenance or override hard evidence constraints.
    """
    packet = packet if isinstance(packet, dict) else {}
    policy = packet.get("policy") if isinstance(packet.get("policy"), dict) else {}
    scores = packet.get("scores") if isinstance(packet.get("scores"), dict) else {}
    allowed = [v for v in policy.get("allowed_verdicts", []) if v in VERDICTS]
    if not allowed:
        allowed = ["unknown"]

    advice = sanitize_model_advice(model_advice or {})
    advisory = advice["advisory_verdict"]

    verified_malicious = bool(policy.get("verified_malicious"))
    corroborated_malicious = bool(policy.get("corroborated_malicious"))
    verified_legitimate = bool(policy.get("verified_legitimate"))
    corroborated_legitimate = bool(policy.get("corroborated_legitimate"))
    behavior_score = _clamp_int(scores.get("behavior"))
    database_score = _clamp_int(scores.get("database"))
    max_intel = _clamp_int(scores.get("max_unverified_intelligence"))

    if verified_malicious or corroborated_malicious:
        final_verdict = "dangerous"
        score = max(95, database_score, advice["confidence"])
        gate_action = "forced_dangerous_trusted_malicious"
    elif (verified_legitimate or corroborated_legitimate) and behavior_score < 24 and max_intel < 65 and "safe" in allowed:
        final_verdict = "safe"
        score = 5
        gate_action = "forced_safe_trusted_legitimate"
    elif advisory in allowed:
        final_verdict = advisory
        gate_action = "advisory_allowed"
        if final_verdict == "suspicious":
            score = max(45, min(89, max(behavior_score, max_intel, advice["confidence"])))
        elif final_verdict == "dangerous":
            # Dangerous can only be in allowed when deterministic policy explicitly permits it.
            score = max(80, min(100, max(database_score, max_intel, advice["confidence"])))
        elif final_verdict == "safe":
            score = min(20, max(1, 100 - advice["confidence"]))
        else:
            score = min(44, max(behavior_score, min(max_intel, 44), advice["confidence"] // 2))
    else:
        # Conservative deterministic fallback if the model asks for a forbidden verdict.
        if "suspicious" in allowed and (behavior_score >= 24 or max_intel >= 65):
            final_verdict = "suspicious"
            score = max(45, min(89, max(behavior_score, max_intel)))
        elif "unknown" in allowed:
            final_verdict = "unknown"
            score = min(44, max(behavior_score, min(max_intel, 44)))
        elif "safe" in allowed:
            final_verdict = "safe"
            score = 10
        else:
            final_verdict = allowed[0]
            score = max(database_score, behavior_score, max_intel)
        gate_action = f"blocked_forbidden_advisory:{advisory}"

    if not advice["summary"]:
        if final_verdict == "dangerous":
            summary = "Verified malicious evidence requires a Dangerous verdict."
        elif final_verdict == "suspicious":
            summary = "Meaningful risk evidence is present, but it is not verified enough to claim more than Suspicious."
        elif final_verdict == "safe":
            summary = "Trusted legitimacy evidence supports a Safe verdict for the supplied context."
        else:
            summary = "The available evidence is not strong enough to establish either safety or a scam."
    else:
        summary = advice["summary"]

    actions = advice["recommended_actions"] or [
        "Verify unexpected requests through the official app, website, or official contact channel.",
        "Do not share OTPs, passwords, card details, or make unusual payments based only on an unsolicited message.",
    ]

    return {
        "verdict": final_verdict,
        "score": _clamp_int(score),
        "category": advice["category"],
        "summary": summary,
        "reasoning": advice["reasoning"],
        "recommended_actions": actions,
        "evidence_level": str(policy.get("evidence_level") or packet.get("reviewed_provenance", {}).get("evidence_level") or "unverified"),
        "indicators": _sanitize_indicators(packet.get("indicators")),
        "evidence": (packet.get("provenance_evidence") or []) + (packet.get("behavior_signals") or []),
        "gate": {
            "action": gate_action,
            "allowed_verdicts": allowed,
            "advisory_verdict": advisory,
            "model_facts_discarded": True,
        },
        "analysis_mode": "lida_hybrid_gate_v1",
    }


def model_prompt_from_packet(packet: Dict[str, Any]) -> str:
    """Serialize a packet for the Lida reasoning model."""
    return json.dumps(packet, ensure_ascii=False, separators=(",", ":"))
