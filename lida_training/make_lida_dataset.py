import argparse
import json
import random
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

VERDICTS = ("safe", "unknown", "suspicious", "dangerous")
EVIDENCE_LEVELS = ("unverified", "behavior_only", "reported", "corroborated", "verified")


def read_system_prompt() -> str:
    path = Path(__file__).with_name("lida_system_prompt.txt")
    return path.read_text(encoding="utf-8").strip()


def load_jsonl(path: Path) -> Iterable[Dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSONL at {path}:{line_no}: {exc}") from exc
    return rows


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
            count += 1
    return count


def normalize_indicators(value: Any) -> Dict[str, List[str]]:
    base = {"urls": [], "domains": [], "phones": [], "emails": [], "brands": []}
    if isinstance(value, dict):
        for key in base:
            raw = value.get(key, [])
            if isinstance(raw, list):
                base[key] = [str(x)[:500] for x in raw if str(x).strip()][:10]
    return base


def target(
    verdict: str,
    confidence: int,
    category: str,
    summary: str,
    evidence_level: str,
    evidence: List[str],
    indicators: Optional[Dict[str, List[str]]] = None,
    actions: Optional[List[str]] = None,
) -> Dict[str, Any]:
    verdict = verdict.lower().strip()
    if verdict not in VERDICTS:
        raise ValueError(f"Bad verdict: {verdict}")
    evidence_level = evidence_level.lower().strip()
    if evidence_level not in EVIDENCE_LEVELS:
        raise ValueError(f"Bad evidence level: {evidence_level}")
    confidence = max(0, min(100, int(confidence)))
    if actions is None:
        if verdict in {"suspicious", "dangerous"}:
            actions = [
                "Do not click links or share OTPs, passwords, card details, or banking credentials.",
                "Verify independently using the official app, website, or official contact channel.",
            ]
        elif verdict == "unknown":
            actions = [
                "Do not assume the message is safe from this evidence alone.",
                "Verify independently before clicking links, signing in, or making a payment.",
            ]
        else:
            actions = [
                "Use the normal official channel if you need to continue.",
                "Stay alert if later messages introduce unusual links, payments, or credential requests.",
            ]
    return {
        "verdict": verdict,
        "confidence": confidence,
        "category": category[:80].strip().lower().replace(" ", "_") or "general",
        "summary": summary[:500].strip(),
        "evidence_level": evidence_level,
        "evidence": [str(x)[:500] for x in evidence[:10]],
        "indicators": normalize_indicators(indicators or {}),
        "recommended_actions": [str(x)[:500] for x in actions[:5]],
    }


def sft_row(system: str, user_text: str, answer: Dict[str, Any], metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    row = {
        "messages": [
            {"role": "system", "content": system},
            {
                "role": "user",
                "content": "Analyze this message or indicator evidence. Use only the supplied evidence and return JSON only.\n\n" + user_text.strip(),
            },
            {"role": "assistant", "content": json.dumps(answer, ensure_ascii=False, separators=(",", ":"))},
        ]
    }
    if metadata:
        row["metadata"] = metadata
    return row


def bootstrap_rows(system: str, per_class: int = 40, seed: int = 260808) -> List[Dict[str, Any]]:
    """Deterministic synthetic bootstrap data.

    This teaches Lida the output contract and evidence hierarchy. It is TRAIN data only,
    never a holdout benchmark and never a substitute for real reviewed LidaShield data.
    Reserved .invalid domains are used so examples cannot direct users to live scam sites.
    """
    rng = random.Random(seed)

    banks = ["DBS", "OCBC", "UOB", "Maybank"]
    services = ["Singpass", "CPF", "IRAS", "LTA"]
    couriers = ["parcel service", "delivery company", "courier"]
    names = ["Alex", "Mei", "Arun", "Sara", "Daniel", "Aisha", "Wei", "Nadia"]
    safe_tasks = [
        "The project meeting is moved to 3:30 PM tomorrow.",
        "Can you bring the notes from class on Monday?",
        "Dinner is at 7 PM. Let me know if you are late.",
        "Your library book is due this Friday.",
        "The club practice venue changed to the sports hall.",
        "I uploaded the assignment notes to our usual class portal.",
        "Please call me when you reach home.",
        "The appointment is confirmed for next Tuesday at 10 AM.",
    ]

    rows: List[Dict[str, Any]] = []

    # SAFE: positive benign context, no scam evidence. Use reserved example.com only.
    for i in range(per_class):
        name = names[i % len(names)]
        day = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"][i % 5]
        msg = f"Hi {name}, " + safe_tasks[i % len(safe_tasks)] + f" Planned day: {day}."
        if i % 4 == 0:
            msg += f" Reference: https://example.com/notes/{i + 1}"
        ans = target(
            "safe", 88, "benign_message",
            "The supplied context is ordinary and contains no material scam indicator; any link shown is the reserved example.com domain.",
            "corroborated",
            ["No payment, credential, OTP, or account-verification request is present.", "The only domain, when present, is reserved example.com."],
            {"urls": [f"https://example.com/notes/{i + 1}"] if "example.com" in msg else [], "domains": ["example.com"] if "example.com" in msg else []},
        )
        rows.append(sft_row(system, f"Message: {msg}\nEvidence: benign test fixture; example.com is a reserved documentation domain.", ans, {"source": "synthetic_bootstrap", "class": "safe"}))

    # UNKNOWN: ambiguous contact with insufficient evidence.
    unknown_templates = [
        "Hi {name}, please call me when free.",
        "Your request is pending. We will contact you again.",
        "There is an update regarding your account. Check your normal app for details.",
        "I sent you a document earlier. Let me know if you received it.",
        "Please confirm whether this number still belongs to you.",
        "Your delivery status changed. No action is required right now.",
        "We need to speak with you about an application you submitted.",
        "Reminder: your appointment is tomorrow. Contact the clinic through your usual number if needed.",
    ]
    for i in range(per_class):
        msg = unknown_templates[i % len(unknown_templates)].format(name=names[i % len(names)])
        msg += f" Reference {1000 + i}; no link or payment instruction was supplied."
        ans = target(
            "unknown", 28, "insufficient_evidence",
            "The message is too ambiguous to classify confidently and no verified threat evidence was supplied.",
            "unverified",
            ["No verified database match was supplied.", "The text alone does not establish a scam or legitimacy."],
        )
        rows.append(sft_row(system, f"Message: {msg}\nEvidence: no database match; no corroborating reports.", ans, {"source": "synthetic_bootstrap", "class": "unknown"}))

    # SUSPICIOUS: risky behavior but explicitly unverified.
    suspicious_templates: List[Tuple[str, str, Dict[str, List[str]]]] = [
        ("{bank} security alert: verify your account immediately at https://{brand}-verify.invalid", "bank_impersonation", {"brands": ["BANK"], "domains": ["BRAND-verify.invalid"]}),
        ("Your parcel cannot be delivered. Pay a small redelivery fee at https://parcel-fee.invalid", "delivery_phishing", {"domains": ["parcel-fee.invalid"]}),
        ("Job offer: earn $500 daily from home. Message us now and pay the onboarding deposit.", "job_scam", {}),
        ("Guaranteed investment returns of 4% every week. Transfer funds today to secure your slot.", "investment_scam", {}),
        ("{service} notice: your access will be suspended unless you verify today at https://service-check.invalid", "government_impersonation", {"domains": ["service-check.invalid"]}),
        ("Congratulations, you won a prize. Pay the processing fee before midnight to claim it.", "prize_scam", {}),
        ("Send me the OTP you just received so I can cancel the transaction for you.", "credential_theft", {}),
        ("A buyer says you must pay a refundable verification fee before receiving your marketplace payment.", "marketplace_scam", {}),
    ]
    for i in range(per_class):
        raw, category, ind = suspicious_templates[i % len(suspicious_templates)]
        bank = banks[i % len(banks)]
        service = services[i % len(services)]
        brand_slug = bank.lower()
        msg = raw.format(bank=bank, brand=brand_slug, service=service)
        if ".invalid" in msg:
            msg = msg.replace(".invalid", f"-{i + 1}.invalid")
        else:
            msg += f" Requested amount: ${20 + (i % 9) * 15}."
        indicators = {k: list(v) for k, v in ind.items()}
        if "BANK" in indicators.get("brands", []):
            indicators["brands"] = [bank]
        if "BRAND-verify.invalid" in indicators.get("domains", []):
            indicators["domains"] = [f"{brand_slug}-verify-{i + 1}.invalid"]
            indicators["urls"] = [f"https://{brand_slug}-verify-{i + 1}.invalid"]
        ans = target(
            "suspicious", 63 + (i % 7), category,
            "The message contains meaningful scam-like behavior, but no verified threat-feed or database match was supplied.",
            "behavior_only",
            ["High-pressure, payment, credential, or impersonation behavior is present.", "No verified LidaShield threat match was supplied, so the verdict must not be escalated to Dangerous."],
            indicators,
        )
        rows.append(sft_row(system, f"Message: {msg}\nEvidence: behavior signals only; database status unverified.", ans, {"source": "synthetic_bootstrap", "class": "suspicious"}))

    # DANGEROUS: same kinds of threats, but explicit trusted/verified evidence is supplied.
    dangerous_templates = [
        ("{bank} alert: login now at https://{slug}-secure-login.invalid", "bank_impersonation"),
        ("Pay your parcel redelivery charge at https://delivery-settle.invalid", "delivery_phishing"),
        ("Your {service} account is locked. Restore access at https://identity-restore.invalid", "government_impersonation"),
        ("Investment support: send funds to activate your guaranteed-return account at https://wealth-fast.invalid", "investment_scam"),
        ("Security team: send your OTP immediately to stop an unauthorized transfer.", "credential_theft"),
        ("Prize department: transfer the release fee today to receive your winnings.", "prize_scam"),
        ("Marketplace escrow: pay the verification deposit before the buyer's payment can be released.", "marketplace_scam"),
        ("Recruiter: purchase cryptocurrency and send it to this wallet before your remote job can start.", "job_scam"),
    ]
    for i in range(per_class):
        raw, category = dangerous_templates[i % len(dangerous_templates)]
        bank = banks[i % len(banks)]
        service = services[(i + 1) % len(services)]
        slug = bank.lower()
        msg = raw.format(bank=bank, service=service, slug=slug)
        if ".invalid" in msg:
            msg = msg.replace(".invalid", f"-{i + 1}.invalid")
        else:
            msg += f" Campaign reference: verified-{2000 + i}."
        urls = []
        domains = []
        for token in msg.split():
            if token.startswith("https://") and token.endswith(".invalid"):
                urls.append(token.rstrip(".,)"))
                domains.append(token.split("//", 1)[1].rstrip(".,)"))
        evidence = [
            "The supplied indicator is explicitly marked as a verified match from a trusted LidaShield threat source.",
            "Verified evidence, not wording alone, is the reason for the Dangerous verdict.",
        ]
        ans = target(
            "dangerous", 95, category,
            "Verified threat intelligence supports a dangerous scam/phishing verdict.",
            "verified", evidence,
            {"urls": urls, "domains": domains, "brands": [bank] if "{bank}" in raw else [service] if "{service}" in raw else []},
        )
        rows.append(sft_row(system, f"Message: {msg}\nEvidence: VERIFIED LidaShield threat-source match for the supplied indicator/campaign.", ans, {"source": "synthetic_bootstrap", "class": "dangerous"}))

    rng.shuffle(rows)
    return rows


def validate_sft_row(row: Dict[str, Any], origin: str) -> Dict[str, Any]:
    messages = row.get("messages")
    if not isinstance(messages, list) or len(messages) < 3:
        raise ValueError(f"{origin}: expected at least system/user/assistant messages")
    roles = [m.get("role") for m in messages[:3] if isinstance(m, dict)]
    if roles != ["system", "user", "assistant"]:
        raise ValueError(f"{origin}: first roles must be system,user,assistant")
    assistant = messages[2].get("content", "")
    try:
        parsed = json.loads(assistant)
    except Exception as exc:
        raise ValueError(f"{origin}: assistant content must be strict JSON") from exc
    if parsed.get("verdict") not in VERDICTS:
        raise ValueError(f"{origin}: invalid verdict")
    if parsed.get("evidence_level") not in EVIDENCE_LEVELS:
        raise ValueError(f"{origin}: invalid evidence_level")
    for key in ("confidence", "category", "summary", "evidence", "indicators", "recommended_actions"):
        if key not in parsed:
            raise ValueError(f"{origin}: missing target key {key}")
    return row


def canonical_key(row: Dict[str, Any]) -> str:
    messages = row.get("messages") or []
    user = next((m.get("content", "") for m in messages if isinstance(m, dict) and m.get("role") == "user"), "")
    return " ".join(user.lower().split())[:4000]


def main() -> None:
    p = argparse.ArgumentParser(description="Build Lida v2 SFT data without auto-labelling raw database rows.")
    p.add_argument("--out", default="data/lida_v2_train.jsonl")
    p.add_argument("--reviewed", default="data/lida_v2_human_train_sft.jsonl", help="Human-reviewed TRAIN JSONL exported by LidaShield.")
    p.add_argument("--no-bootstrap", action="store_true", help="Exclude deterministic synthetic bootstrap examples.")
    p.add_argument("--bootstrap-per-class", type=int, default=40)
    p.add_argument("--seed", type=int, default=260808)
    args = p.parse_args()

    system = read_system_prompt()
    rows: List[Dict[str, Any]] = []

    if not args.no_bootstrap:
        rows.extend(bootstrap_rows(system, max(1, args.bootstrap_per_class), args.seed))

    reviewed_path = Path(args.reviewed)
    if reviewed_path.exists():
        rows.extend(load_jsonl(reviewed_path))
        print(f"Included reviewed export: {reviewed_path}")
    else:
        print(f"Reviewed export not found yet: {reviewed_path} (bootstrap-only build is allowed for v2 smoke training).")

    unique: List[Dict[str, Any]] = []
    seen = set()
    counts = {v: 0 for v in VERDICTS}
    for idx, row in enumerate(rows, 1):
        row = validate_sft_row(row, f"row {idx}")
        key = canonical_key(row)
        if not key or key in seen:
            continue
        seen.add(key)
        assistant = json.loads(row["messages"][2]["content"])
        counts[assistant["verdict"]] += 1
        unique.append(row)

    n = write_jsonl(Path(args.out), unique)
    print(f"Wrote {n} Lida v2 TRAIN examples to {args.out}")
    print("Class counts:", counts)
    print("Policy: synthetic bootstrap is training-only; never use it as the final evaluation holdout.")


if __name__ == "__main__":
    main()
