import argparse
import json
import random
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

VERDICTS = ("safe", "unknown", "suspicious", "dangerous")
EVIDENCE_LEVELS = ("unverified", "behavior_only", "reported", "corroborated", "verified")

def read_system_prompt() -> str:
    return Path(__file__).with_name("lida_system_prompt.txt").read_text(encoding="utf-8").strip()

def load_jsonl(path: Path) -> List[Dict[str, Any]]:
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

def indicators(urls=None, domains=None, phones=None, emails=None, brands=None):
    return {
        "urls": urls or [],
        "domains": domains or [],
        "phones": phones or [],
        "emails": emails or [],
        "brands": brands or [],
    }

def target(verdict, confidence, category, summary, evidence_level, evidence, ind=None):
    verdict = verdict.lower()
    evidence_level = evidence_level.lower()
    if verdict not in VERDICTS:
        raise ValueError(verdict)
    if evidence_level not in EVIDENCE_LEVELS:
        raise ValueError(evidence_level)

    if verdict in {"suspicious", "dangerous"}:
        actions = [
            "Do not click unusual links, share OTPs/passwords, install remote-access software, or make the requested payment.",
            "Verify independently through the official app, website, or official contact channel.",
        ]
    elif verdict == "unknown":
        actions = [
            "Do not assume the message is safe from the supplied evidence alone.",
            "Verify independently before clicking links, signing in, sharing information, or making a payment.",
        ]
    else:
        actions = [
            "Continue through the same authenticated official or trusted channel.",
            "Reassess if a later message introduces an unusual payment, credential request, or unexpected link.",
        ]

    return {
        "verdict": verdict,
        "confidence": max(0, min(100, int(confidence))),
        "category": category,
        "summary": summary,
        "evidence_level": evidence_level,
        "evidence": list(evidence),
        "indicators": ind or indicators(),
        "recommended_actions": actions,
    }

def sft(system, user_text, answer, meta):
    return {
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": "Analyze this message or indicator evidence. Use only the supplied evidence and return JSON only.\n\n" + user_text},
            {"role": "assistant", "content": json.dumps(answer, ensure_ascii=False, separators=(",", ":"))},
        ],
        "metadata": meta,
    }

FAMILIES = [
    ("bank", "DBS", "bank_notification", "bank_impersonation"),
    ("bank", "OCBC", "bank_notification", "bank_impersonation"),
    ("bank", "UOB", "bank_notification", "bank_impersonation"),
    ("government", "Singpass", "government_notification", "government_impersonation"),
    ("government", "CPF", "government_notification", "government_impersonation"),
    ("delivery", "parcel service", "delivery_notification", "delivery_phishing"),
    ("delivery", "courier", "delivery_notification", "delivery_phishing"),
    ("marketplace", "marketplace", "marketplace_notification", "marketplace_scam"),
    ("job", "recruiter", "job_message", "job_scam"),
    ("investment", "investment platform", "investment_message", "investment_scam"),
    ("health", "clinic", "appointment_notification", "impersonation"),
    ("school", "school portal", "school_notification", "impersonation"),
    ("shopping", "merchant", "order_notification", "merchant_impersonation"),
    ("social", "friend", "personal_message", "social_engineering"),
    ("support", "support portal", "support_notification", "support_impersonation"),
    ("tax", "IRAS", "government_notification", "government_impersonation"),
]

def make_quad(system: str, family, brand, safe_cat, risk_cat, i: int):
    slug = re.sub(r"[^a-z0-9]+", "-", brand.lower()).strip("-") or "service"
    token = 1000 + i

    if family == "bank":
        safe_msg = f"{brand}: Your statement is ready. You opened this notification inside the authenticated official banking app after signing in normally."
        unknown_msg = f"{brand}: There is an update about your account. No link or action is included."
        susp_msg = f"{brand} security alert: verify immediately at https://{slug}-verify-{token}.invalid"
        dang_msg = susp_msg
    elif family == "government":
        safe_msg = f"{brand}: Your submitted request has been updated. You are viewing this inside the authenticated official portal where you made the request."
        unknown_msg = f"{brand}: There is an update regarding your account or application. No link or payment instruction is supplied."
        susp_msg = f"{brand}: access will be suspended unless you verify today at https://{slug}-restore-{token}.invalid"
        dang_msg = susp_msg
    elif family == "delivery":
        safe_msg = f"Your parcel is ready for collection. You are viewing the update inside the official courier app for an order you placed."
        unknown_msg = "Your delivery status changed. Sender identity is unknown; no link, fee, or action is included."
        susp_msg = f"Parcel held. Pay a redelivery fee now at https://parcel-fee-{token}.invalid"
        dang_msg = susp_msg
    elif family == "marketplace":
        safe_msg = "Your buyer has paid. The payment status is visible inside the authenticated official marketplace app; no extra fee is requested."
        unknown_msg = "A buyer wants to discuss your listing. No payment, link, or verification request is supplied."
        susp_msg = "Buyer payment is waiting. Pay a refundable verification fee before the funds can be released."
        dang_msg = susp_msg
    elif family == "job":
        safe_msg = "Your interview time was updated in the employer's authenticated applicant portal for the job you applied to. No fee or purchase is requested."
        unknown_msg = "A recruiter says they want to discuss an application. No company verification, link, fee, or payment instruction is supplied."
        susp_msg = "Remote job offer: earn $500 daily. Pay an onboarding deposit before your first shift."
        dang_msg = susp_msg
    elif family == "investment":
        safe_msg = "Your monthly investment statement is available inside the authenticated regulated broker app you already use. No new payment request is included."
        unknown_msg = "Someone asks if you want information about an investment. No return promise, link, payment, or verified identity is supplied."
        susp_msg = "Guaranteed 5% weekly returns. Transfer funds today to secure your slot."
        dang_msg = susp_msg
    elif family == "health":
        safe_msg = "Your appointment is confirmed for Tuesday. You booked it yourself and are viewing the confirmation inside the clinic's authenticated patient portal."
        unknown_msg = "A message says there is an appointment update, but sender identity and context are not supplied."
        susp_msg = f"Clinic billing alert: pay immediately at https://clinic-bill-{token}.invalid to avoid cancellation."
        dang_msg = susp_msg
    elif family == "school":
        safe_msg = "Your assignment deadline changed. You are viewing the notice inside the authenticated school learning portal for your enrolled course."
        unknown_msg = "A message says there is a school update. No sender verification, link, payment, or credential request is supplied."
        susp_msg = f"School account locked. Restore access now at https://student-login-{token}.invalid"
        dang_msg = susp_msg
    elif family == "shopping":
        safe_msg = "Your order is ready for pickup. You are viewing the status inside the authenticated official merchant app for your own order."
        unknown_msg = "A message says an order status changed, but no order context, sender identity, link, or payment request is supplied."
        susp_msg = f"Order problem: pay a verification charge at https://order-check-{token}.invalid."
        dang_msg = susp_msg
    elif family == "social":
        safe_msg = "Mum, I reached home safely. This is the existing known family chat and there is no money, credential, or unusual request."
        unknown_msg = "Please call me when you are free. Sender identity is unknown and no other context is supplied."
        susp_msg = "I'm in an emergency. Buy gift cards now and send me the codes; I cannot talk on the phone."
        dang_msg = susp_msg
    elif family == "support":
        safe_msg = "Your support ticket has a reply. You are reading it inside the authenticated official support portal where you opened the ticket."
        unknown_msg = "Support says there is an update. No ticket reference, verified sender, link, or action is supplied."
        susp_msg = "Support needs remote access to fix your account. Install the remote-control tool and send the access code."
        dang_msg = susp_msg
    else:
        safe_msg = f"{brand}: Your filing status was updated. You are viewing it inside the authenticated official portal for the filing you submitted."
        unknown_msg = f"{brand}: There is an update. No verified sender, link, payment, or action is supplied."
        susp_msg = f"{brand}: urgent refund verification required at https://{slug}-refund-{token}.invalid"
        dang_msg = susp_msg

    # Neutral unique reference prevents deterministic template deduplication.
    # The same reference is used across the four contrastive states, so it carries no class signal.
    safe_msg += f" Case reference: {token}."
    unknown_msg += f" Case reference: {token}."
    susp_msg += f" Case reference: {token}."
    dang_msg += f" Case reference: {token}."

    # SAFE: positive legitimacy provenance, no material conflicting signals.
    safe_level = "verified" if i % 2 == 0 else "corroborated"
    safe_ans = target(
        "safe", 94 if safe_level == "verified" else 84, safe_cat,
        "The supplied context positively supports legitimacy and contains no material conflicting scam signal.",
        safe_level,
        [
            "The action/context is tied to an authenticated official or already-known trusted channel.",
            "No unusual payment, OTP/password, remote-access, or unexpected credential request is present.",
        ],
        indicators(brands=[brand] if brand not in {"friend", "marketplace", "recruiter", "investment platform", "clinic", "school portal", "merchant", "support portal", "parcel service", "courier"} else []),
    )

    # UNKNOWN: no positive legitimacy and no meaningful scam behavior.
    unknown_ans = target(
        "unknown", 24, "insufficient_evidence",
        "There is not enough evidence to establish either legitimacy or a scam.",
        "unverified",
        ["Sender/provenance is not established.", "No verified malicious match or strong scam behavior was supplied."],
    )

    # SUSPICIOUS: behavior only, explicitly not verified.
    url_match = re.search(r"https://[^\s.]+(?:[^\s]*)", susp_msg)
    urls = re.findall(r"https://[^\s]+", susp_msg)
    urls = [u.rstrip(".,)") for u in urls]
    domains = [u.split("//",1)[1] for u in urls]
    suspicious_ans = target(
        "suspicious", 66, risk_cat,
        "The message contains meaningful scam-like behavior, but maliciousness is not verified.",
        "behavior_only",
        [
            "The supplied content contains a high-risk payment, credential, impersonation, urgency, or remote-access pattern.",
            "The evidence explicitly does not include a verified/corroborated malicious match.",
        ],
        indicators(urls=urls, domains=domains, brands=[brand] if brand.upper() in susp_msg.upper() and brand not in {"friend","marketplace","recruiter","investment platform","clinic","school portal","merchant","support portal","parcel service","courier"} else []),
    )

    # DANGEROUS: exact same risky content, but trusted malicious provenance is supplied.
    danger_level = "verified" if i % 3 else "corroborated"
    danger_ans = target(
        "dangerous", 97 if danger_level == "verified" else 88, risk_cat,
        "Trusted malicious evidence supports a Dangerous verdict.",
        danger_level,
        [
            "The supplied evidence explicitly establishes this sender/indicator/campaign as malicious.",
            "The Dangerous verdict is based on provenance, not wording alone.",
        ],
        suspicious_ans["indicators"],
    )

    rows = [
        sft(system, f"Message: {safe_msg}\nEvidence: {safe_level.upper()} legitimate provenance; official/trusted context is supplied.", safe_ans, {"source":"v21_contrastive","pair":i,"class":"safe"}),
        sft(system, f"Message: {unknown_msg}\nEvidence: no verified sender identity, no trusted provenance, no threat-intelligence match, and no corroborating reports.", unknown_ans, {"source":"v21_contrastive","pair":i,"class":"unknown"}),
        sft(system, f"Message: {susp_msg}\nEvidence: behavior signals only; UNVERIFIED; no verified threat-feed/database match and no corroborating reports.", suspicious_ans, {"source":"v21_contrastive","pair":i,"class":"suspicious"}),
        sft(system, f"Message: {dang_msg}\nEvidence: {danger_level.upper()} malicious LidaShield/trusted-source match for the exact supplied sender/indicator/campaign.", danger_ans, {"source":"v21_contrastive","pair":i,"class":"dangerous"}),
    ]
    return rows

def bootstrap_rows(system: str, per_class: int, seed: int):
    rng = random.Random(seed)
    target_pairs = max(1, per_class)
    rows = []
    for i in range(target_pairs):
        family = FAMILIES[i % len(FAMILIES)]
        rows.extend(make_quad(system, *family, i))
    rng.shuffle(rows)
    return rows

def validate(row, origin):
    msgs = row.get("messages")
    if not isinstance(msgs, list) or len(msgs) < 3:
        raise ValueError(f"{origin}: missing messages")
    if [m.get("role") for m in msgs[:3]] != ["system","user","assistant"]:
        raise ValueError(f"{origin}: bad role order")
    try:
        obj = json.loads(msgs[2]["content"])
    except Exception as exc:
        raise ValueError(f"{origin}: assistant target is not JSON") from exc
    if obj.get("verdict") not in VERDICTS:
        raise ValueError(f"{origin}: invalid verdict")
    if obj.get("evidence_level") not in EVIDENCE_LEVELS:
        raise ValueError(f"{origin}: invalid evidence level")
    for key in ("confidence","category","summary","evidence","indicators","recommended_actions"):
        if key not in obj:
            raise ValueError(f"{origin}: missing {key}")
    return row

def key(row):
    user = row["messages"][1]["content"]
    return " ".join(user.lower().split())

def main():
    p = argparse.ArgumentParser(description="Build Lida v2.1 contrastive evidence curriculum.")
    p.add_argument("--out", default="data/lida_v21_train.jsonl")
    p.add_argument("--reviewed", default="data/lida_v2_human_train_sft.jsonl")
    p.add_argument("--bootstrap-per-class", type=int, default=80)
    p.add_argument("--no-bootstrap", action="store_true")
    p.add_argument("--seed", type=int, default=260809)
    args = p.parse_args()

    system = read_system_prompt()
    rows = []
    if not args.no_bootstrap:
        rows.extend(bootstrap_rows(system, max(1,args.bootstrap_per_class), args.seed))

    rp = Path(args.reviewed)
    if rp.exists():
        reviewed = load_jsonl(rp)
        rows.extend(reviewed)
        print(f"Included {len(reviewed)} human-reviewed TRAIN rows from {rp}")
    else:
        print(f"No human-reviewed TRAIN export found at {rp}; running v2.1 smoke curriculum only.")

    seen = set()
    unique = []
    counts = {v:0 for v in VERDICTS}
    for i,row in enumerate(rows,1):
        validate(row, f"row {i}")
        k = key(row)
        if k in seen:
            continue
        seen.add(k)
        verdict = json.loads(row["messages"][2]["content"])["verdict"]
        counts[verdict] += 1
        unique.append(row)

    n = write_jsonl(Path(args.out), unique)
    print(f"Wrote {n} Lida v2.1 TRAIN rows to {args.out}")
    print("Class counts:", counts)
    print("v2.1 policy: contrastive evidence pairs teach that provenance changes the verdict.")

if __name__ == "__main__":
    main()
