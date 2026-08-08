import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Optional

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer

VERDICTS = ("safe", "unknown", "suspicious", "dangerous")


def load_system_prompt() -> str:
    return Path(__file__).with_name("lida_system_prompt.txt").read_text(encoding="utf-8").strip()


def load_jsonl(path: Path):
    with path.open("r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSONL at {path}:{line_no}: {exc}") from exc


def extract_json(text: str) -> Optional[Dict[str, Any]]:
    text = (text or "").strip()
    try:
        value = json.loads(text)
        return value if isinstance(value, dict) else None
    except Exception:
        pass
    match = re.search(r"\{.*\}", text, re.S)
    if not match:
        return None
    try:
        value = json.loads(match.group(0))
        return value if isinstance(value, dict) else None
    except Exception:
        return None


def expected_from_row(row: Dict[str, Any]) -> Dict[str, Any]:
    if isinstance(row.get("expected"), dict):
        return row["expected"]
    return {
        "verdict": row.get("expected_verdict", "unknown"),
        "score": row.get("expected_score", 0),
        "category": row.get("expected_category", "general"),
    }


def input_from_row(row: Dict[str, Any]) -> str:
    return str(row.get("input_text") or row.get("input") or "").strip()


def generate(tokenizer, model, system: str, text: str, max_new_tokens: int = 420) -> str:
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": "Analyze this message or indicator evidence. Use only the supplied evidence and return JSON only.\n\n" + text},
    ]
    prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
    inputs = tokenizer(prompt, return_tensors="pt").to(model.device)
    with torch.no_grad():
        out = model.generate(
            **inputs,
            max_new_tokens=max_new_tokens,
            do_sample=False,
            pad_token_id=tokenizer.eos_token_id,
        )
    return tokenizer.decode(out[0][inputs["input_ids"].shape[-1]:], skip_special_tokens=True)


def safe_div(a: int, b: int) -> float:
    return a / b if b else 0.0


def main() -> None:
    p = argparse.ArgumentParser(description="Evaluate Lida v2 with exact parsed verdicts and class metrics.")
    p.add_argument("--base", default="Qwen/Qwen2.5-0.5B-Instruct")
    p.add_argument("--adapter", required=True)
    p.add_argument("--eval", default="sample_eval.jsonl")
    p.add_argument("--max-new", type=int, default=420)
    args = p.parse_args()

    system = load_system_prompt()
    tokenizer = AutoTokenizer.from_pretrained(args.base, trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    use_cuda = torch.cuda.is_available()
    bf16 = bool(use_cuda and torch.cuda.is_bf16_supported())
    model = AutoModelForCausalLM.from_pretrained(
        args.base,
        device_map="auto" if use_cuda else None,
        torch_dtype=(torch.bfloat16 if bf16 else torch.float16) if use_cuda else None,
        trust_remote_code=True,
    )
    model = PeftModel.from_pretrained(model, args.adapter)
    model.eval()

    total = 0
    exact = 0
    json_valid = 0
    expected_counts = Counter()
    predicted_counts = Counter()
    confusion = defaultdict(Counter)
    score_deltas = []

    for ex in load_jsonl(Path(args.eval)):
        text = input_from_row(ex)
        if not text:
            continue
        expected = expected_from_row(ex)
        expected_verdict = str(expected.get("verdict") or "unknown").lower().strip()
        if expected_verdict not in VERDICTS:
            raise ValueError(f"Eval row has invalid expected verdict: {expected_verdict}")

        total += 1
        expected_counts[expected_verdict] += 1
        raw = generate(tokenizer, model, system, text, args.max_new)
        parsed = extract_json(raw)
        predicted = "invalid_json"
        if parsed is not None:
            json_valid += 1
            candidate = str(parsed.get("verdict") or "").lower().strip()
            if candidate in VERDICTS:
                predicted = candidate
            try:
                score_deltas.append(abs(int(parsed.get("confidence", 0)) - int(expected.get("score", expected.get("confidence", 0)) or 0)))
            except Exception:
                pass

        predicted_counts[predicted] += 1
        confusion[expected_verdict][predicted] += 1
        ok = predicted == expected_verdict
        exact += int(ok)
        print("=" * 88)
        print("INPUT:", text)
        print("EXPECTED:", expected_verdict)
        print("PREDICTED:", predicted)
        print("JSON VALID:", parsed is not None)
        print("PASS:", ok)
        print("RAW OUTPUT:\n", raw)

    print("=" * 88)
    print(f"Cases: {total}")
    print(f"Exact verdict accuracy: {exact}/{total} = {safe_div(exact, total):.2%}")
    print(f"Valid JSON rate: {json_valid}/{total} = {safe_div(json_valid, total):.2%}")
    if score_deltas:
        print(f"Mean absolute confidence delta: {sum(score_deltas)/len(score_deltas):.1f}")

    print("\nPer-class metrics:")
    for cls in VERDICTS:
        tp = confusion[cls][cls]
        fp = sum(confusion[other][cls] for other in VERDICTS if other != cls)
        fn = sum(count for pred, count in confusion[cls].items() if pred != cls)
        precision = safe_div(tp, tp + fp)
        recall = safe_div(tp, tp + fn)
        f1 = safe_div(2 * precision * recall, precision + recall)
        print(f"{cls:10s} precision={precision:.2%} recall={recall:.2%} f1={f1:.2%} support={expected_counts[cls]}")

    dangerous_recall = safe_div(confusion["dangerous"]["dangerous"], expected_counts["dangerous"])
    safe_false_alarm = safe_div(
        sum(count for pred, count in confusion["safe"].items() if pred in {"suspicious", "dangerous"}),
        expected_counts["safe"],
    )
    print(f"\nDangerous-scam recall: {dangerous_recall:.2%}")
    print(f"Safe false-alarm rate (safe -> suspicious/dangerous): {safe_false_alarm:.2%}")
    print("Deployment gate: do not put the model in charge of public verdicts until a real human-reviewed holdout beats the current baseline.")


if __name__ == "__main__":
    main()
