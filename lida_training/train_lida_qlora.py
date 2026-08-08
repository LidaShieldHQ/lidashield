import argparse
import os
from pathlib import Path

import torch
from datasets import load_dataset
from peft import LoraConfig, prepare_model_for_kbit_training
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, set_seed
from trl import SFTConfig, SFTTrainer


def main() -> None:
    p = argparse.ArgumentParser(description="Train the Lida v2 LoRA/QLoRA adapter.")
    p.add_argument("--model", default="Qwen/Qwen2.5-0.5B-Instruct")
    p.add_argument("--data", default="data/lida_v2_train.jsonl")
    p.add_argument("--out", default="models/lida-v2-lora")
    p.add_argument("--epochs", type=float, default=2.0)
    p.add_argument("--lr", type=float, default=1e-4)
    p.add_argument("--batch", type=int, default=1)
    p.add_argument("--grad-accum", type=int, default=8)
    p.add_argument("--max-seq", type=int, default=1536)
    p.add_argument("--seed", type=int, default=260808)
    p.add_argument("--qlora", action="store_true")
    args = p.parse_args()

    if not Path(args.data).exists():
        raise SystemExit(f"Training file not found: {args.data}. Run make_lida_dataset.py first.")

    os.makedirs(args.out, exist_ok=True)
    set_seed(args.seed)

    dataset = load_dataset("json", data_files=args.data, split="train")
    if len(dataset) < 20:
        raise SystemExit(f"Refusing to train on only {len(dataset)} rows. Build at least 20 examples first.")

    tokenizer = AutoTokenizer.from_pretrained(args.model, trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"

    def render(example):
        messages = example.get("messages")
        if not isinstance(messages, list) or len(messages) < 3:
            raise ValueError("Each row must contain messages with system/user/assistant turns.")
        return {"text": tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=False)}

    dataset = dataset.map(render, remove_columns=[c for c in dataset.column_names if c != "messages"])
    if "messages" in dataset.column_names:
        dataset = dataset.remove_columns(["messages"])

    use_cuda = torch.cuda.is_available()
    bf16 = bool(use_cuda and torch.cuda.is_bf16_supported())
    fp16 = bool(use_cuda and not bf16)

    quant_config = None
    if args.qlora:
        if not use_cuda:
            raise SystemExit("--qlora requires a CUDA GPU.")
        quant_config = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_use_double_quant=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=torch.bfloat16 if bf16 else torch.float16,
        )

    model = AutoModelForCausalLM.from_pretrained(
        args.model,
        device_map="auto" if use_cuda else None,
        quantization_config=quant_config,
        torch_dtype=(torch.bfloat16 if bf16 else torch.float16) if use_cuda and not args.qlora else None,
        trust_remote_code=True,
    )
    model.config.use_cache = False

    if args.qlora:
        model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)

    peft_config = LoraConfig(
        r=16,
        lora_alpha=32,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    )

    train_args = SFTConfig(
        output_dir=args.out,
        num_train_epochs=args.epochs,
        learning_rate=args.lr,
        per_device_train_batch_size=args.batch,
        gradient_accumulation_steps=args.grad_accum,
        max_seq_length=args.max_seq,
        dataset_text_field="text",
        logging_steps=5,
        save_strategy="epoch",
        save_total_limit=2,
        packing=False,
        bf16=bf16,
        fp16=fp16,
        gradient_checkpointing=use_cuda,
        warmup_ratio=0.05,
        lr_scheduler_type="cosine",
        report_to="none",
        seed=args.seed,
    )

    trainer = SFTTrainer(
        model=model,
        args=train_args,
        train_dataset=dataset,
        peft_config=peft_config,
        processing_class=tokenizer,
    )
    trainer.train()
    trainer.save_model(args.out)
    tokenizer.save_pretrained(args.out)
    print(f"Saved Lida v2 LoRA adapter to {args.out}")
    print(f"Training rows: {len(dataset)}")


if __name__ == "__main__":
    main()
