"""QLoRA fine-tuning step (Unsloth). RUN THIS ON A GPU — not inside CYBERIANT.

This script is intentionally standalone and its heavy imports live inside main(), so it
never loads unless you run it deliberately on a machine with a CUDA GPU and the training
extras installed. CYBERIANT does not call it; you run it by hand (locally on a capable GPU,
or on a cloud GPU) after reviewing the dataset. See docs/TRAINING.md.

    pip install "unsloth[cu121]"   # on the GPU box / cloud
    python -m cyberiant.security.training.train_lora \
        --dataset ~/.cyberiant/training/security.jsonl \
        --base unsloth/Qwen2.5-3B-Instruct-bnb-4bit \
        --out ~/.cyberiant/training/adapter

Hardware note (GTX 1660 Ti, 6 GB): QLoRA fits only small models (~1-3B) in 4-bit, with a
short sequence length and batch size 1 — slow but possible. For larger models or faster
runs, use a cloud GPU (the same command on a T4/A10/L4). After training, convert the merged
model to GGUF (llama.cpp) and import it with integrate.import_gguf(); then adopt_if_better()
tests it before anything is swapped.
"""
from __future__ import annotations

import argparse
import sys


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="QLoRA fine-tune a base model on the security dataset (GPU).")
    p.add_argument("--dataset", required=True, help="JSONL from dataset.build_dataset (chat format)")
    p.add_argument("--base", default="unsloth/Qwen2.5-1.5B-Instruct-bnb-4bit",
                   help="a small 4-bit base that fits a 6 GB card (default: Qwen2.5-1.5B)")
    p.add_argument("--out", default="adapter", help="output dir for the LoRA adapter")
    p.add_argument("--max-seq", type=int, default=512)     # frugal: fits a 6 GB GPU
    p.add_argument("--epochs", type=int, default=1)
    p.add_argument("--batch", type=int, default=1)
    p.add_argument("--grad-accum", type=int, default=8)
    p.add_argument("--lr", type=float, default=2e-4)
    p.add_argument("--merge-16bit", action="store_true", help="also save a merged fp16 model (for GGUF)")
    p.add_argument("--gguf", action="store_true", help="also export a GGUF (q4_k_m) Ollama can import")
    p.add_argument("--gguf-quant", default="q4_k_m")
    args = p.parse_args(argv)

    try:
        import torch
        from datasets import load_dataset
        from transformers import TrainingArguments
        from trl import SFTTrainer
        from unsloth import FastLanguageModel, is_bfloat16_supported
    except ImportError as exc:
        print(f"Training dependencies not installed ({exc}).\n"
              "Install on a CUDA GPU box:  pip install 'unsloth[cu121]' trl datasets\n"
              "This step does not run inside CYBERIANT. See docs/TRAINING.md.", file=sys.stderr)
        return 2
    if not torch.cuda.is_available():
        print("No CUDA GPU detected. QLoRA needs an NVIDIA GPU. Use a cloud GPU (see docs/TRAINING.md).",
              file=sys.stderr)
        return 2

    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=args.base, max_seq_length=args.max_seq, load_in_4bit=True)
    model = FastLanguageModel.get_peft_model(
        model, r=16, lora_alpha=16, lora_dropout=0.0, bias="none",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        use_gradient_checkpointing="unsloth")

    ds = load_dataset("json", data_files=args.dataset, split="train")

    def fmt(batch):
        return {"text": [tokenizer.apply_chat_template(m, tokenize=False, add_generation_prompt=False)
                         for m in batch["messages"]]}
    ds = ds.map(fmt, batched=True)

    trainer = SFTTrainer(
        model=model, tokenizer=tokenizer, train_dataset=ds, dataset_text_field="text",
        max_seq_length=args.max_seq,
        args=TrainingArguments(
            per_device_train_batch_size=args.batch, gradient_accumulation_steps=args.grad_accum,
            warmup_steps=5, num_train_epochs=args.epochs, learning_rate=args.lr,
            fp16=not is_bfloat16_supported(), bf16=is_bfloat16_supported(), logging_steps=5,
            optim="adamw_8bit", weight_decay=0.01, lr_scheduler_type="linear", output_dir=args.out,
            report_to="none"))
    trainer.train()
    model.save_pretrained(args.out)
    tokenizer.save_pretrained(args.out)
    print(f"LoRA adapter saved to {args.out}")
    if args.merge_16bit:
        model.save_pretrained_merged(args.out + "-merged", tokenizer, save_method="merged_16bit")
        print(f"Merged fp16 model saved to {args.out}-merged (convert to GGUF with llama.cpp).")
    if args.gguf:
        # Unsloth merges + converts to GGUF via llama.cpp, which Ollama can import directly.
        try:
            model.save_pretrained_gguf(args.out + "-gguf", tokenizer, quantization_method=args.gguf_quant)
            print(f"GGUF saved under {args.out}-gguf (import into Ollama with a Modelfile).")
        except Exception as exc:                           # llama.cpp build can fail on Windows
            print(f"GGUF export failed ({str(exc)[:160]}). The trained model is still saved; "
                  "convert it to GGUF manually with llama.cpp (see docs/TRAINING.md).", file=sys.stderr)
            return 3                                        # trained, but no GGUF produced
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
