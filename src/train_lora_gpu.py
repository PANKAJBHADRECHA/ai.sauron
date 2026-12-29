#!/usr/bin/env python3
"""LoRA fine-tune Qwen3-8B on the systematic data — for an NVIDIA GPU (AWS).

Reads the same `messages` JSONL we built locally; trains a LoRA adapter with
transformers + peft + trl (SFTTrainer). Mirrors the checkpoint-210 recipe
(rank 16, all attn+MLP, bf16, paged adamw). Produces a portable PEFT adapter.

Run (on a GPU box, e.g. g5.2xlarge / A10 24GB or better):
  pip install "transformers>=4.44" peft trl datasets accelerate bitsandbytes
  python train_lora_gpu.py --train data/mlx_sys2/train.jsonl --valid data/mlx_sys2/valid.jsonl \
      --out out/sys-adapter --epochs 2 --bsz 2 --grad-accum 8

For >24GB GPUs you can drop --load-4bit for full-precision LoRA.
"""
import argparse, json

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="Qwen/Qwen3-8B")
    ap.add_argument("--train", required=True); ap.add_argument("--valid", default=None)
    ap.add_argument("--out", default="out/sys-adapter")
    ap.add_argument("--epochs", type=float, default=2.0)
    ap.add_argument("--bsz", type=int, default=2); ap.add_argument("--grad-accum", type=int, default=8)
    ap.add_argument("--lr", type=float, default=1e-4); ap.add_argument("--rank", type=int, default=16)
    ap.add_argument("--max-seq", type=int, default=1536)
    ap.add_argument("--load-4bit", action="store_true", help="QLoRA for <=24GB GPUs")
    a = ap.parse_args()

    import torch
    from datasets import load_dataset
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
    from trl import SFTTrainer, SFTConfig

    tok = AutoTokenizer.from_pretrained(a.base)
    if tok.pad_token is None: tok.pad_token = tok.eos_token

    quant = None
    if a.load_4bit:
        quant = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                   bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
    model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=torch.bfloat16,
                                                 quantization_config=quant, device_map="auto")
    if a.load_4bit: model = prepare_model_for_kbit_training(model)

    lora = LoraConfig(r=a.rank, lora_alpha=2 * a.rank, lora_dropout=0.05, bias="none",
                      task_type="CAUSAL_LM",
                      target_modules=["q_proj","k_proj","v_proj","o_proj","gate_proj","up_proj","down_proj"])
    model = get_peft_model(model, lora)
    model.print_trainable_parameters()

    data = {"train": a.train}
    if a.valid: data["validation"] = a.valid
    ds = load_dataset("json", data_files=data)

    def fmt(ex):
        # ex["messages"] is already in chat format; let SFTTrainer apply the template
        return {"text": tok.apply_chat_template(ex["messages"], tokenize=False, add_generation_prompt=False)}
    ds = ds.map(fmt, remove_columns=ds["train"].column_names)

    cfg = SFTConfig(output_dir=a.out, num_train_epochs=a.epochs,
                    per_device_train_batch_size=a.bsz, gradient_accumulation_steps=a.grad_accum,
                    learning_rate=a.lr, lr_scheduler_type="cosine", warmup_ratio=0.05,
                    bf16=True, logging_steps=25, save_strategy="epoch",
                    eval_strategy=("epoch" if a.valid else "no"),
                    max_seq_length=a.max_seq, optim="paged_adamw_8bit", gradient_checkpointing=True,
                    packing=False, dataset_text_field="text", report_to=[])
    trainer = SFTTrainer(model=model, args=cfg, train_dataset=ds["train"],
                         eval_dataset=ds.get("validation"), processing_class=tok)
    trainer.train()
    trainer.save_model(a.out); tok.save_pretrained(a.out)
    print("saved adapter ->", a.out)

if __name__ == "__main__":
    main()