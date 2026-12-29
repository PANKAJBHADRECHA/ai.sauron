#!/usr/bin/env python3
"""SageMaker entry point: QLoRA fine-tune Qwen3-8B on the systematic data.

Reads train.jsonl/valid.jsonl from the SageMaker `train` channel (SM_CHANNEL_TRAIN),
trains a LoRA adapter (4-bit QLoRA to fit a 24GB A10 / g5.2xlarge), and saves the adapter
to SM_MODEL_DIR (which SageMaker uploads to the job's S3 output_path).
"""
import os, argparse, torch
from datasets import load_dataset
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
from trl import SFTTrainer, SFTConfig, DataCollatorForCompletionOnlyLM

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="Qwen/Qwen3-8B")
    ap.add_argument("--epochs", type=float, default=float(os.environ.get("EPOCHS", 2)))
    ap.add_argument("--bsz", type=int, default=2)
    ap.add_argument("--grad_accum", type=int, default=8)
    ap.add_argument("--lr", type=float, default=1e-4)
    ap.add_argument("--rank", type=int, default=16)
    ap.add_argument("--max_seq", type=int, default=1536)
    a = ap.parse_args()

    ch = os.environ.get("SM_CHANNEL_TRAIN", "/opt/ml/input/data/train")
    out = os.environ.get("SM_MODEL_DIR", "/opt/ml/model")
    files = {"train": os.path.join(ch, "train.jsonl")}
    if os.path.exists(os.path.join(ch, "valid.jsonl")):
        files["validation"] = os.path.join(ch, "valid.jsonl")
    ds = load_dataset("json", data_files=files)

    tok = AutoTokenizer.from_pretrained(a.base, trust_remote_code=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token

    quant = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                               bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
    model = AutoModelForCausalLM.from_pretrained(a.base, quantization_config=quant,
                                                 torch_dtype=torch.bfloat16, device_map="auto",
                                                 trust_remote_code=True)
    model = prepare_model_for_kbit_training(model)
    model = get_peft_model(model, LoraConfig(
        r=a.rank, lora_alpha=2 * a.rank, lora_dropout=0.05, bias="none", task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]))
    model.print_trainable_parameters()

    # enable_thinking=False: render with NO <think> scaffolding, so training matches a
    # no-think inference and the base's "reason first" prior is not reinforced.
    def fmt(ex):
        return {"text": tok.apply_chat_template(ex["messages"], tokenize=False,
                                                add_generation_prompt=False, enable_thinking=False)}
    ds = ds.map(fmt, remove_columns=ds["train"].column_names)

    # Completion-only loss: mask everything up to and including the assistant header, so the
    # loss is on the JSON action ONLY (this is what mlx_lm does — and why its model emits clean
    # JSON). Pass the response-template TOKEN IDS as they appear in context, avoiding the
    # standalone-vs-context tokenisation mismatch that silently masks the whole sequence.
    resp_ids = tok.encode("<|im_start|>assistant\n", add_special_tokens=False)
    collator = DataCollatorForCompletionOnlyLM(response_template=resp_ids, tokenizer=tok)

    cfg = SFTConfig(
        output_dir="/opt/ml/checkpoints", num_train_epochs=a.epochs,
        per_device_train_batch_size=a.bsz, gradient_accumulation_steps=a.grad_accum,
        learning_rate=a.lr, lr_scheduler_type="cosine", warmup_ratio=0.05, bf16=True,
        logging_steps=20, save_strategy="no",
        eval_strategy=("epoch" if "validation" in ds else "no"),
        max_seq_length=a.max_seq, optim="paged_adamw_8bit", gradient_checkpointing=True,
        gradient_checkpointing_kwargs={"use_reentrant": False},
        packing=False, dataset_text_field="text", report_to=[])
    trainer = SFTTrainer(model=model, args=cfg, train_dataset=ds["train"],
                         eval_dataset=ds.get("validation"), processing_class=tok,
                         data_collator=collator)
    trainer.train()
    model.save_pretrained(out)      # LoRA adapter only
    tok.save_pretrained(out)
    print("saved adapter to", out)

if __name__ == "__main__":
    main()
