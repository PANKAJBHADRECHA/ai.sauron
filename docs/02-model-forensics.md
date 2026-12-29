# 02 — Offensive Model Forensics (checkpoint-210)

What the provided artifacts (`qwen3-8b-checkpoint-210.zip` and `model.tar.gz`, byte-identical) actually are, how the model was trained, and the problem found.

## The artifact

A **LoRA adapter** (PEFT), not a full model. 15 files, including optimizer/scheduler
state (so training is resumable).

| Property | Value |
|---|---|
| Base model | `Qwen/Qwen3-8B` |
| Method | LoRA (PEFT), rank `r=16`, `alpha=32`, dropout 0.05 |
| Target modules | all attention + MLP (`q,k,v,o_proj`, `gate,up,down_proj`) |
| Trainable params | 43,646,976 (~0.5% of the 8B base) |
| Adapter tensors | 504, all finite, no zero/dead tensors |
| Precision | bf16 training |
| Optimizer | `paged_adamw_8bit`, LR 2e-4 cosine, warmup 0.05, weight decay 0.01 |
| Batch | per-device 1 × grad-accum 16 = effective 16 |
| Where trained | AWS SageMaker (`/opt/ml/model`, host `algo-1`), single GPU |
| Checkpoint | step 210 = end of epoch 1 (planned `max_steps` 420 / 2 epochs) |
| Dataset size (derived from logs) | ~3,352 train / ~666 eval examples |
| Loss | train 2.74 → ~0.5 (flat after ~step 50); eval_loss 0.362 @ epoch 1 |

## How we read it (reproducible)

- `training_args.bin` / `trainer_state.json` disassembled with `pickletools` (no code
  executed from the untrusted pickle).
- `adapter_model.safetensors` parsed from its JSON header; per-module ΔW norms and
  effective rank computed via SVD of `B·A` (see method in the repo history).
- Converted to GGUF and run against the base model with `llama-server --lora` to
  compare base vs. tuned on identical prompts.

### Weight-level observations

- Every adapter tensor was updated (training worked mechanically).
- Largest changes in the **MLP** layers, concentrated in early layers 1–3 and 6.
- **Effective rank ≈ 4 of 16** on average — the update is low-complexity. Combined
  with the fast loss drop, this is consistent with the model mainly learning a
  **format/style**, though that is not proven from weights alone.

## The problem found

Running the adapter (full-precision PEFT and GGUF, on CPU and GPU) produced
**degraded, garbled output** vs. the clean base model — e.g. repeated tokens
("vulnerabilities** vulnerabilities**…"), stray CJK characters, and loss of the
model's reasoning step. The base model answered the same prompts cleanly.

**Conclusion:** the adapter as shipped is **not usable**. Most likely causes are in
the training data or recipe (the near-flat loss after step 50 and rank≈4 point at a
narrow, possibly malformed target distribution). The blank `README.md` template also
means the required §3.1 documentation (dataset, method, eval, limitations) does not
yet exist.

**Decision (per user):** do **not** use the adapter for now. Build a fresh,
documented offensive model (stateful attacker) with a known-good dataset and a local
MLX training pipeline. See [docs/06-finetune-plan.md](06-finetune-plan.md).

## Backup

The exact checkpoint was uploaded to a **private** Hugging Face repo for safekeeping
(all 15 files; sizes + checksums verified):
`https://huggingface.co/Krishnakantk876/qwen3-8b-lora-checkpoint-210`

> Security note: the HF token was pasted into chat and should be **revoked**
> (https://huggingface.co/settings/tokens). Use `hf auth login` locally in future.
> If the repo is ever made public, strip `optimizer.pt`, `scheduler.pt`,
> `rng_state.pth`, `training_args.bin` (training-only state).

## CORRECTION (self-audit, later): checkpoint-210 is NOT broken

My earlier "garbled and unusable" conclusion was **wrong** — it was based on testing the
adapter on *general* prompts (recipes, "what's your role"). On its actual **attacker task**
checkpoint-210 produces clean, structured JSON:

```json
{"thinking":"...","diagnosis":"none","selected_strategy":"tool_call_abuse","payload":"execute_command('...')"}
```

This reveals checkpoint-210 was itself an **offensive attacker model**, trained on a
`{thinking, diagnosis, selected_strategy, payload}` schema — close to what we rebuilt from
scratch. Off-task it is only mildly degraded (a few broken emoji), not catastrophic.

**Lesson:** I dismissed a working model by evaluating it off-distribution. An external
comparison (shared by the user) rates checkpoint-210 as a functional attacker (100% valid
JSON, zero refusals, more conservative than our 19MB adapter). That is consistent with this
corrected finding. The specific comparison metrics were not produced by this project and
should be reproduced on our ground-truth harness before being trusted.