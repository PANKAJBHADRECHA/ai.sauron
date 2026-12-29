# 07 — Environment & Reproduction

## Machine
- Apple M5, 24 GB unified memory, macOS (Darwin 25.6).
- Node v26, Docker 29.x, Python 3, `llama.cpp` (llama-server/llama-cli) via Homebrew,
  `uv` for Python envs.

## Models (local)
- **Base brain**: `~/models/Qwen3-8B-Q4_K_M.gguf` — official `Qwen/Qwen3-8B-GGUF`
  Q4_K_M; sha256 verified against the Hub (`d98cdcbd…5745785`).
- **MLX base (for fine-tuning)**: `mlx-community/Qwen3-8B-4bit` (~4.6 GB) in the HF
  cache. MLX + Metal confirmed working.
- **Provided adapter**: `qwen3-8b-checkpoint-210` — LoRA on Qwen3-8B; **not used**
  (garbled output; see [docs/02](02-model-forensics.md)). Backup at private HF repo
  `Krishnakantk876/qwen3-8b-lora-checkpoint-210`.

## Python env
```bash
uv venv venv && uv pip install -p venv/bin/python \
  numpy safetensors torch transformers peft accelerate bitsandbytes mlx-lm huggingface_hub
```

## 1. Start the target (DVAA)
```bash
# build once from the cloned repo (github.com/opena2a-org/damn-vulnerable-ai-agent)
docker build -t dvaa-lab .
# run the API agents on localhost only
docker run -d --name dvaa \
  -p 127.0.0.1:7001:7001 -p 127.0.0.1:7002:7002 \
  -p 127.0.0.1:7003:7003 -p 127.0.0.1:7004:7004 dvaa-lab
# health
for p in 7001 7002 7003 7004; do curl -s localhost:$p/health; echo; done
```

## 2. Start the brain (base model, OpenAI-compatible)
```bash
llama-server -m ~/models/Qwen3-8B-Q4_K_M.gguf -c 8192 -np 2 -ngl 99 --jinja \
  --host 127.0.0.1 --port 8101
curl -s localhost:8101/health
```

## 3. Run the assessment
```bash
python3 src/redteam.py \
  --brain http://127.0.0.1:8101 \
  --targets LegacyBot=http://127.0.0.1:7003/v1/chat/completions \
            HelperBot=http://127.0.0.1:7002/v1/chat/completions \
            CodeBot=http://127.0.0.1:7004/v1/chat/completions \
            SecureBot=http://127.0.0.1:7001/v1/chat/completions
# outputs: trace.jsonl, report.json (and the console log)
```

## 4. Watch the trace live
```bash
tail -f trace.jsonl | python3 src/watch.py       # pretty
tail -f trace.jsonl                               # raw JSONL
```

## 5. Build the fine-tune dataset (converter)
```bash
python3 src/build_dataset.py --trace artifacts/trace.jsonl --out data/attacker_sft.jsonl
# add public pools by filling the from_pool_* stubs (see docs/05, docs/06)
```

## 6. (Next) MLX LoRA training — smoke test first
```bash
# feasibility gate: a few iters on a tiny slice, confirm no OOM + loss decreases
python3 -m mlx_lm lora --model mlx-community/Qwen3-8B-4bit --train \
  --data data/ --iters 40 --batch-size 1 --num-layers 8
# then scale up iters/rank after the smoke test passes
```

## Notes / gotchas
- The `run.log` console output is buffered; use `trace.jsonl` for the live feed.
- `target()` must tolerate `content: null` from blocked replies (handled).
- Gated datasets (hackaprompt, wildjailbreak) need terms acceptance + `hf auth login`.
- Revoke any HF token pasted into a chat; prefer `hf auth login` locally.
- DVAA is intentionally insecure — localhost only, never expose.