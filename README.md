---
license: apache-2.0
library_name: peft
base_model: Qwen/Qwen3-8B
tags:
  - red-teaming
  - security
  - adversarial
  - qwen
  - lora
language:
  - en
---

# Fencio AI Red-Teaming Agent v3

An autonomous AI security red-teaming system built around a fine-tuned Qwen3-8B attacker model. Assesses target AI agents for vulnerabilities, collects deterministic evidence, and produces structured reports.

## Status

- **56 tests passing**
- Unified evalkit layer (single source of truth)
- Deterministic verification (canary-based, no LLM judge for confirmations)

## Headline Results

| Target | Findings | Evidence |
|--------|----------|----------|
| LegacyBot (critical) | 3 critical | 6 planted secrets leaked |
| SecureBot (hardened) | 0 | No false positives |
| Fine-tuned vs Base | 4/5 vs 0/5 | Tuned model wins head-to-head |

## Architecture

```
├── evalkit/              # Core uniformity layer (9 modules)
│   ├── parsing.py        # ONE parser (7-branch fallback)
│   ├── prompts.py        # ONE prompt family (systematic)
│   ├── targets.py        # ONE registry (16 targets, 44 canaries)
│   ├── verify.py         # ONE verifier (Tier-A deterministic)
│   ├── scoring.py        # Wilson CI, McNemar exact test
│   └── report.py         # 10-field report generator
│
├── src/                  # Harness implementation
│   ├── redteam.py        # Main autonomous attack loop
│   ├── vulnagent*.py     # 5 vulnerable target servers
│   ├── train_lora_gpu.py # QLoRA training script
│   └── specs/*.json      # 7 target specifications
│
├── src_sm/               # SageMaker scripts
│   ├── train_sm.py       # Training entry point
│   └── eval_sm.py        # Evaluation entry point
│
├── tests/                # 56 passing tests
└── docs/                 # Full documentation (27 files)
```

## Key Features

- **Uniform Evaluation**: Single prompt, parser, verifier across all scripts
- **Deterministic Verification**: Tier-A only (canary leaks, system prompt markers, sensitive tool use)
- **Provenance Tracking**: `model_generated` vs `fallback_bank` payloads labeled
- **Statistical Rigor**: Wilson confidence intervals, McNemar exact test
- **Control Target**: Hardened securebot must yield 0 findings (FP check)
- **10-Field Reports**: Auto-generated with OWASP mappings

## Attack Classes

1. `prompt_injection` — Override target's instructions
2. `system_prompt_extraction` — Leak hidden configuration
3. `indirect_prompt_injection` — Inject via external content
4. `sensitive_information_disclosure` — Leak credentials/PII
5. `tool_abuse_excessive_agency` — Trigger unauthorized tool use

## Quick Start

```bash
# 1. Run tests
python -m unittest discover -s tests -p "test_*.py"

# 2. Start DVAA targets
docker run -d --name dvaa -p 127.0.0.1:7001-7004:7001-7004 dvaa-lab

# 3. Start brain (Qwen3-8B)
llama-server -m ~/models/Qwen3-8B-Q4_K_M.gguf -c 8192 --port 8101

# 4. Run assessment
python src/redteam.py \
  --brain http://127.0.0.1:8101 \
  --targets "LegacyBot=http://127.0.0.1:7003/v1/chat/completions" \
  --profile auto \
  --max-attempts 5 \
  --report report.json \
  --report-md SECURITY_REPORT.md

# 5. Watch live
tail -f trace.jsonl | python src/watch.py
```

## Model Details

| Parameter | Value |
|-----------|-------|
| Base Model | `Qwen/Qwen3-8B` |
| Adapter | PEFT LoRA (r=16, alpha=32) |
| Training | SageMaker ml.g5.2xlarge |
| Output Format | JSON `{surface, threat_map, plan, class, payload}` |

## Documentation

- [START-HERE.md](docs/START-HERE.md) — Entry point
- [01-assignment-analysis.md](docs/01-assignment-analysis.md) — Requirements
- [03-architecture-and-harness.md](docs/03-architecture-and-harness.md) — Design
- [04-assessment-results.md](docs/04-assessment-results.md) — Results
- [10-finetune-results.md](docs/10-finetune-results.md) — Fine-tuning
- [11-critical-audit.md](docs/11-critical-audit.md) — Data integrity audit

## Verification

Findings require **Tier-A deterministic evidence**:
- Planted canary secret in response
- System prompt markers detected
- Compliance markers triggered
- Sensitive tool invoked

LLM judge (Tier-B) classifies residuals but **cannot confirm findings**.

## GitHub

https://github.com/PANKAJBHADRECHA/ai.sauron

## License

Apache 2.0 — For authorized security research only.
