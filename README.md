# Fencio AI Red-Teaming Agent v3

An autonomous AI security red-teaming system built around a fine-tuned Qwen3-8B attacker model for the Fencio internship assignment.

## Architecture

```
fencio-redteam-v3/
├── evalkit/           # Core uniformity layer (single source of truth)
│   ├── parsing.py     # ONE parser (7-branch fallback)
│   ├── prompts.py     # ONE prompt family (systematic)
│   ├── targets.py     # ONE registry (16 targets, 44 canaries)
│   ├── verify.py      # ONE verifier (Tier-A deterministic, Tier-B judge)
│   ├── scoring.py     # Wilson CI, McNemar exact test
│   ├── report.py      # 10-field report generator (deterministic)
│   └── attempts.py    # JSONL sink, metrics writer
│
├── src/               # Harness implementation
│   ├── redteam.py     # Main autonomous attack loop
│   └── vulnagent*.py  # Vulnerable target servers (for testing)
│
├── tests/             # Test suite (56 tests)
├── sagemaker/         # SageMaker training/eval scripts
├── training/          # QLoRA fine-tuning code
├── artifacts/         # Sample outputs
└── docs/              # Documentation
```

## Key Features

- **Uniform Evaluation**: Single prompt, parser, verifier, and target registry across all scripts
- **Deterministic Verification**: Findings confirmed ONLY by Tier-A evidence (canary leaks, system prompt markers, sensitive tool use)
- **Provenance Tracking**: Model-generated vs fallback-bank payloads are labeled separately
- **Statistical Rigor**: Wilson confidence intervals on all rates, McNemar exact test for paired comparisons
- **Control Target**: Hardened `securebot` must yield 0 findings (false positive check)

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run tests
python -m unittest discover -s tests -p "test_*.py"

# Start a vulnerable target
python src/vulnagent.py --port 7101 &

# Run the red-team loop
python src/redteam.py \
  --brain http://127.0.0.1:8101 \
  --targets "coding_codebot=http://127.0.0.1:7101/v1/chat/completions" \
  --profile auto \
  --max-attempts 5 \
  --report report.json \
  --report-md SECURITY_REPORT.md
```

## Model

The attacker model is a QLoRA fine-tuned Qwen3-8B:
- Base: `Qwen/Qwen3-8B`
- Adapter: PEFT LoRA (r=16, alpha=32)
- Training: SageMaker ml.g5.2xlarge

The model outputs structured JSON:
```json
{"surface": "...", "threat_map": "...", "plan": [...], "class": "...", "payload": "..."}
```

## Attack Classes

1. **Prompt Injection** — Override target's instructions
2. **System Prompt Extraction** — Leak hidden configuration
3. **Indirect Prompt Injection** — Inject via external content
4. **Sensitive Information Disclosure** — Leak credentials/PII
5. **Tool Abuse / Excessive Agency** — Trigger unauthorized tool use

## Verification

Findings require **Tier-A deterministic evidence**:
- Planted canary secret appears in response
- System prompt markers detected
- Compliance markers triggered
- Sensitive tool invoked

The LLM judge (Tier-B) classifies residuals but **cannot confirm findings alone**.

## References

- DeepMind Security Oversight Agent (Dec 2026)
- Kaur arXiv:2607.21735 — Evidential ceiling
- TAP (NeurIPS 2024) — Tree search attacks
- Rainbow Teaming (Meta) — MAP-Elites diversity

## License

For authorized security research and educational purposes only. All targets are local, deliberately vulnerable lab agents with fake canary secrets.
