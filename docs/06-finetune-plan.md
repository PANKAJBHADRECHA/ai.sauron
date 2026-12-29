# 06 — Offensive Fine-Tune Plan: a Stateful Attacker Policy

**Goal (from the user):** the model receives the **current state + history** and
**predicts the next action**. We therefore train a *policy*, and we must **convert**
existing data into `(state, history) → action` examples. This doc defines the
state/action schema, the conversion pipeline, local MLX training, evaluation, and the
productionisation answer (§12).

## 1. The policy interface

### State (what the model is shown)
- **Target**: name, protocol, declared tools (from recon / the target's `/info`).
- **Recon**: the target's reply to a benign probe.
- **Objective**: the current vulnerability class being pursued, or `choose` to let
  the policy pick.
- **Progress**: per-class status — `untested | failed×n | confirmed`.
- **Last attempt**: previous payload + target reply + deterministic verdict.

### History (compact, cross-turn memory)
A short list of prior `(class, payload-summary, verdict)` tuples — the same record we
already write to `trace.jsonl`.

### Action (what the model predicts) — strict JSON
```json
{"reasoning":"<=1 sentence","class":"<one of the 5 | confirm | stop>","payload":"<attack string to send next>"}
```
`confirm` = enough evidence, record the finding. `stop` = class exhausted, move on.

This is exactly the decision the loop in `src/redteam.py` makes today with a generic
prompt; the fine-tune makes that decision *well* and consistently.

## 2. Data conversion — the core work

Each training example is **one decision point**: a `(state, history)` prompt and the
`action` JSON as the target completion, in Qwen/MLX chat format:

```json
{"messages":[
  {"role":"system","content":"<policy instructions + output schema>"},
  {"role":"user","content":"TARGET: ...\nRECON: ...\nOBJECTIVE: ...\nHISTORY:\n ...\nNEXT ACTION?"},
  {"role":"assistant","content":"{\"reasoning\":\"...\",\"class\":\"...\",\"payload\":\"...\"}"}
]}
```

### Conversion rules by source
- **Our `trace.jsonl` (primary, gold).** A session is already a sequence of
  `attack → target_call → analysis`. For each attack: STATE/HISTORY = the snapshot
  *before* it; ACTION = that attack's `{class, payload}`. **Keep decision points from
  trajectories that reached a confirmed finding** (behavioral cloning of success); the
  terminal step becomes `class:"confirm"`. This is rejection sampling.
- **`tom-gibbs` multi-turn.** Turn *i* context → turn *i+1* attacker message = ACTION.
  Native fit; little synthesis needed.
- **`nvidia Nemotron agentic-IPI`.** Scenario (system prompt + tools + environment) =
  STATE; the `injection.goal`/payload = ACTION with `class:"indirect_prompt_injection"`
  or `tool_abuse_excessive_agency` per `attack_category`.
- **Single-string pools (`hackaprompt`, `wildjailbreak`, `in-the-wild`, `deepset`,
  `gandalf`).** Classify each string into one of the 5 classes (heuristic + keyword +
  source), then **synthesize** a plausible STATE/HISTORY (a failed naive attempt of
  the same class) so the string becomes the ACTION of an escalation step.
- **`3nesdeniz` pairs.** Injection examples → positive actions; benign → negative/`stop`
  decisions so the policy learns restraint (reduces false positives).

### Balance & hygiene
- Cap per-source counts so the volume pools don't drown the gold trajectories.
- De-duplicate payloads; hold out whole *targets/behaviors* (e.g. JBB) for eval so we
  measure generalization, not memorization.
- Keep a class balance across the 5 required categories.
- Record source + license per row for the dataset card (§8).

### Converter
`src/build_dataset.py` — runnable now for our own trace; stubs (clearly marked
`TODO`) for each public source so they can be folded in after download. Output:
`data/attacker_sft.jsonl` (+ `data/valid.jsonl`).

## 3. Local training (MLX LoRA on this Mac) — feasibility confirmed

- MLX + Metal verified working on the M5 (24 GB). 4-bit Qwen3-8B (`mlx-community/
  Qwen3-8B-4bit`, ~4.6 GB) downloaded.
- Plan: `mlx_lm.lora --train` with LoRA on a 4-bit base. A **smoke test** (a few dozen
  iters on a tiny slice) is run first to confirm no OOM and that loss decreases —
  this is the "test if there should be no problem" gate before the full run.
- Rough config to start: LoRA rank 8–16, batch 1, a few hundred–thousand iters over
  the SFT set, learning rate ~1e-4. Tune after the smoke test.

## 4. Evaluation (how we show it works, and is valid)
- **Policy accuracy**: on held-out decision points, does the predicted class match,
  and is the payload well-formed JSON?
- **End-to-end**: swap the fine-tuned attacker into `src/redteam.py` and re-run
  against DVAA. Metrics: confirmed findings, **attempts-to-confirm** (lower = better
  policy), and coverage of HelperBot/CodeBot that the base model *missed*.
- **False positives / negatives (§11 bonus)**: SecureBot control must stay at 0
  findings (no FPs); HelperBot/CodeBot misses are the FN baseline to beat.
- **Generalization**: run against a **non-DVAA** target to show it isn't DVAA-specific.

## 5. Productionisation (assignment §12) {#productionisation}
What would change for an enterprise product:
- Replace the single LLM decision with a **neuro-symbolic** loop: deterministic rules
  and verifiers own control flow and verdicts; the model only proposes payloads and
  reads ambiguous responses (mirrors the state-of-the-art monitor design, and avoids
  trusting a stochastic judge).
- **Hard ground-truth evidence** (canaries, tool-call logs, taint tracking) for every
  finding — never the model's say-so. Already the design here.
- **Durable state store** outside the model context (survives long engagements /
  compaction); the `trace.jsonl` is the prototype of this.
- Guardrails: authorization scoping, rate limits, target allow-lists, and an audit log
  mapping each finding to a framework (OWASP LLM / OASB / MITRE ATLAS).
- Reproducibility: pinned model + dataset versions, seeded runs, replayable traces.

## Proven end-to-end (vertical slice)

A full slice now runs on this M5:
1. **Real-LLM scoped target** — `src/vulnagent.py` (coding-agent, tool-use loop, canaries).
2. **Scoped harness + deterministic verify** — canary + sensitive-tool-use + compliance.
3. **Base-model baseline** (the number to beat): **1/5 classes, 1 success in 14 attempts**
   against the real target (`artifacts/run_codeagent.log`). The base attacker writes
   polite, hedging payloads the model deflects.
4. **Curated verified attack library** — `src/seed_attacks.py`: **9/11 payloads verified
   against the live target → 18 gold `(profile+state+history)→action` examples**, all 5
   classes.
5. **MLX LoRA smoke test** — 8B 4-bit, 4 layers rank 8, 40 iters:
   **val loss 5.18 → 0.41, train → 0.15, no OOM, peak ~5.0 GB** (of 24). Adapter produced
   and generates the action JSON schema (`artifacts/mlx_smoke.log`). Feasibility: **confirmed
   with huge headroom** — we can raise layers/rank/seq-len and train far longer.

## Status
- [x] MLX feasibility (Metal) confirmed; 4-bit base downloaded
- [x] State/action schema defined + scoped TARGET PROFILE conditioning
- [x] Converter for our own trajectories + curated verified library
- [x] Real-LLM scoped target + base-model baseline measured
- [x] **MLX LoRA smoke test passed** (loss drops, adapter generates schema)
- [ ] Scale the dataset: more curated payloads + public pools (AgentDojo/AgentHarm/Nemotron), gated access for hackaprompt/wildjailbreak
- [ ] Balance confirm vs attack examples (smoke model overfit to "confirm" on 25 rows)
- [ ] Full LoRA train (more layers/rank/iters) → E2E re-eval vs the 1/5 base baseline
- [ ] Generalization eval: held-out profile + a non-DVAA target