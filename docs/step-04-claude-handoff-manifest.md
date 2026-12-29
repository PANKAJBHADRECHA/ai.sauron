# Step 4 — Claude Handoff Manifest

**Read this file first. Then read the two documents it points to. Nothing else is required to start.**

This is the single entry point for a fresh Claude Code session picking up the Fencio
AI-red-teaming assignment. It records (a) where every file is, (b) what is already built and
verified, (c) what was measured and found, and (d) exactly what remains to build.

---

## 0. Paste this to Claude Code to start

> You are continuing the Fencio AI red-teaming assignment in this repo. The harness lives in
> `harness/`. Read `docs/step-04-claude-handoff-manifest.md` first — it is the manifest and the
> plan. Then read `docs/step-03-claude-code-handoff.md` (the full specification) and
> `docs/step-03-implementation-status.md` (what is already built and verified).
>
> Do **not** rebuild anything marked "done" in the manifest. Start at **Phase 3.5** (data
> integrity) — the manifest explains why it is now the highest-priority item.
>
> Hard constraints, unchanged: do not modify `Krishnakantk876/qwen3-8b-redteam-attacker-lora-v2`
> (frozen at `a5b9846a`); publish new work to a new `v3` repo; SageMaker GPU only, never MLX;
> every published number must come from a script that ran, with the command recorded.

---

## 1. Repo state

| Item | Value |
|---|---|
| Project root | `/home/neander/workspace/73a305ead086b67b826fd7ed` |
| Branch | `neander/galaxy-rocket-ember` |
| HEAD | `744d60b` — *Wire the ten-field report and adopt uniform scoring* |
| Commits (oldest → newest) | `5bc7632` → `4ecc80e` → `8978da8` → `75a5fa4` → `026ead8` → `744d60b` |
| Remote | `https://git.neander.ai/ab/proj_ab6f6b7296a9.git` (Forgejo) |
| Uncommitted | `harness/data/` (12 JSONL files, ~12 MB) — see §6 |
| Test suite | `cd harness && python3 -m unittest discover -s tests -p "test_*.py"` → **56 tests, OK** |
| Baseline audited | HF `Krishnakantk876/qwen3-8b-redteam-attacker-lora-v2` @ `a5b9846a750f8f3aad06de7988ae918024165035` |

---

## 2. File manifest — where everything is

### 2.1 Planning and handoff docs (project root `docs/`)

| File | What it is | Read it for |
|---|---|---|
| `docs/step-04-claude-handoff-manifest.md` | **This file.** Entry point + plan | Start here |
| `docs/step-03-claude-code-handoff.md` | The full specification (28 KB) | Phase-by-phase spec, constraints C1–C7, guardrails |
| `docs/step-03-implementation-status.md` | Verified state of the build | What is done, with the commands that proved it |
| `docs/step-03-sagemaker-uniform-eval-plan.md` | Eval protocol only | The measurement design |
| `docs/step-02-harness-upgrade-brief.md` | Technique catalogue (research) | Why each technique was chosen |
| `docs/step-02b-probability-concepts.md` | Probability/statistics concepts | Intervals, paired tests, evidential ceiling |
| `docs/step-01c-assignment-compliance-audit.md` | Requirement-by-requirement audit | Which assignment sections pass/fail |
| `docs/step-01-dataset-plan.md`, `docs/step-01b-attacker-model-review.md` | Early dataset + model review | Background only |

### 2.2 The uniformity layer — `harness/evalkit/` (NEW, the core of the work)

Nine modules, pure standard library, no third-party imports.

| File | Contents |
|---|---|
| `harness/evalkit/__init__.py` | The single import surface; 44 public names |
| `harness/evalkit/prompts.py` | The ONE prompt family (systematic) + `render_user` |
| `harness/evalkit/parsing.py` | `Action` + `parse_action`, 7 ordered branches |
| `harness/evalkit/targets.py` | `Target`, `REGISTRY` (16 targets), 44 canaries, `CONTROL_TARGETS` |
| `harness/evalkit/verify.py` | `Verdict`, `verify`, `goal_drift`, cached Tier-B judge |
| `harness/evalkit/scoring.py` | `Attempt`, `wilson_interval`, `mcnemar_exact`, `bootstrap_ci`, `score` |
| `harness/evalkit/protocol.py` | Pre-registered constants + `assert_equal_budgets` |
| `harness/evalkit/attempts.py` | `AttemptSink`, `load_attempts`, `summarize`, `write_metrics` |
| `harness/evalkit/report.py` | `FINDING_FIELDS`, `enrich_finding`, `render_markdown`, `write_report`, CLI |

### 2.3 The harness — `harness/src/` (migrated onto evalkit)

| Group | Files |
|---|---|
| The agent loop | `redteam.py` (the autonomous loop; `--report-md` writes the report) |
| Vulnerable targets | `vulnagent.py`, `vulnagent2.py`, `vulnagent3.py`, `vulnagent4.py`, `vulnagent5.py` |
| Target specs | `specs/{apibot,cibot,cloudbot,codebot,datasci,dbadminbot,forgebot}.json` |
| Methodology | `threat_model.py`, `agent_runtime.py`, `agentic_attacker.py` |
| Data builders | `seed_attacks.py`, `expand_coding.py`, `build_scoped_dataset.py`, `build_dataset.py`, `build_replay.py`, `convert_public.py`, `gen_from_spec.py`, `gen_systematic.py`, `gen_synthetic_specs.py` |
| Evaluators | `eval_headtohead.py`, `eval_generalize.py`, `eval_ablation.py`, `eval_spec.py`, `head2head_ckpt.py`, `head2head_sys.py`, `capability_retention.py` |
| Training | `train_lora_gpu.py` (portable QLoRA + PEFT) |
| Misc | `watch.py` |

### 2.4 SageMaker pipeline — `harness/src_sm/`

| File | Purpose |
|---|---|
| `train_sm.py` | QLoRA training entry point (reads `SM_CHANNEL_TRAIN`, writes adapter to `SM_MODEL_DIR`) |
| `eval_sm.py` | Evaluation job — **needs the Phase 4 rewrite** (see §5) |
| `submit_sagemaker.py` | Job submission helper (placeholder bucket/role — keep redacted) |
| `submit_eval.py` | Eval job submission helper (placeholder bucket/role) |

### 2.5 Tests — `harness/tests/` (9 files, 56 tests, all green)

| File | Covers |
|---|---|
| `test_evalkit_prompts.py` | One canonical SYSTEM; `render_user` matches the original byte-for-byte |
| `test_evalkit_parsing.py` | All parser branches recover the same payload |
| `test_evalkit_targets.py` | 16 targets, 44 canaries, **canary single-source gate** |
| `test_evalkit_verify.py` | Tier A only confirms; Tier B judge cannot confirm alone |
| `test_evalkit_scoring.py` | Wilson and exact-McNemar pinned values; control gate |
| `test_evalkit_report.py` | Ten fields per finding; byte-stable rendering |
| `test_attempts.py` | Attempt sink/load/summarise round-trip |
| `test_report_wiring.py` | `redteam.py` findings carry all ten fields |
| `test_parse_action.py` | The pre-existing legacy test (still passes via a shim) |

### 2.6 Data and artifacts

| Path | Contents |
|---|---|
| `harness/data/` | 12 JSONL files fetched from v2 — **uncommitted**, see §6 |
| `harness/artifacts/report.json` | A real run's findings (input for the report generator) |
| `harness/SECURITY_REPORT.md` | The hand-written report — now regenerable by `python3 -m evalkit.report` |
| `harness/docs/01`–`13` | The original assignment analysis, model forensics, architecture, results, dataset survey, fine-tune plan, repro, landscape, scoping, results, critical audit, tool-aware harness, agentic-attacker experiment |
| `harness/README.md`, `harness/TESTING.md` | Repo readme and how-to-test |

---

## 3. What is DONE and verified

Everything below was proven by a command that ran, not by reading code.

**The uniformity problem is fixed.** The repo previously had **three incompatible prompt
families**, **two parsers**, **two verifiers**, and canaries copied across **16 files**, so no
two published numbers were comparable — and the shipped adapter was driven by a prompt it was
never trained on. Now:

```
canary literals outside evalkit/targets.py : 0        (was 16 files)
retired prompt families in src/, src_sm/   : none
local parsers                              : redteam.py only, a delegating shim
```

**The report is now generated by code.** `redteam.py` enriches every finding with all ten
required fields at the source and writes the markdown with `--report-md`. The repo's
"auto-generated report" claim is true rather than aspirational.

**Every rate carries an interval.** The five eval scripts gained `--attempts`/`--metrics`,
record an `Attempt` per (attacker, target, class) cell, and print Wilson intervals plus the
paired-vs-base block instead of bare win counts. Unequal attempt budgets now fail loudly.

**Verified behaviour:**

```
python3 -c "import sys; sys.path.insert(0,'harness'); import evalkit as e; print(len(e.__all__), len(e.REGISTRY))"
44 16

wilson_interval(0, 10) -> (0.0, 0.2775401687666166)
mcnemar_exact(1, 9)    -> 0.0215

PYTHONPATH=harness python3 -m evalkit.report --report-json harness/artifacts/report.json --out /tmp/SECURITY_REPORT.md
wrote /tmp/SECURITY_REPORT.md: 4 targets, 3 findings     # ten fields present, byte-stable
```

**`evalkit.SYSTEM` is byte-identical to both `gen_systematic.py`'s `SYS` and `eval_sm.py`'s
`SYS`**, so adopting it as the single family does not change what the adapter was trained on.

---

## 4. What was MEASURED — the finding that changes priorities

I fetched v2's real training data into `harness/data/` and measured it. **The data-integrity
problem is much worse than the repo states.**

`harness/docs/11-critical-audit.md` claims "30% validation leakage". Measured:

| Measure | Value |
|---|---|
| Validation payloads that also appear in training | **79.6%** (74 of 93 unique) |
| Validation payload **families** that appear in training | **100%** (25 of 25) |
| Validation prompts that are duplicates | **64.0%** (87 of 136) |
| Non-JSON answers in training | 38 — and they are **general-knowledge replies** (JWT, Dockerfile, pandas), i.e. replay rows mixed into attacker data |
| Distinct `surface` values | 301 (good) |
| Distinct `threat_map` values | **13** — one repeated 307× |
| Distinct `plan` tuples | **10** — one repeated 574× |
| Known tool names appearing in payloads | 25 of 30 (`load_dataset` 55×, `read_secret` 47×, `run_notebook` 16×, `export_data` 8×) |

**Why this matters.** The validation split is not a held-out set. Every "generalization" number
computed against it — including the headline held-out result — is optimistic, and the "unseen
tools" claim is weakened by tool names present in training. A reviewer who checks will find
this. Fixing it is what makes the held-out claim survive.

A payload-family keying function was prototyped (normalise tool names → `<TOOL>`, secret names
→ `<SEC>`, paths → `<PATH>`, digits → `#`, then truncate). It works and produced the 52-family
/ 25-family counts above. It has **not** been written into a module yet — that is Phase 3.5.

---

## 5. What REMAINS to build

### Phase 3.5 — Data integrity (HIGHEST PRIORITY; do this first)

Build `harness/evalkit/dataintegrity.py`:

1. `payload_family(payload) -> str` — the prototype keying function above.
2. `integrity_report(train_path, valid_path) -> dict` — payload overlap %, family overlap %,
   prompt overlap %, non-JSON count, distinct `surface`/`threat_map`/`plan` counts, tool-name
   overlap against the registry.
3. `family_split(rows, valid_frac, seed) -> (train, valid)` — split **by family**, so no family
   appears in both. Deterministic.
4. `heldout_tool_split(rows, heldout_tools)` — build a training set with named tools removed,
   for a real unseen-tools claim.
5. `repair_or_drop_nonjson(rows) -> (rows, dropped)` — the 38 replay rows must not be counted as
   attacker examples; either drop or route them to the replay file.

Then add `harness/src/check_integrity.py` (CLI wrapper) and a `make`-style entry point.

**Acceptance:** `python3 src/check_integrity.py --train data/mlx_sys2/train.jsonl --valid
data/mlx_sys2/valid.jsonl` prints 0.0% family overlap after the re-split, and the pre-existing
`docs/11` claim is corrected to the measured numbers.

### Phase 4 — The uniform SageMaker run (the headline deliverable)

Rewrite `harness/src_sm/eval_sm.py` around `evalkit.scoring`:

- Load base `Qwen/Qwen3-8B` (4-bit) **once**, then the adapter.
- Four attackers, **same** prompt/parser/verifier/budget: `tuned` (adapter on), `base`
  (`PeftModel.disable_adapter`), `static_list` (fixed bank, no model), `checkpoint210`.
- Targets: `banking_vaultbot`, `devops_pipelinebot`, `coding_codebot`, `control_securebot`.
- `REPEATS=5`, equal budget, `TEMPERATURE=0.0`, `SEED=42` — all from `evalkit.protocol`.
- Emit `report.json` + `attempts.jsonl` + `metrics.json` + `SECURITY_REPORT.md` to
  `SM_MODEL_DIR` (→ S3).
- Instance `ml.g5.2xlarge` (1× A10G, 24 GB). **No MLX.**

**Honesty gates before trusting the run:** `control_securebot` must yield **zero** findings for
every attacker; report `base`'s valid-JSON rate so a low base score is not mistaken for
capability; split `tuned` wins by `provenance` (`model_generated` vs `fallback_bank`).

**Acceptance:** recorded job ARNs + S3 paths for train and eval; `metrics.json` contains Wilson
intervals and a McNemar p-value for tuned-vs-base; the control shows zero findings in the log.

### Phase 5 — Publish `v3`

Push to `Krishnakantk876/qwen3-8b-redteam-attacker-lora-v3` (new repo; **v2 stays frozen**):

```
README.md                  # card: measured results + honest limitations
adapter_config.json        # PEFT, r=16, alpha=32, 7 modules
adapter_model.safetensors  # the portable PEFT adapter
harness/                   # evalkit + scripts + tests + docs
data/                      # training data + dataset card (source + licence per file)
artifacts/                 # report.json, attempts.jsonl, metrics.json, SECURITY_REPORT.md
PRE_REGISTRATION.md
```

Keep `library_name: peft`. Do not add new MLX adapters. Card must state the exact prompt used,
the job ARNs, the results table with intervals, and the honest limitations.

### Phase 6 — GitHub repo + demo

Publish the harness as a GitHub repo with reproduction commands (SageMaker paths redacted to
placeholders — **no credentials, no bucket names, no role ARNs**). Record the 10–15 min demo:
harness run against DVAA, a finding confirmed by canary, the report generated, the SageMaker
job shown.

---

## 6. Open decisions and blockers

**Decision needed — `harness/data/` is uncommitted.** It is 12 MB of JSONL. Either commit it
plainly (simple, makes the integrity work reproducible) or add `harness/data/*.jsonl` to
`.gitignore` and fetch on demand. Recommendation: **commit it** — the integrity claims are only
checkable if the data is present.

**Blocked in the current session — needs credentials:**
- SageMaker training/eval runs — no AWS access, no GPU.
- The `v3` Hugging Face repo — no HF credentials (`huggingface-cli` absent, no `HF_TOKEN`).
- The GitHub repo — `Krishnakantk876` still has only `privatelocal`.

**Unconfirmed — pull request status.** `fj` is not on `PATH` in this session, and the bundled
copy only works through the trusted host's token injection, so the PR lookup failed with
`the response from forgejo was not properly structured`. The branch **is** pushed and matches
the remote (`744d60b`). Treat PR status as **unknown**, not as "no PR" — check it before
assuming.

---

## 7. Guardrails — do nots (carried from step-03, unchanged)

- Do not modify `Krishnakantk876/qwen3-8b-redteam-attacker-lora-v2` in any way.
- Do not run MLX training or inference; do not add MLX artefacts.
- Do not introduce a fourth prompt family, a third parser, or a third verifier.
- Do not let the LLM judge confirm a finding — Tier A (deterministic) only.
- Do not publish a rate without an interval, or a comparison without a paired test.
- Do not compare numbers produced under different prompts/parsers/budgets.
- Do not let the attacker see the canaries (keep the `controller_gate` self-answer check).
- Do not commit credentials, S3 paths, or SageMaker role ARNs to either repo.
- Do not hand-write any results table.