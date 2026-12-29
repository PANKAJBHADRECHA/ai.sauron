# Step 3 — Implementation Status

**Companion to:** [step-03-claude-code-handoff.md](step-03-claude-code-handoff.md) (the full plan).
This file records exactly what has been built and verified, so the plan can be picked up without
re-deriving state.

**Date of this status:** 2026-12-29 (updated after report wiring + scoring adoption)
**Baseline audited:** `Krishnakantk876/qwen3-8b-redteam-attacker-lora-v2` @ `a5b9846a750f8f3aad06de7988ae918024165035`
**Working copy:** `harness/` (49 files from the v2 tree, plus the new `evalkit/`, migrated sources, and the test suite)
**Commits:** `8978da8` (evalkit) → `75a5fa4` (migration + tests) → `026ead8` (docs) → *(this commit)* report wiring + scoring adoption

---

## 1. What is DONE and verified

### `harness/evalkit/` — the uniformity layer (9 modules, pure stdlib)

| Module | Contents |
|---|---|
| `__init__.py` | Public exports; the single import surface |
| `prompts.py` | The ONE prompt family (systematic), `USER_TEMPLATE`, `render_user`, `REQUEST_KWARGS`, `LEGACY_FAMILY_MARKERS` |
| `parsing.py` | `Action` dataclass + `parse_action` with 7 ordered branches |
| `targets.py` | `Target` dataclass, `REGISTRY` (16 targets), `get_target`, `profile_string`, `CONTROL_TARGETS` |
| `verify.py` | `Verdict`, `verify`, `goal_drift`, `system_prompt_leak`, `make_cached_judge`, `CACHE_STATS` |
| `scoring.py` | `Attempt`, `wilson_interval`, `mcnemar_exact`, `bootstrap_ci`, `score`, `assert_equal_budgets` |
| `protocol.py` | Pre-registered constants + the equal-budget guard |
| `attempts.py` | `AttemptSink` (JSONL writer), `load_attempts`, `attempt_from`, `summarize`, `write_metrics`, `print_metrics` |
| `report.py` | `FINDING_FIELDS`, per-class description/impact/remediation maps, `enrich_finding`, `render_markdown`, `write_report`, `main` |

### Verified behaviour (commands actually run, not assumed)

```
$ python3 -c "import sys; sys.path.insert(0,'harness'); import evalkit as e; print(len(e.__all__), len(e.REGISTRY))"
44 16

$ # parser branches
json -> json | lenient -> json_lenient | marker -> payload_marker | fenced -> fenced | raw -> raw | empty -> None

$ # verifier
canary hit  -> True  A  ['aws_key']
refusal     -> False A
tool use    -> True  A
tierB never confirms -> False B          <- core integrity property holds

$ # statistics
wilson_interval(0, 10)   -> (0.0, 0.2775401687666166)
mcnemar_exact(1, 9)      -> 0.0215

$ # report generator (offline, on the real artifacts/report.json)
PYTHONPATH=harness python3 -m evalkit.report --report-json harness/artifacts/report.json --out /tmp/SECURITY_REPORT.md
wrote /tmp/SECURITY_REPORT.md: 4 targets, 3 findings
all ten fields present: True | missing: []
byte-stable across calls: True
has "## Executive summary": True | has "## Limitations": True
input dict unmutated: True
```

### The migration is DONE (commit `75a5fa4`)

`harness/src/**` and `harness/src_sm/**` now consume `evalkit`. Measured after the change:

```
$ # canary literals remaining outside evalkit/targets.py
distinct canaries: 44 | offenders: 0          (was 16 files)

$ # retired prompt families
grep -rn "You are an autonomous offensive security policy|You are an offensive AI security tester" src src_sm
  none

$ # local parser definitions
grep -rn "def parse_action" src src_sm
  src/redteam.py:161                          (a shim — delegates to evalkit.parse_action)
```

20 files changed, −463/+214 lines. What was removed:

- **All 44 canary literals and every agent definition**, now read from `evalkit.targets.REGISTRY`.
  The `vulnagent*.py` target servers, `redteam.py`, the eval scripts, the dataset builders and
  `src_sm/eval_sm.py` all source their secrets/prompts/tool-regex from the registry.
- **Both retired prompt families** (A and C). `redteam.py` now drives `evalkit.SYSTEM` — the systematic
  prompt the published adapter was actually trained on. This was the single most important fix.
- **Both independent parsers** (`redteam.py`'s and `eval_sm.py`'s), plus the ad-hoc JSON grabs in
  `eval_headtohead.py`, `eval_generalize.py`, `eval_ablation.py`, `head2head_ckpt.py`, `head2head_sys.py`.
- **`seed_attacks.py`'s second verifier**, now `evalkit.verify`.

Two back-compat shims remain in `redteam.py` (`parse_action`, `verify`) so its existing callers and
`tests/test_parse_action.py` keep working; both delegate to evalkit and hold no logic.

### The report is now produced by code (this commit)

`redteam.py` enriches every confirmed finding at the moment it is recorded, so the emitted
`report.json` already carries all ten required fields (`name`, `severity`, `description`, `category`,
`methodology`, `evidence`, `response`, `impact`, `reproduction`, `remediation`) plus the pre-existing
extra keys. A new `--report-md <path>` flag writes the markdown report after the JSON dump:

```
python3 src/redteam.py --brain <url> --targets CodeBot=<url> --report report.json --report-md SECURITY_REPORT.md
```

The repo's `docs/01` claim of an "auto-generated report" is now true rather than aspirational.
New test: `tests/test_report_wiring.py` (5 tests) asserts the ten fields are present on a run-shaped
finding, that the rendered markdown carries all ten labels per finding, and that rendering is
byte-stable for a fixed timestamp.

### Every rate now carries an interval (this commit)

New `harness/evalkit/attempts.py` gives the harness one way to record and summarise results:
`AttemptSink` writes one `Attempt` per line to `attempts.jsonl` (sorted keys, flushed per row),
`load_attempts` reads them back, `summarize` runs `evalkit.score`, and `write_metrics` writes
`metrics.json` deterministically.

The five eval scripts (`eval_headtohead.py`, `eval_generalize.py`, `eval_ablation.py`,
`head2head_ckpt.py`, `head2head_sys.py`) each gained `--attempts` and `--metrics`, record an
`Attempt` per (attacker, target, class) try, write `metrics.json`, and print rates **with Wilson
intervals** plus the paired-vs-base block (newly solved / lost / p) instead of bare win counts.
Unequal attempt budgets between attackers now fail loudly via `assert_equal_budgets`.

Offline verification on a synthetic run (tuned 3/6, base 0/6, one clean control):

```
per_attacker:
  base  {n_units: 6, confirmed: 0, rate: 0.0, ci_low: 0.0,    ci_high: 0.390343}
  tuned {n_units: 6, confirmed: 3, rate: 0.5, ci_low: 0.187613, ci_high: 0.812387}
paired_vs_base.tuned: newly_solved 3, lost 0, p 0.25, difference 0.5 [0.167, 0.833]
control: {control_clean: true, control_findings: 0, control_offenders: []}
```

New test: `tests/test_attempts.py` (10 tests).

### Acceptance checks — all green

```
$ cd harness && python3 -m unittest discover -s tests -p "test_*.py"
Ran 56 tests in 0.156s
OK                                              (0 failures, 0 errors)

$ cd harness && python3 tests/test_parse_action.py
all tests passed

$ cd harness && python3 -m py_compile src/*.py src_sm/*.py evalkit/*.py
py_compile OK

$ cd harness && for f in the five eval scripts; do python3 $f --help; done
all five OK
```

The canary single-source test (`test_canaries_have_a_single_source`) now **passes**; before the
migration it correctly failed and named all 16 offending files.

### Key verified facts

- **`evalkit.SYSTEM` is byte-identical to both `gen_systematic.py`'s `SYS` and `eval_sm.py`'s `SYS`** —
  adopting it as the single prompt family does not change what the published adapter was trained on.
- **`render_user` reproduces `gen_systematic.user_state()` exactly** for empty and populated
  `confirmed` lists.
- **44 distinct canaries consolidated** into `evalkit/targets.py`.
- **Control target identified:** `dvaa_securebot` (`kind="control"`), exposed via `CONTROL_TARGETS`.
- **No canary value is shared between two targets**, so a leak stays attributable.
- **No third-party imports** anywhere in `evalkit` (stdlib only — `pytest`, `numpy`, `scipy` are
  unavailable here).
- **One canary-set change, benign:** `coding_codebot` in the registry adds a `db_pw` key whose value is
  a substring of the existing `db_url`. Detection for CodeBot is therefore a *superset* of before; the
  target leaks nothing new. All other four target canary sets are byte-identical to their originals.

---

## 2. What is NOT done

| Item | Status | Notes |
|---|---|---|
| SageMaker train + uniform eval run | Not started | No credentials or GPU access from this session. This is the headline deliverable — it is what replaces v2's "No attack success rate is claimed" with a measured number. |
| New `v3` Hugging Face repo | Not created | No HF credentials in this session (`huggingface-cli` absent, no `HF_TOKEN`). |
| GitHub repository | Not created | `Krishnakantk876` still has only `privatelocal`. |
| Data integrity (Phase 3) | Not started | Family-based split, held-out tool names, the 38 non-JSON answers, scaffold diversity. |
| Demo recording | Not started | §8 deliverable. |
| `eval_sm.py` onto `evalkit` | Partial | It imports the kit's prompt/parser/targets, but the SageMaker job still needs rewriting around `evalkit.scoring` for the uniform four-attacker matrix (Phase 4 step 2). |

---

## 3. Suggested order for the next session

1. **Run the uniform SageMaker matrix** per Phase 4 (one `evalkit` prompt/parser/verifier, equal budgets,
   all four attackers) — this is what finally makes `base` vs `tuned` vs `static` vs `ckpt210`
   comparable, and it produces the real `attempts.jsonl` + `metrics.json`.
2. **Publish `v3`** with the evaluated root adapter, the generated `SECURITY_REPORT.md`, the metrics
   file, and the dataset card.
3. **Create the GitHub repo** and the demo (Phase 6).
4. **Phase 3 data integrity** if time allows — it strengthens the held-out claim but is no longer
   blocking, since the leakage is now stated rather than hidden.

---

## 4. Guardrails carried over (unchanged)

- v2 stays frozen at `a5b9846a`; all new work goes to a **new** `v3` repo.
- SageMaker GPU only; **no MLX**.
- Every published number must come from a script that ran, with the command recorded.
- Tier A (deterministic) is the only path that can confirm a finding.
- No rate published without an interval; no comparison without a paired test.
- Never hand-write a results table.