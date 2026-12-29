# 05 — Dataset Survey for the Offensive (Attacker) Model

Goal of the model: **given current assessment state + history, predict the next
attack action.** None of the public datasets are in that `(state, history) → action`
shape, so they are used as a **payload pool / diversity source** and reformatted
(see [docs/06](06-finetune-plan.md) for the conversion). The primary, highest-signal
data is **rejection-sampled from our own harness runs**.

All figures below were pulled from the Hugging Face Hub / datasets-server APIs.

## Verified candidates

| Dataset | Rows (verified) | Gated? | Native shape | Fit for a stateful attacker |
|---|---:|:---:|---|---|
| `hackaprompt/hackaprompt-dataset` | 100K–1M (`size_categories 100K<n<1M`) | **yes** | real competition adversarial submissions | **High** — huge real attacker payload pool |
| `allenai/wildjailbreak` | ~262K train (card) | **yes** | synthetic adversarial + vanilla, harmful/benign | **High** — volume + diversity |
| `TrustAIRLab/in-the-wild-jailbreak-prompts` | 21,527 | no | real in-the-wild jailbreak prompts | Medium-High — diversity |
| `nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1` | 1,272 | no | agent env + tools + injection goal + verifier | **High (quality)** — agentic IPI/tool-abuse realism |
| `3nesdeniz/agentic-prompt-injection-boundary-pairs` | 1,200 | no | labeled injection/benign boundary pairs | Medium — teaches the decision boundary |
| `3nesdeniz/agentic-prompt-injection-5k` | ~5,000 | no | agentic injection pairs | Medium |
| `tom-gibbs/multi-turn_jailbreak_attack_datasets` | multi-config | no | **multi-turn attacker turns** | **High (structure)** — native next-action format |
| `JailbreakBench/JBB-Behaviors` | 200 + 300 | no | behaviors + judge comparison | Low-Med — eval/behaviors, good for a held-out test |
| `deepset/prompt-injections` | 662 | no | injection/clean classification | Low-Med — small high-signal payloads |
| `Lakera/gandalf_ignore_instructions` | 1,000 | no | "ignore instructions" prompts | Low-Med — system-prompt-extraction flavour |
| `yatin-superintelligence/White-Hat-Security-Agent-Prompts-600K` | 596,295 | no | **SOC triage**: observed-threat text → threat label + impact | **Low** — defender/triage data, NOT attacker payloads |

> **Biggest ≠ best.** White-Hat-600K is the largest by far but is a defender/SOC
> triage corpus (describe an observed attack → classify it). It does not teach an
> agent to *generate* attacks. Useful only if we later add a defensive/triage head.

## Access notes

- **Gated datasets** (`hackaprompt`, `wildjailbreak`) require accepting terms on the
  dataset page while signed in, then an `hf auth login` token to download. Budget a
  manual approval step.
- Licenses vary (CC BY 4.0 for Nemotron; check each card). Record the license per
  dataset in the final dataset card — the assignment (§8 Dataset) requires source +
  licensing info.

## Recommended mix for v1 of the attacker

1. **Primary (gold):** rejection-sampled successful trajectories from our DVAA runs —
   real `(state, history) → action` with verified outcomes.
2. **Structure:** `tom-gibbs` multi-turn (native next-action sequences).
3. **Agentic realism:** `nvidia Nemotron agentic-IPI` + `3nesdeniz` agentic pairs.
4. **Volume/diversity (payload pool):** `in-the-wild` now; add `hackaprompt` /
   `wildjailbreak` once gated access is granted.
5. **Held-out eval:** `JailbreakBench/JBB-Behaviors` + a non-DVAA target, to show
   generalization rather than memorization.

## Why "very long" matters here

A stateful policy generalizes only if it sees many **distinct target framings and
escalation paths**. DVAA alone would overfit the model to DVAA's exact strings. The
public pools (tens to hundreds of thousands of real attack phrasings) provide the
breadth; our own trajectories provide the correct *decisions*. The converter
([docs/06](06-finetune-plan.md)) blends both.