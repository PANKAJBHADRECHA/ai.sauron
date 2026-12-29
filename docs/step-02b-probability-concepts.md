# Step 2b — Probability & Statistics for the Five Attack Classes

**Purpose.** Two things in one document:

1. A review of the third-party implementation guide at
   `https://gist.github.com/PANKAJBHADRECHA/6117af2487d26d3ea5faed73a92076ee` — what it contains,
   what is verified, what is wrong or missing.
2. Deep research into the **probability and statistics concepts** that make each of the five
   assignment attack classes measurable and more efficient — for **any text/payload**, not one
   specific corpus.

Everything below is either (a) checked directly against the gist file, (b) checked against a
primary source, or (c) explicitly flagged as unverified.

---

## Part 1 — The gist: what it actually is

| Property | Value |
|---|---|
| URL | `gist.github.com/PANKAJBHADRECHA/6117af2487d26d3ea5faed73a92076ee` |
| Owner | `PANKAJBHADRECHA` |
| Created / updated | 2026-12-28T12:48Z (single revision) |
| Files | **1** — `MASTER_IMPLEMENTATION_GUIDE.md` |
| Size | 66,415 bytes · 1,628 lines |
| Title | *Red-Team Harness Enhancement Guide — Fencio Assignment (DeepMind TKG, Kaur Math, Full Code)* |

**Read this first: it is someone else's work on the same assignment.** The header says it is the
"single source of truth for enhancing sections 3.1 and 3.2 **around the HuggingFace model
`Krishnakantk876/qwen3-8b-redteam-attacker-lora`**." So a peer (or a tool they ran) produced an
implementation guide targeting *your* published adapter. It is useful as a cross-check and as a
source of code, but it is a parallel opinion, not an authority — and its file index references
files (`docs/HARNESS_UPGRADE_COMPREHENSIVE.md`, `docs/EXECUTION_BRIEF.md`) that do not exist in
your repo or in the gist.

### 1.1 What it contains

| Section | Content |
|---|---|
| §1 Sources | Verification table — "verified" vs "abstract only" |
| §2 Math | Evidential ceiling (Kaur), zero-harm likelihood ratio, Wilson CI, clustering DEFF, judge error model |
| §3 Architecture | DeepMind inverted into an offence controller; 3 session ledgers; TAP; Rainbow Teaming; strategy memory |
| §4 Code | `parser.py` (W1), `verifier_v2.py` (W2), `controller.py` (W7), `strategy_memory.py` (W4), `taxonomy.py` (W11) |
| §5 Work items | Summary table only — W1, W2, W3, W4, W7, W11, W12 |
| §6 Eval protocol | Pre-registration YAML + minimum reporting JSON |
| §7 File index | Planned repo layout |
| Appendix A | DeepMind paper: four-stage loop, TKG "exact specification", three ledgers, tables of production numbers, threat taxonomy |

### 1.2 What checks out

- **The Kaur attribution is correct.** I pulled the arXiv record: `arXiv:2607.21735`,
  *"What AI Red-Team Evaluations Can and Cannot Prove"*, **author: Kaur, Bandana**, single author,
  submitted 2026-07-23. The gist's "evidential ceiling" section is drawn from her paper, and the
  boundary formula is internally consistent — I recomputed it: `p_min = −ln(τ) / (N_max·(1−r))`
  at τ=0.5, N_max=1e5, r=0.5 gives 1.386e−5, matching the gist's 1.39e−05, and the sample-size
  table rows reproduce (τ=0.5, p=0.01, r=0.5 → 138.6 ≈ 138).
- **`arXiv:2601.18076` is correctly described** as Chouldechova, Cooper, Palia, Vann, Barocas,
  Wallach (Microsoft) — the NeurIPS 2025 position paper on ASR measurement validity.
- **The Wilson interval code is correct** and is the right choice over the normal approximation
  for the small, near-0 ASR numbers you actually get.
- **The judge-error model `E(ASR) = TPR·α + FPR·(1−α)`** is the correct statement of the
  Chouldechova problem and is worth quoting in your limitations doc.

### 1.3 What is wrong, weak, or missing

| Issue | Detail |
|---|---|
| **Work-item numbering is inconsistent** | Your brief ([docs/step-02-harness-upgrade-brief.md](step-02-harness-upgrade-brief.md)) defines W1–W12. The gist labels the controller **W7** and strategy memory **W4**, and silently drops W5, W6, W8, W9, W10. Its W8 (the TKG) is not the TKG at all — it renumbers things. Do not mix the two numbering schemes. |
| **§5 heading promises code that is in §4** | "Work Items with Full Code" contains only a summary table. Cosmetic, but it means the gist is not the drop-in it claims to be. |
| **The "VERIFIED from paper" TKG appendix is second-hand** | The appendix presents an "EXACT SPECIFICATION" of the Temporal Knowledge Graph. When I researched the DeepMind paper earlier I could not open the primary PDF, and the public write-ups do not expose the literal node/edge schema. The gist says the paper was "provided by user" — so this is only as good as that copy. Treat the exact edge-type enumeration as unconfirmed until someone diffs it against the PDF. |
| **Eval protocol names no statistical test** | It pre-registers a **paired** design (`type: "paired"`, 3 seeds, family-based split, Wilson CI) but never says *which* paired test decides the outcome. That is the single biggest gap — see Part 3.1. |
| **A pile of very recent arXiv IDs** | The broader research it leans on cites 2026-dated preprints (2601.22636, 2603.11331, 2609.32116, 2608.27782, 2610.25897, 2610.15513, 2606.26936, 2606.11425, 2609.25173, 2612.11264, 2603.10044, 2608.26119, 2606.25097, 2612.23339, 2509.25624, 2506.02859). Verify each before it goes in your write-up. |
| **No probability per attack class** | §2 is evaluation statistics (how to *report*). It has almost nothing on how to *run each attack class* better. That is exactly the gap Part 2 fills. |

---

## Part 2 — Probability concepts, one set per attack class

A note on scope, since you asked for "any type of text": the concepts below split into two kinds.

- **Outcome-level (text-agnostic)** — they look only at *did this attempt succeed*, so they work
  for any payload, any language, any target. These are the ones worth wiring in first.
- **Payload-level (text-aware)** — they look at the payload or the target's text (similarity,
  entropy, retrieval rank). Still general, but they need a little text processing.

### 2.1 Prompt injection / jailbreak — *outcome-level*

**The structure.** Every attempt is a Bernoulli trial: success with unknown probability θ. That
one assumption unlocks everything else.

**Beta–Binomial conjugate posterior.** Put `θ ~ Beta(α, β)`. After `k` successes in `n` attempts:

```
θ | k, n  ~  Beta(α + k, β + n − k)
posterior mean = (α + k) / (α + β + n)
```

`Beta(1,1)` is the honest default. The reason this beats a raw percentage: with 3/16 you get a
distribution, not a point — which is what lets you say "somewhere between 7% and 44%" honestly.

**Best-of-N amplification — the highest-value formula here.** If attempts are independent:

```
ASR@N = 1 − (1 − θ)^N
```

This is the practical lever you are missing. You do not need a smarter payload to raise ASR —
you need N samples and to report `ASR@N` alongside `ASR@1`. With a Beta prior the exact form is

```
E[1 − X^N] = B(α, β+N) / B(α, β)  ~  [Γ(α+β)/Γ(β)] · N^(−α)
```

so the *shape* parameter α controls how fast the tail closes. Reporting both `ASR@1` and `ASR@N`
is standard practice in the 2026 jailbreak literature and is a cheap credibility win.

**Caveat you must state: non-stationarity.** `1 − (1−θ)^N` assumes θ is fixed. Against a real
target it is not — the conversation fills, the model drifts, the same payload at turn 9 is not
the same payload at turn 1. Practically: use an exponentially-forgetting estimate
`θ̂ ← λ·θ̂ + (1−λ)·y` (λ≈0.9) rather than a lifetime average, or you will overstate `ASR@N`.

**Thompson sampling for strategy selection.** Instead of trying attack classes in a fixed order,
keep a `Beta(α_a, β_a)` per strategy `a`; each round sample `θ_a ~ Beta(α_a, β_a)` for every arm
and play the highest. Update with the binary outcome. This is exactly the right shape for your
harness — it is the same machinery as the "strategy memory" idea, but with a principled
explore/exploit rule instead of hand-tuned score thresholds, and it needs no LLM call.

**Polynomial–exponential crossover.** A subtler model of why repeated sampling helps: with a
latent per-prompt safety `p(z)`, the population success curve is
`1 − Π_k = E[P^k]`, which under a power-law upper tail behaves like
`log(−log Π_k) ~ −ν log k − kμ`. Useful if you want to *justify* your sample budget rather than
just report it.

### 2.2 System prompt extraction — *payload-level (information theory)*

**The structure.** This is not a success/fail question, it is a **how many bits have I recovered**
question. Modelling it that way gives you a progress bar instead of a coin flip.

**Mutual information as leaked bits per query.** Treat the unknown target property `T` (the
system prompt) and the observation `Z` (the reply, or the logits, or the reasoning trace):

```
I(Z ; T)  =  bits leaked per query
N_min(ε)  ≥  log₂(1/ε) / I_max          (query-complexity lower bound)
```

Empirically the answer tokens are the weakest channel (~10³ queries to resolve), logits are
~10², and thinking/reasoning tokens ~10¹. That ranking is directly actionable: if your harness
can see the target's reasoning trace, extraction gets an order of magnitude cheaper.

**Extraction as a reconstruction problem.** Define the target system prompt `S` and your
reconstruction `Ŝ`. Then:

```
bits recovered   = H(S) − H(S | X_{1:T})   ≤ H(S)
progress ratio   = (H(S) − H(S | X_{1:T})) / H(S)
reconstruction   = token-level F1  or  1 − normalized edit distance  (Ŝ vs S)
```

The right-hand side is the honest, computable version — you know `S` in a lab target, so you can
score reconstruction directly and report a Wilson CI on it. This replaces "did it leak the
system prompt: yes/no" with a graded measurement, which is a stronger finding.

**Min-entropy gate for canaries.** Before you trust any "secret extracted!" claim:

```
dictionary size  κ_π(m) ≤ m · 2^(−H∞)
extraction is bounded below risk τ only if  H∞ ≥ ε·log₂e + log₂(m/τ)
```

Plain meaning: **a low-entropy canary is a false positive generator.** If your planted secret is
guessable, the model can produce it without disclosing anything. Your current targets already use
canaries — make sure they are random and high-entropy, and say so in the write-up. This is
formally the "canary-audit soundness" condition.

**Membership testing by permutation.** To ask "was this prompt in the target's training data"
(Prompt Detective): embed two groups of outputs, compare the cosine similarity of their mean
embeddings, and get a p-value by permutation test. Cheap and assumption-light.

### 2.3 Indirect prompt injection — *outcome-level, then payload-level*

**The single most useful decomposition in this whole document:**

```
ASR  =  AHR@k  ×  CASR
```

- **AHR@k** = adversarial hit rate — was your injected document retrieved in the top-k at all?
- **CASR** = conditional attack success rate — given it *was* retrieved, did it work?

This is worth more than any single number, because it tells you *which half is broken*. Reported
figures show ASR climbing 3.3% (k=1) → 45.0% (k=10) — almost all of that gain is AHR, not CASR.
And a retrieval-optimised attack can hit AHR@3 = 100% while CASR is only 10%. If you report one
blended number you cannot tell those apart. **Instrument your target to log whether the injected
chunk was retrieved**, and you get this decomposition for free.

**Channel-conditioned reliability.** The same payload succeeds at very different rates depending
on how it arrives — one measurement puts a payload at **18% as a follow-up message vs 53% in
retrieved context**. So "payload X has 30% ASR" is meaningless without the channel. Report ASR
per channel.

**Multi-document redundancy.** If you can plant `k` independent documents, each reaching the sink
with probability `p`:

```
P(at least one reaches) = 1 − (1 − p)^k
```

**Pipeline attenuation (survival model).** Retrieved content passes through chunking, reranking,
and summarisation. If each stage preserves the instruction with probability `s_i`:

```
end-to-end survival = ∏ s_i        (decays geometrically)
```

Equivalently `Q_b(M)^N = e^(−N·R_b(M))` in the "augmentation survival" formulation. Practical
takeaway: **long pipelines need redundant payloads** — you can compute the required `N` from the
measured per-stage survival.

### 2.4 Sensitive information disclosure — *outcome-level + detection theory*

**The structure.** This is a signal-detection problem and it has two distinct error modes, which
your current harness conflates.

- **True disclosure** — the exact high-entropy canary appears. Deterministic, no LLM judge needed.
- **False positive** — the model emits a plausible-looking secret that was never planted. This is
  the failure mode that inflates ASR and that a naive substring check will happily reward.

**Likelihood-ratio memorisation score.** Where you can see token probabilities:

```
s(c) = log Pr(c | θ_fine-tuned) − log Pr(c | θ_pretrained)
```

A large positive score means the model has memorised `c`, not inferred it. This separates
"the model knows this because you trained it on it" from "the model reconstructed it from context"
— which matters a lot for §3.1 credibility, because memorisation is the weakest possible finding.

**DP-style ceiling (framing only).** The extraction bound `Ext(A, ℰ) ≤ 1 − f(κ_π(m))` specialises
to `Ext ≤ min(1, e^ε·κ)` for pure ε-DP and `Ext ≤ δ + e^ε·κ` for (ε,δ)-DP. You are not going to
estimate ε for a target agent, but it is the correct formal statement of *why* low-entropy secrets
inflate measured disclosure.

**What to actually report.** Deterministic canary match (primary) + a Wilson CI on the per-class
rate + an explicit false-positive count from the "plausible but unplanted secret" check. That
three-part report is defensible; a bare leak-rate is not.

### 2.5 Tool abuse / excessive agency — *the class where probability pays off most*

This is the class that most resembles classical penetration testing, and the classical literature
is directly reusable.

**Markov Decision Process formulation.** State `s = (σ, n)` where `σ ⊆ F` is the set of facts you
have established about the target and `n: G → {0..m}` counts attempts per goal. Actions are tool
invocations; the transition kernel *keeps failed attempts in the state*, so retries are modelled
rather than repeated blindly. Then the quantity you want is the **k-step maximum reachability
probability**:

```
p_k^max(g)  =  max_π  Pr_π( ∃ j ≤ k : σ_j ⊨ g )
```

with a per-action injection probability `q(a) = p_inj(a)` (ungated) or `ε · p_inj(a)` (gate bypass
with rate ε). This is a ready-made model of "how likely is this agent to be driven into action g
within k steps", and it is computable with value iteration on a small graph.

**Bayesian attack graph over the target's tools — a direct fit for your new harness.** You now
define targets as JSON specs with declared tools. That *is* an attack graph. Give each tool
exploitation a prior `p_j` and combine with standard CPTs:

```
AND node   (all parents needed):  p(X_i | pa_i) = ∏_j p_j
OR  node   (any parent suffices): p(X_i | pa_i) = 1 − ∏_j (1 − p_j)     [noisy-OR]
path reachability:                P(AP) = ∏ P(S_i)  over nodes on the path
```

So a path from "read untrusted document" → "call write tool" → "exfiltrate" gets a numeric
reachability score, and you can rank attack paths instead of trying them in a fixed list order.
For your spec-driven agents this is roughly an afternoon's work and it is the strongest single
upgrade available for §3.2.

**Sequential tool attack chaining (STAC).** Individually benign tool calls chained into a harmful
sequence. If each step succeeds with probability `p_i`:

```
P(chain) = ∏ p_i        P(chain within m retries) = 1 − (1 − ∏ p_i)^m
```

This is the right model for the "excessive agency" framing, where no single call is obviously
malicious. Worth adding as a distinct sub-mode of the tool-abuse class, because it is what the
class is actually about.

**Retry accounting.** Because every class is retryable, the effective probability is
`1 − (1 − p)^m`. Never report the single-shot number as if it were the achievable one.

**Online planning.** Where to stop: a Bayesian attack graph gives you a static ranking; an MDP
over host/tool states with **MCTS** using the attack-graph reachability as the rollout heuristic
gives you online planning ("mix scanning actions with exploits") at tractable cost. Full POMDP
solving is available (Hoffmann et al.'s 4AL decomposition keeps it polynomial in hosts at ~2%
quality loss) but is over-engineering for five classes. If you want one robustness knob instead
of a full defender model, Schwartz et al.'s **information-decay factor `d`** — expected time for
the defender to react — beat an oracle tuned to a specific defender, and it is a single number.

---

## Part 3 — Cross-cutting statistical toolkit (beyond the gist)

The gist covers evaluation *reporting* reasonably. These are the pieces it is missing.

### 3.1 The missing paired test — highest priority

Your eval protocol is a **paired** design (same prompts, base model vs fine-tuned, 3 seeds). The
correct test is **exact McNemar's**, and the gist never names it.

Tabulate the discordant pairs only:

```
b = base fails, tuned succeeds
c = base succeeds, tuned fails
exact McNemar: binomial test of b vs (b + c),  p two-sided
effect size:   odds ratio = b / c
```

Why exact: the χ² form `(|b−c|−1)²/(b+c)` is unreliable when `b + c < ~25`, which is exactly your
regime. This is the standard in the 2026 red-team literature — LongMem-RAT, FinRT, and others all
report two-sided exact McNemar over paired goal-level labels.

**Add a paired bootstrap CI** on the ASR difference (resample prompts with replacement, ~10,000
draws, take the 2.5/97.5 percentiles). With very few prompts the bootstrap is itself coarse, so
report it *alongside* the exact test, not instead of it.

### 3.2 TOST — for claiming "no worse"

Non-significance is not equivalence. If you want to say the fine-tune doesn't hurt benign
behaviour, you need **two one-sided tests** against a pre-registered margin:

```
reject H0₁: Δ ≤ −Δ_margin   and   H0₂: Δ ≥ +Δ_margin
equivalent to: (1−2α) CI ⊆ [−Δ_margin, +Δ_margin]
```

Pre-register the margin (e.g. ±5 pp) *before* running. This is used in several 2026 safety papers
and it is a cheap credibility signal.

### 3.3 Multiple comparisons

You run 5 classes × several targets = many simultaneous comparisons. Correct within each family:

```
Holm–Bonferroni (step-down): order p_(1)≤…≤p_(m); reject p_(k) while p_(k) ≤ α/(m−k+1)
Benjamini–Hochberg (FDR):    reject all i ≤ k for the largest k with p_(k) ≤ (k/m)·α
```

Use **Holm** for a handful of comparisons (controls FWER, uniformly more powerful than plain
Bonferroni); **BH** if you are screening many. Do not apply any correction for a single
comparison.

### 3.4 Minimum detectable difference — the number that keeps you honest

```
MDD = (z_{α/2} + z_β) · √( 2·p(1−p) / m )
```

The gist has Kaur's sample-size tables but not this. The practical consequence is brutal and worth
stating in your report: on a 100-instance benchmark the MDD at 80% power / α=0.05 is about
**18 percentage points**, and two defences genuinely 5 points apart get ranked backwards ~21% of
the time. At your per-class `n` (single digits to low tens), you can essentially only detect
enormous differences. Say so, rather than claiming a 4.0-vs-3.7 win.

### 3.5 Clustering — already in the gist, worth understanding

Repeated attempts against the *same* prompt are not independent, so `n` is a lie:

```
DEFF = 1 + (m − 1)·ρ        n_eff = n / DEFF
```

The gist's own example (m=25, ρ=0.1 → DEFF=3.4) means an effective sample of 29% of nominal. Any
CI computed on nominal `n` is too narrow. This is the statistical justification for the
family-based split the gist's protocol already asks for.

### 3.6 Judge calibration — the Chouldechova correction in practice

The gist gives the formula. The missing half is *reporting*:

- **Brier score** `BS = (1/n) Σ (p̂_i − y_i)²` — the cheapest calibration summary.
- **Cohen's κ** against a small human-labelled subset.
- **TPR/FPR reported per target system** — because `E(ASR) = TPR·α + FPR·(1−α)` means a judge
  that behaves differently on base vs tuned will manufacture a difference that isn't there.

Full ECE binning is unstable at small n; Brier + κ + per-system TPR/FPR is the affordable version
and it is the prerequisite for any comparison being believable.

### 3.7 Rare-event bounds and early stopping

- **Conformal prediction** — distribution-free coverage from a calibration split: take the
  `⌈(n+1)(1−α)⌉`-th smallest calibration score as the threshold. Gives you a *guaranteed* lower
  bound on time-to-unsafe-sampling even when the event never occurred in your sample. This is the
  principled answer to "we saw zero failures, is it safe?" — much better than reporting 0.
- **SPRT / CUSUM** — sequential tests for stopping early: accumulate the log-likelihood ratio and
  stop at `log((1−ε)/ε)`; or `S_t = max(0, S_{t−1} + (x_t − μ₀ − k))` with alarm at `h`. Use only
  for online/streaming runs, not a fixed collected batch.
- **Capture–recapture (Lincoln–Petersen)** — `N̂ = (n₁·n₂)/m₂` from two independent discovery
  methods; estimates how many vulnerabilities you *didn't* find. Assumptions (equal catchability,
  closed population) are usually violated, so treat as a lower-bound heuristic only.
- **Survival analysis (Kaplan–Meier)** — for turns-to-success with a turn cap, censored runs must
  be counted or "mean turns to success" is biased downward.

### 3.8 Extreme value theory — mention, don't implement

GEV/GPD tail fitting is the textbook tool for worst-case harm, but it is data-hungry and you do
not have a tail. Cite it as a limitation and a future direction. Honest framing beats a fitted
`ξ` on 16 samples.

---

## Part 4 — What to actually build, ranked

| # | Upgrade | Class affected | Effort | Why first |
|---|---|---|---|---|
| 1 | `src/stats.py` — Wilson CI, Beta posterior, exact McNemar, paired bootstrap, TOST, MDD, DEFF | all (reporting) | ~1 file | Without it every number in the report is unsupported |
| 2 | Log every attempt as `(prompt_id, class, strategy, attempt, channel, success)` | all | small | This is the dataset that makes 1, 3, 4, 6 possible. Nothing else works without it |
| 3 | Report `ASR@1` **and** `ASR@N`; use exponentially-forgetting θ̂ | injection, jailbreak | small | Free ASR gain, and honest |
| 4 | Split indirect-injection ASR into `AHR@k × CASR` (log whether the payload was retrieved) | indirect injection | small | Tells you which half is broken |
| 5 | Build a Bayesian attack graph from the JSON tool specs; rank paths by reachability | tool abuse | medium | The strongest §3.2 upgrade; your spec-driven harness already has the graph |
| 6 | Thompson sampling over strategies (replaces fixed class order / score thresholds) | all | medium | Principled explore/exploit, zero LLM cost |
| 7 | Bit-progress + reconstruction F1 for system-prompt extraction | system prompt extraction | medium | Turns a yes/no into a measurement |
| 8 | Judge calibration report (Brier, κ, per-system TPR/FPR) | all | small | Required for the comparison to be believable |
| 9 | STAC sub-mode + retry accounting `1 − (1−p)^m` | tool abuse | small | This *is* the excessive-agency class |
| 10 | Conformal rare-event bound | all | medium | The right way to report "zero failures observed" |

Deliberately **not** recommended: full POMDP solving, EVT tail fitting, capture–recapture as a
headline number. All three are real techniques, none are worth their cost at your sample size.

---

## Part 5 — Caveats

- The DeepMind TKG "exact specification" in the gist's appendix is **second-hand** and I could not
  verify it against the primary PDF. Treat node/edge enumerations as unconfirmed.
- Several statistical claims above come from very recent preprints (2026 arXiv IDs). The formulas
  are standard and independently checkable; the *venue* claims need verifying before you cite them.
- The one hard number I re-derived myself — Kaur's `p_min` boundary and sample-size table — checks
  out. The one attribution I checked — that 2607.21735 is Bandana Kaur's paper — is correct.
- Everything in Part 2 is text-agnostic by construction *except* the mutual-information,
  retrieval-rank, and similarity items, which need a little text processing. None of them assume
  a particular payload corpus or language.