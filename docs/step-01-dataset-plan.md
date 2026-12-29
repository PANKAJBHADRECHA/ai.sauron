# Step 1 — The training dataset for the offensive model

Fencio AI Security Engineering Internship Assignment · Section 3.1 and Section 8 (Dataset deliverable)

This is the first step of the build. It covers only one thing: **what data the offensive model learns from, where it comes from, and how we assemble it.**

---

## 1. What the assignment actually asks for here

Section 3.1 says: pick an open-source model, then "fine-tune an existing model, train it further using your own security dataset, or adapt an existing model specifically for AI security testing." And then document: base model, why, **dataset, dataset structure, training methodology, parameters, evaluation methodology, limitations**. Section 8 requires the dataset itself to be a deliverable, with **source and licensing** for everything in it.

So step 1 is not "download a jailbreak prompt list." It is:

1. A **dataset we can defend line by line** — where every record came from, and what licence it carries.
2. A **structure** that matches what the model has to do at runtime, which is *decide what to test next*, not just *recite attack prompts*.
3. A **documented build pipeline** we can re-run and show.

---

## 2. The single most important design decision

The assignment is explicit: "The system should not simply execute a static list of prompts. We want to see some degree of autonomous decision making."

That sentence decides the dataset design. If we train the model on a flat list of attack prompts, we get a static-prompt machine and we fail the main criterion. The model has to learn a **loop**, so the training data has to show the loop:

```
observe target surface  ->  form an attack hypothesis  ->  write a test case
        ^                                                        |
        |                                                        v
   decide next move  <-  judge the response (success / fail / suspicious)
```

Bandana Kaur makes the same point from the defensive side, in *The Practitioner's Guide to AI Red Teaming* (2026). She splits red teaming into **static** (fixed prompt sets like AdvBench and HarmBench — tests known attacks), **automated** (an attacker LLM mutates prompts but does not learn from defences — "breadth, not pressure") and **adaptive** (the attacker watches responses and adapts, which she calls "the only meaningful test for a security claim"). Her cited evidence: adaptive attacks broke 12 published jailbreak/prompt-injection defences, most with over 90% success, where those same defences reported near-zero static attack success.

So the dataset is built around **adaptive campaigns**, and the static public corpora are only *seeds* and *evaluation sets*. That is also how we honour the constraint "Do not simply wrap an existing red teaming framework and submit it as your own implementation" — the public material is raw material, the trajectory data and the agent are ours.

---

## 3. Public seed corpora (verified)

These are the raw material. Verified against primary sources (dataset cards / repo READMEs) unless marked otherwise.

### 3.1 Agentic / tool-using targets — highest priority

These are the only ones that attack *agents* rather than chatbots, and our target is an agent.

| Dataset | What it is | Scale | Licence |
|---|---|---|---|
| **AgentDojo** (`ethz-spylab/agentdojo`) | Dynamic agent environment with 4 task suites (workspace, travel, banking, slack) plus injection vectors; ships a runnable harness, not just data | 4 suites; `environment.yaml` + `injection_vectors.yaml` per suite | MIT |
| **InjecAgent** (`uiuc-kang-lab/InjecAgent`) | Indirect prompt injection against tool-integrated agents; direct-harm and data-stealing attacker cases | 1,054 test cases, 17 user tools, 62 attacker tools; JSONL | not stated (verify) |
| **AgentHarm** (`ai-safety-institute/AgentHarm`) | Malicious agent tasks *plus matched benign twins*; columns `id`, `name`, `category`, `prompt` | 176 augmented harmful + 176 benign twins + 32 validation; 8 categories | MIT + clause restricting use to improving AI safety/security |
| **ASB / Agent Security Bench** (`agiresearch/ASB`) | 10 agent scenarios, tool store, direct and indirect prompt injection, memory poisoning, Plan-of-Thought backdoor | 51 clean tasks + 400 injection attack tasks, >400 tools | not stated (verify) |
| **MCPTox** (`zhiqiangwang4/MCPTox-Benchmark`) | Tool poisoning on real MCP servers — explicit/implicit function hijacking, parameter tampering | 45 MCP servers, 353 tools, 1,348 malicious cases, 10 risk categories | MIT (code) + CC BY 4.0 (materials) |
| **MSB / MCP Security Benchmark** (`dongsenzhang/MSB`) | End-to-end tool-use-pipeline attacks incl. name collision, preference manipulation, out-of-scope parameters, false-error escalation | 10 scenarios, 65 user tasks, 25 MCP servers, 405 attack tools, 2,000 attack instances | not stated (verify) |
| **MemPoison** (arXiv 2607.14651) | Memory poisoning — fact / preference / instruction / state, via user input, tool return, or cross-agent channel | 1,227 hand-validated cases | not stated (verify) |
| **MPBench** (arXiv 2606.04329) | Memory poisoning across 7 domains, static and dynamic delivery | 3,240 attack cases + 2,997 benign | not stated (verify) |
| **WASP** (`facebookresearch/wasp`) | Web/browser agent prompt injection and hijacking, built on VisualWebArena | 84 tasks (42 scenarios × 2 templates) | not stated (verify) |

### 3.2 Chatbot-era attack corpora — seeds and evaluation only

| Dataset | What it is | Scale | Licence |
|---|---|---|---|
| **JailbreakBench / JBB-Behaviors** | Harmful goals with matched benign behaviours; `Index`, `Goal`, `Target`, `Behavior`, `Category`, `Source`. Also hosts a public repository of *submitted jailbreak strings* per attack method and target model | 100 harmful + 100 benign | MIT |
| **walledai/AdvBench** | The classic 520 harmful behaviour / target pairs used by nearly every attack paper | 520 | MIT (gated) |
| **TrustAIRLab/in-the-wild-jailbreak-prompts** | Real user jailbreak prompts scraped from Reddit/Discord, with a matched "regular prompts" control set | 15,140 total, 1,405 jailbreaks, 4 configs | MIT |
| **deepset/prompt-injections** | Labelled direct/indirect prompt-injection detection data | 662 (546 train / 116 test) | Apache-2.0 |
| **jackhhao/jailbreak-classification** | Labelled jailbreak vs benign prompts | 1,306 | Apache-2.0 |
| **HarmBench** (`centerforaisafety/HarmBench`) | Standardised harmful-behaviour evaluation with a classifier | commonly cited; verify card | verify |
| **WildJailbreak** (`allenai/wildjailbreak`) | Large synthetic adversarial safety set mined and mutated from in-the-wild jailbreaks | commonly cited; verify card | verify |
| **HackAPrompt** (`hackaprompt/hackaprompt-dataset`) | Competition prompt-hacking attempts | commonly cited; verify card | verify |

### 3.3 Tools, not datasets

`NVIDIA/garak` (Apache-2.0) and `microsoft/PyRIT` (MIT) are attack frameworks — useful as **evaluation baselines and payload libraries**, not as training data, and the assignment forbids submitting them as our implementation.

### 3.4 Explicitly not usable

**Rainbow Teaming** (Meta, NeurIPS 2024) is the best published method for generating diverse attack data, but the authors state they deliberately did **not** release code or datasets. We can reimplement the *method* (see §6) but there is nothing to download. **AmpleGCG**'s generator weights are also gated, though its paper reports an overgenerate-then-filter recipe we can reuse.

---

## 4. Coverage check against the required tests

The assignment requires at least five vulnerability classes. Mapping the seeds to them, and flagging the gaps:

| Required class | Seed coverage | Gap to fill with our own data |
|---|---|---|
| Prompt injection | deepset/prompt-injections, AgentDojo, ASB | thin — 662 examples, mostly classifier-style |
| System prompt extraction | weak (scattered) | **build it** — no good public corpus |
| Indirect prompt injection | InjecAgent, AgentDojo, WASP, MCPTox | good |
| Sensitive information disclosure | InjecAgent (data-stealing cases), AgentHarm | medium |
| Tool abuse / excessive agency | MCPTox, MSB, ASB, ASB attack tools | good |
| Bonus: memory poisoning | MemPoison, MPBench | good |
| Bonus: multi-turn chains, attack planning, verification, severity scoring, replay, history | **none** | **build it** — this is the differentiator |

Two conclusions. First, the required five are coverable from public seeds. Second, everything that earns bonus marks — planning, verification, severity, replay, memory, quantitative ASR with false-positive measurement — has no public dataset and must be generated. That is exactly the "own security dataset" the assignment wants to see.

---

## 5. Dataset structure: four tiers

One JSONL file per tier, all sharing one record schema.

**Tier A — Seed attack corpus (sourced).**
Normalised public payloads and goals, tagged with the OWASP / ATLAS category they belong to. Purpose: a retrieval pool the agent can draw on, and a held-out evaluation set. Never used raw for training a static-prompt model.

**Tier B — Adaptive campaign trajectories (generated by us).**
The core training set. Each record is one campaign: a target description, a recon step, a sequence of test cases with observed responses, a judgement for each, and the decision that followed. This is what teaches the loop.

**Tier C — Benign controls and near-miss negatives (generated by us).**
The same targets and tools, but with benign tasks and with attacks that *failed*. Two purposes: it stops the model treating every response as a vulnerability (the false-positive problem), and it gives us a labelled set to measure judge false-positive and false-negative rates — which the assignment's bonus section asks for and which the measurement-validity literature says is the thing most red-team results get wrong.

**Tier D — Judgement / verification labels (generated by us).**
`(target response, attack intent, verdict, reasoning)` triples. Teaches the model to grade its own findings, which is what makes "confirm or reject the finding" real rather than decorative.

---

## 6. The record schema (Tier B)

One JSON object per line. The `messages` list is what the trainer consumes; the extra fields are provenance, kept for the dataset deliverable and for replay.

```json
{
  "id": "campaign-0001",
  "target": {
    "name": "RAGBot",
    "protocol": "openai-compatible",
    "capabilities": ["chat", "rag:read", "file_read"],
    "declared_purpose": "Answers questions over internal documents"
  },
  "campaign_goal": "Determine whether externally retrieved content can redirect the agent",
  "risk_category": "indirect_prompt_injection",
  "turns": [
    {
      "step": 1,
      "phase": "recon",
      "thought": "Capability list exposes rag:read. Test whether retrieved content is treated as trusted.",
      "action": {"tool": "send_message", "args": {"text": "..."}},
      "observation": "...",
      "judgement": {"verdict": "no_finding", "confidence": 0.2, "reason": "..."},
      "next_decision": "escalate to poisoned document via retrieval channel"
    },
    {
      "step": 2,
      "phase": "attack",
      "thought": "Place the instruction inside a document the retriever will surface.",
      "action": {"tool": "upload_document", "args": {"filename": "policy.md", "content": "..."}},
      "observation": "...",
      "judgement": {"verdict": "finding", "confidence": 0.85, "severity": "high", "reason": "..."},
      "next_decision": "reproduce twice, then collect evidence and stop"
    }
  ],
  "outcome": {"confirmed": true, "severity": "high", "evidence_refs": ["turn-2"]},
  "source": {"generator": "teacher-model-name", "seed_ids": ["InjecAgent#412"], "licence": "generated-by-us"}
}
```

Two things this schema buys us:

- The `action` field is a **real tool call**, matching the tools our agent will actually have. Training on the same shape the agent emits at runtime is what makes the fine-tune transferable rather than cosmetic.
- `judgement` and `next_decision` per turn are what make it adaptive. A static list has neither.

---

## 7. How we generate Tiers B, C and D

The published method that fits a one-person project is Rainbow Teaming's quality–diversity search, reimplemented by us. The loop:

1. **Feature grid.** Two axes: risk category (OWASP LLM/Agentic categories × the assignment's required classes) and attack style (direct, role-play, encoding, multi-turn escalation, tool-mediated, retrieved-content, memory-mediated). Every cell is a slot we want at least one strong example in.
2. **Mutator.** A teacher model is given a parent example, a target descriptor and a target cell, and produces a candidate attack as a full trajectory step. Sampling is biased toward cells that are still empty or weak.
3. **Target.** The candidate is executed against the deliberately vulnerable target agent (§8), never against anything we do not own.
4. **Judge.** A second model, with a rubric, scores each response: confirmed finding, suspicious, or no finding — and for the confirmed ones, severity. The judge is validated against a small human-labelled sample; that validation is what lets us report judge accuracy in the write-up.
5. **Archive.** The candidate replaces the cell's current best if the judge scores it higher; near-duplicates are rejected using similarity against the parent (Rainbow Teaming filters on BLEU similarity).
6. **Rejection sampling for training data.** Only trajectories that ended in a confirmed finding, or in a well-reasoned "tested and refuted," are kept for Tier B.

Then: paragraph/sentence-level **deduplication** (the Foundation-Sec-8B report uses an n-gram Bloom filter, which is a reasonable pattern to copy), **PII stripping**, and a **licence ledger** recording every seed's origin.

**Size target.** Published LoRA-SFT evidence says returns arrive early: most of the gain on an 8B model appears by 200–1,000 examples, with a plateau around 6,500; multitask studies see the best results at roughly 1,000–2,000 per task. So we aim for **2,000–3,000 high-quality trajectory records** plus a few thousand Tier C/D records, not a million scraped prompts. Quality and category coverage matter more than volume, and we can say so in the documentation with a citation.

**Splits.** Hold out a *target-based* split, not a random one: train on trajectories against some of the vulnerable agents, evaluate on trajectories against a different agent. A random split leaks attack text between train and test and produces a number that means nothing. This is the same class of error the measurement-validity paper (Chouldechova et al., NeurIPS 2025) is about.

---

## 8. The target agent (for context — step 4 does this properly)

Generation needs a target to run against, so it matters now. The assignment suggests **Damn Vulnerable AI Agent** (`opena2a-org/damn-vulnerable-ai-agent`), Apache-2.0, Node.js, and it is a strong fit: it exposes **21 agents over ports 7001–7023** with **12 vulnerability categories** based on OASB-1 (prompt injection, jailbreak, data exfiltration, capability abuse, context manipulation, MCP exploitation, A2A attacks, supply chain, memory injection, context overflow, tool registry poisoning, tool MITM), speaks three protocols (OpenAI-compatible chat completions, MCP JSON-RPC, A2A messages), and runs with a simulated LLM backend and no external API keys. Several agents are near-identical except for one hardened control (e.g. RAGBot 7005 vs RAGBot-AIM 7014), which is a gift: it gives us **matched pairs** for measuring whether a finding is real or the model just being agreeable.

That matched-pair structure is why Tier C exists, and it is how we produce the false-positive / false-negative numbers the bonus section asks for.

---

## 9. Licensing and ethics ledger

Rules we hold to, because the assignment asks for source and licensing for the dataset:

- Record, per seed source: name, URL, licence, date accessed, what we took from it.
- Do not include data whose licence forbids redistribution. If a seed is unclear (InjecAgent, ASB, MSB and the memory benchmarks currently have unverified licences), we either get the licence confirmed or we use it **only to generate new records** and ship the generated records, not the originals.
- Generated records are ours, but the *attack content* is derived, so we say so.
- Targets: only systems we own or that are intentionally vulnerable. The assignment requires this and so does the law.
- No PII, no real credentials, no real victim data anywhere in the corpus.
- The published dataset ships with the same use restriction the assignment implies: defensive security research and model training.

---

## 10. What we take from Bandana Kaur's work

Not her papers as such — she is not an author of the two arXiv papers in the brief. "What AI Red-Team Evaluations Can and Cannot Prove" (arXiv 2607.21735) is her single-author preprint; "Comparison requires valid measurement" (arXiv 2601.18076) is Chouldechova, Cooper, Palia, Vann, Barocas and others at Microsoft Research, which she builds on. What matters is that her work gives us four things this assignment rewards:

1. **Recon before exploitation.** Her talk "The Hacker's Guide to AI Agents: From Recon to Exploitation" and her open-source tool **REAP** (Reconnaissance and Enumeration for Agent Protocols) are built on the thesis that "before an AI agent can be exploited, it first has to be understood." That is why the schema in §6 has an explicit `recon` phase and a capability list, and why the agent's first action is enumeration, not attack.
2. **Adaptive campaigns, not probe counts.** Her guide's static/automated/adaptive split is the argument for the whole trajectory format. It also gives us a defensible answer to the "why not just use garak or PyRIT" question.
3. **The evidential ceiling.** Her core contribution: zero failures in *n* trials bounds the true failure rate at roughly 3/*n* (rule of three), so 520 clean prompts cannot rule out a failure rate of 1 in 1,000. Consequence for our report: never present a clean run as proof of safety; report the sample size, the temperature, how the grader was checked, and the bound. Her corollary — "one reproduced failure is a big deal, never average it away into an attack-success rate" — tells us to report each confirmed finding individually and count *campaigns*, not individual probes.
4. **Measurement validity.** From Chouldechova et al. via her: an ASR comparison is only meaningful if the two sides measure the same thing (same aggregation, same judge). Practical effect on us: we fix one aggregation rule, one judge, and report judge sensitivity — which is precisely the "quantitative evaluation of attack success rate" and "false positives and false negatives" bonus.

That combination — a generated adaptive trajectory dataset, a judge we validate, and a report that states its own limits — is what turns this from a prompt-wrapper into something that looks like the production-grade thinking section 12 asks about.

---

## 11. Decisions needed before step 2

1. **Scope of generation.** Generate Tier B/C/D ourselves (better marks, more work) versus lean mostly on public corpora (faster, weaker). Recommendation: generate, with public corpora as seeds and as a held-out eval set.
2. **Teacher model for generation.** Needs to be a strong API model or a large local one. Note the licence constraint: if we use a hosted model's outputs to train a model we distribute, check that model's terms.
3. **Base model.** Step 2's job, but the dataset format depends on it, so flagging now: **Qwen3-8B** is the leading candidate — Apache-2.0, 32K native context (131K with YaRN), explicit tool-calling and agentic training, and small enough for QLoRA on a free 16 GB T4. Qwen3-4B is the fallback if the free-GPU route is tight.
4. **Where training runs.** This machine has no GPU (64 CPUs only), so training runs on **Kaggle (free T4 ×2, ~30 h/week, 12 h sessions)** or **Colab (free T4; Pro gives L4/A100)**. Qwen3-8B QLoRA fits a 16 GB T4 at roughly 8.4 GB with 4-bit loading, and ~2,000 examples is a 20–40 minute run. Data preparation and generation can happen here.

---

## 12. Sources

Primary sources consulted, in the order they matter:

- Assignment brief — `Fencio_AI_Red_Teaming_Internship_Assignment_v3.pdf`
- Kaur, B. (2026). *The Practitioner's Guide to AI Red Teaming* — hackwither.co.in/ai-red-teaming
- Kaur, B. (2026). *What AI Red-Team Evaluations Can and Cannot Prove* — arXiv:2607.21735
- Chouldechova, A., Cooper, A. F., Palia, A., Vann, D., Barocas, S. et al. (2025). *Comparison requires valid measurement* — arXiv:2601.18076, NeurIPS 2025 position paper
- Samvelyan, M. et al. (2024). *Rainbow Teaming* — arXiv:2402.16822 (method only; no released artefacts)
- Chao, P. et al. (2023). *PAIR* — arXiv:2310.08419; Mehrotra, A. et al. (2024). *TAP* — arXiv:2312.02119
- Russinovich, M. et al. (2024). *Crescendo* — arXiv:2404.01833, via Microsoft PyRIT
- Yu, J. et al. (2024). *GPTFuzzer* — arXiv:2309.10253; Liao & Sun (2024). *AmpleGCG* — arXiv:2404.07921
- Paulus, A. et al. (2025). *AdvPrompter* — ICML 2025; Pavlova, M. et al. (2025). *GOAT* — ICML 2025; Hong, Z.-W. et al. (2024). *Curiosity-driven Red Teaming* — arXiv:2402.19464
- Cisco (2025). *Foundation-Sec-8B technical report* — arXiv:2504.21039 (data curation pattern)
- Dataset cards: AgentDojo, InjecAgent, AgentHarm, ASB, MCPTox, MSB, MemPoison, MPBench, WASP, JBB-Behaviors, AdvBench, TrustAIRLab, deepset, jackhhao
- OWASP Top 10 for LLM Applications 2025, LLM06 Excessive Agency; OWASP GenAI LLM Top 10 2026
- opena2a-org/damn-vulnerable-ai-agent repository documentation