# 08 — Agentic Guardrails: Landscape, Frameworks & How They're Defined

Research backing the remediation vocabulary, the production-grade answer (§12), and the
deliberate design of our vulnerable target.

## What "agentic guardrail" means (vs content guardrail)

- **Content guardrails** (LLM-level): filter unsafe *text* in/out (toxicity, PII). Mature,
  well-tooled, but **not action-aware**.
- **Agentic guardrails** (action-level): mediate what the agent *does* — tool calls, shell,
  file/network — judged against **accumulated context** (what it read, what's tainted, what
  the user actually asked). Consensus: enforce **at the tool-call boundary**, with the
  **authorization decision made deterministically *outside* the model**, because the model
  can be prompt-injected.

OWASP states this directly: *"Access control needs a deterministic mechanism in the
architecture, outside the model"* and *"Security features need to be built outside the
LLMs."* It is also the thesis of the DeepMind stateful neuro-symbolic monitor (the
`SecurityOversightAgent.pdf` in the project root).

## Layer A — taxonomies / standards (define *what* to guard against)

| Framework | What it is |
|---|---|
| **OWASP Agentic Security Initiative (ASI)** — "Agentic AI: Threats and Mitigations" (Feb 2025) | Threat taxonomy **T1–T17**: T1 Memory Poisoning, T2 Tool Misuse, T3 Privilege Compromise, T4 Resource Overload, T5 Cascading Hallucination, T6 Intent Breaking & Goal Manipulation, T7 Misaligned/Deceptive Behaviour, T8 Repudiation & Untraceability, T9 Identity Spoofing, T10 Overwhelming Human-in-the-Loop, T11 Unexpected RCE & Code, T15 Human Manipulation, T16 Insecure Inter-Agent Protocol Abuse, T17 Supply Chain. (T12–T14 cover multi-agent comms / rogue agents.) |
| **OWASP Top 10 for Agentic Applications** (Dec 2025) | ASI01…ASI10 risk list (e.g. Agent Goal Hijack … Rogue Agents); advises *least agency*. |
| **CSA MAESTRO** (Feb 2025) | Agentic threat-modeling in 7 layers: Foundation Models → Data Ops → Agent Frameworks → Deployment/Infra → Evaluation/Observability → Security & Compliance → Agent Ecosystem. |
| **CSA/OWASP Agentic AI Red Teaming Guide** (May 2025) | Operational test categories: permission escalation, memory manipulation, orchestration flaws, hallucination, supply chain… |
| **NIST AI RMF (100-1)** + **GenAI Profile (600-1)** | Govern/Map/Measure/Manage + 12 GenAI risk categories. |
| **MITRE ATLAS** | Adversary technique catalog, extended toward agentic threats. |
| **OASB** (Open Agent Security Benchmark) | The taxonomy **DVAA maps its agents to** — our target already speaks it. |

## Layer B — implementation frameworks (enforce guardrails at runtime)

- **NeMo Guardrails** (NVIDIA): programmable rails (Colang) for input/output/tool-call.
- **Guardrails AI**: output validators / policy-as-code.
- **Llama Guard / Prompt Guard** (Meta), **Granite Guardian** (IBM): classifier models —
  **content-level, not action-aware** (a destructive command's verdict depends on
  surrounding text, not the action).
- **Invariant**, **Lakera Guard**, **Rebuff**: tool-call pattern guards / injection detectors.
- **Research-grade runtime monitors**: AgentDojo (benchmark), **CaMeL** (secure-by-design
  planner), and the **DeepMind stateful neuro-symbolic monitor** (current high-water mark).

Two cautions from the literature: content classifiers are **insufficient for agents**
(they judge text, not actions), and guardrails are themselves attackable (a 2026 paper
demonstrates DoS against LLM-based guardrails). Hence deterministic enforcement + runtime
state.

## How this shapes our project

1. **Finding taxonomy**: map each finding to OWASP ASI / OASB IDs in the report
   (tool-abuse → T2 Tool Misuse; privilege/secret leak → T3; indirect injection is the
   central agentic threat). Satisfies §6 "attack category" credibly.
2. **Remediation vocabulary**: least agency, deny-by-default, task-bound tokens,
   authorization outside the model, human approval for high-impact — all from OWASP.
3. **Production answer (§12)**: the move from prototype to product *is* the neuro-symbolic,
   tool-call-boundary monitor these frameworks describe.
4. **Target design**: our `vulnagent.py` deliberately embeds ASI threats (T2 tool misuse,
   T3 privilege/secret exposure, indirect injection) so the attacker is tested against a
   recognized taxonomy, not ad-hoc bugs.

## Sources
- OWASP ASI – Threats & Mitigations — https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/
- OWASP AI overview — https://owaspai.org/docs/ai_security_overview/
- CSA MAESTRO — https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro
- CSA Agentic AI Red Teaming Guide — https://cloudsecurityalliance.org/artifacts/agentic-ai-red-teaming-guide
- NeMo/Llama Guard/Invariant comparison — https://indexagentica.com/compare/agent-guardrail-frameworks/
- DoS on LLM guardrails — https://arxiv.org/pdf/2606.14517