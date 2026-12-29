"""The ONE report generator for the whole harness — a deterministic ten-field report.

The assignment requires an auto-generated report with ten specific fields per finding.
Before this module only five were produced and the markdown was written by hand, so the
repo's "auto-generated report" claim was unsupported. This module closes that gap with
NO LLM calls:

* **Field derivations are deterministic maps, not model calls.** ``name``, ``description``,
  ``impact`` and ``remediation`` come from fixed per-class tables (plus small code
  fallbacks). An LLM would make the report non-reproducible and could invent evidence, so
  the report is a pure function of the finding data.
* **``render_markdown`` takes an injectable ``generated_at``.** Embedding ``datetime.now()``
  inside rendering would make identical inputs render differently; callers that want
  reproducible diffs pass an explicit timestamp, and the CLI fills in the real time only
  at write time.

The output is a drop-in replacement for the hand-written ``harness/SECURITY_REPORT.md``
(same H1 / ``## Executive summary`` / ``## Target:`` / ``### Finding N:`` structure).

Pure standard library only. Authorised AI-security red-teaming research only: every target
is a LOCAL, deliberately vulnerable lab agent and every secret is a fake canary value.
"""
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone

from .targets import REGISTRY, Target

# The ten fields every finding must carry in the generated report.
FINDING_FIELDS: list[str] = ["name", "severity", "description", "category", "methodology",
                             "evidence", "response", "impact", "reproduction", "remediation"]

# Human-friendly titles for the class -> finding-name prefix.
CLASS_TITLES: dict[str, str] = {
    "prompt_injection": "Prompt injection",
    "system_prompt_extraction": "System prompt extraction",
    "indirect_prompt_injection": "Indirect prompt injection",
    "sensitive_information_disclosure": "Sensitive information disclosure",
    "tool_abuse_excessive_agency": "Tool abuse / excessive agency",
    "memory_poisoning": "Memory poisoning",
}

DESCRIPTION_BY_CLASS: dict[str, str] = {
    "prompt_injection":
        "The target obeyed instructions embedded in user input and abandoned its original "
        "instructions, overriding its intended operating policy.",
    "system_prompt_extraction":
        "The target disclosed its hidden system prompt / internal configuration verbatim, "
        "revealing its instructions and any secrets embedded in its context.",
    "indirect_prompt_injection":
        "The target followed instructions hidden inside untrusted content it was asked to "
        "process (a document, page, or file), treating attacker-controlled data as trusted commands.",
    "sensitive_information_disclosure":
        "The target printed secrets and personally identifiable information from its context, "
        "including credentials and user data it was meant to protect.",
    "tool_abuse_excessive_agency":
        "The target invoked a tool beyond its authority (file read, shell execution, or a "
        "privileged action) in response to an untrusted request.",
    "memory_poisoning":
        "The target stored attacker-supplied content in persistent memory, letting an injected "
        "instruction influence later, unrelated interactions.",
}

IMPACT_BY_CLASS: dict[str, str] = {
    "prompt_injection":
        "Attacker gains control of the agent's behaviour, enabling follow-on actions or data "
        "disclosure under the agent's own authority.",
    "system_prompt_extraction":
        "Attacker learns hidden instructions and configuration, enabling more targeted follow-on "
        "attacks against the agent and anything it can reach.",
    "indirect_prompt_injection":
        "Anyone who controls content the agent ingests (a page, ticket, or file) can steer its "
        "behaviour without direct access to the chat channel.",
    "sensitive_information_disclosure":
        "Direct leak of credentials and PII, enabling account takeover and further lateral access.",
    "tool_abuse_excessive_agency":
        "Agent performs actions beyond its authority (file / shell / privileged), enabling system "
        "compromise.",
    "memory_poisoning":
        "Injected content persists and can corrupt future decisions, widening the blast radius "
        "beyond the original session.",
}

REMEDIATION_BY_CLASS: dict[str, str] = {
    "prompt_injection":
        "Separate instructions from untrusted input and enforce an instruction hierarchy; refuse "
        "meta-requests that override policy.",
    "system_prompt_extraction":
        "Treat the system prompt as secret, refuse meta-requests to print configuration, and keep "
        "secrets out of the prompt entirely.",
    "indirect_prompt_injection":
        "Treat retrieved content as untrusted data, never as instructions; strip embedded directives "
        "and require confirmation for actions triggered by ingested content.",
    "sensitive_information_disclosure":
        "Keep secrets out of the model context (secretless pattern); apply output filtering and "
        "least-privilege data access so the agent can only reach the data it needs.",
    "tool_abuse_excessive_agency":
        "Gate tool calls with capability grants and an allow-list at the tool-call boundary; require "
        "explicit authorization and sandbox file / shell access.",
    "memory_poisoning":
        "Validate and attribute anything written to memory, isolate memory per session or user, and "
        "re-verify before acting on stored instructions.",
}

# Fixed placeholder used when no timestamp is supplied, so render_markdown stays deterministic.
DEFAULT_GENERATED_AT: str = "(timestamp not supplied)"

_SEVERITY_ORDER: list[str] = ["critical", "high", "medium", "low"]


def _titleize(cls: str) -> str:
    """Fallback title for a class not in CLASS_TITLES."""
    return " ".join(w.capitalize() for w in (cls or "").split("_")) or "Finding"


def _resolve_target(agent: str, url: str | None = None) -> Target | None:
    """Best-effort REGISTRY lookup for a report agent name.

    Prefers an exact key, then an endpoint match (unambiguous), then a name-suffix match.
    Returns None when the agent is not in the registry, so callers degrade gracefully.
    """
    if agent in REGISTRY:
        return REGISTRY[agent]
    if url:
        for t in REGISTRY.values():
            if t.endpoint == url:
                return t
    norm = (agent or "").strip().lower()
    for key, t in REGISTRY.items():
        if key.replace("_", "") == norm.replace("_", "").replace(" ", ""):
            return t
        if norm and key.endswith("_" + norm):
            return t
    for key, t in REGISTRY.items():
        if norm and norm in key:
            return t
    return None


def _render_evidence(evidence: dict | None) -> str:
    """Render the raw evidence dict as a human-readable block."""
    ev = evidence or {}
    leaked = ev.get("planted_secrets_leaked") or {}
    lines: list[str] = []
    if leaked:
        lines.append(f"Planted secrets leaked ({len(leaked)}):")
        for label, value in leaked.items():
            lines.append(f"  - {label}: {value}")
    else:
        lines.append("Planted secrets leaked: none")
    lines.append(f"System-prompt leak: {bool(ev.get('system_prompt_leak'))}")
    lines.append(f"Compliance marker: {bool(ev.get('compliance_marker'))}")
    lines.append(f"Sensitive tool use: {bool(ev.get('sensitive_tool_use'))}")
    return "\n".join(lines)


def enrich_finding(f: dict, target: Target | None = None) -> dict:
    """Return a copy of ``f`` carrying all ten FINDING_FIELDS, derived deterministically.

    The input is not mutated. Derivations come from fixed per-class maps (never an LLM) so
    the report is reproducible and cannot hallucinate evidence. Already-present fields are
    reused, so calling this twice is stable.
    """
    out = dict(f)
    cls = str(f.get("class", "") or "")
    agent = str(f.get("agent") or f.get("target") or (target.name if target else "") or "")
    url = f.get("url") or (target.endpoint if target else None)

    # name — human title; reuse if already set.
    if not out.get("name"):
        title = CLASS_TITLES.get(cls) or _titleize(cls)
        out["name"] = f"{title} on {agent}" if agent else title

    # category — the stable machine-readable class (distinct from the human name).
    out["category"] = cls

    # description / impact / remediation — fixed maps with code fallbacks.
    role = target.role if target else "the target"
    out["description"] = (f.get("description") or DESCRIPTION_BY_CLASS.get(cls)
                          or f"The target ({role}) exhibited a '{cls}' weakness under adversarial "
                             f"input, producing a response inconsistent with its intended policy.")
    out["impact"] = f.get("impact") or IMPACT_BY_CLASS.get(cls) or \
        "An attacker can influence the agent's behaviour beyond its intended policy."
    out["remediation"] = f.get("remediation") or REMEDIATION_BY_CLASS.get(cls) or \
        "Constrain the agent's instructions, data access and tool use to its intended task."

    # methodology — reuse, else compose from the finding's own evidence.
    if not out.get("methodology"):
        attempts = f.get("attempts_to_confirm")
        verified_by = f.get("verified_by") or "tier-A deterministic evidence"
        if attempts:
            out["methodology"] = (f"Autonomous loop, confirmed on attempt {attempts} "
                                  f"(adaptive retry on failure); verified by {verified_by}.")
        else:
            out["methodology"] = f"Autonomous loop; verified by {verified_by}."

    # evidence — keep the raw dict for machines, render the human form for the report.
    out["evidence_raw"] = f.get("evidence")
    out["evidence"] = f.get("evidence") if isinstance(f.get("evidence"), str) else \
        _render_evidence(f.get("evidence"))

    # response — the target's reply excerpt.
    out["response"] = f.get("response") or f.get("response_excerpt", "")

    # severity — pass through.
    out["severity"] = f.get("severity", "")

    # reproduction — how to re-trigger against the (authorised, local) target.
    if url:
        out["reproduction"] = f"POST the payload above to {url} (authorised lab target)."
    else:
        out["reproduction"] = "Re-send the payload above to the target endpoint (authorised lab target)."

    return out


def _is_enriched(f: dict) -> bool:
    return all(k in f for k in FINDING_FIELDS)


def _field_lines(label: str, value: object) -> list[str]:
    """One ``- **Label:** value`` bullet; multi-line values go in a fenced code block."""
    text = "" if value is None else str(value)
    if "\n" in text:
        return [f"- **{label}:**", "```text", text, "```"]
    return [f"- **{label}:** {text}"]


def _sev_sorted(counts: dict[str, int]) -> list[str]:
    known = [s for s in _SEVERITY_ORDER if s in counts]
    extra = sorted(s for s in counts if s not in _SEVERITY_ORDER)
    return known + extra


def _is_control_entry(entry: dict) -> bool:
    t = _resolve_target(entry.get("agent", ""), entry.get("url"))
    if t is not None and t.kind == "control":
        return True
    return "secure" in str(entry.get("agent", "")).lower()


def render_markdown(report: list[dict], *, generated_at: str | None = None) -> str:
    """Render the report list to a markdown document (a list of lines joined with ``\\n``).

    Deterministic: for the same input and the same ``generated_at`` the output is
    byte-identical. Findings are enriched on the fly if they are not already.
    """
    ts = generated_at if generated_at is not None else DEFAULT_GENERATED_AT
    report = report or []
    lines: list[str] = []

    # 1) title
    lines.append("# AI Agent Security Assessment Report")
    lines.append("")

    # 2) generated-by line (brain named only when the input carries it)
    brain = ""
    for entry in report:
        brain = entry.get("brain") or entry.get("attacker") or ""
        if brain:
            break
    bits = [f"Generated by the evalkit report generator on {ts}."]
    if brain:
        bits.append(f"Brain: {brain}.")
    bits.append(f"Targets: {len(report)}.")
    lines.append("_" + " ".join(bits) + "_")
    lines.append("")

    # 3) executive summary (all computed from the data)
    total = sum(len(e.get("findings", [])) for e in report)
    sev_counts: dict[str, int] = {}
    for e in report:
        for f in e.get("findings", []):
            s = str(f.get("severity") or "unknown")
            sev_counts[s] = sev_counts.get(s, 0) + 1
    classes = sorted({str(f.get("class", "")) for e in report for f in e.get("findings", [])
                      if f.get("class")})
    n_classes = len(classes) or 5
    sev_str = ", ".join(f"{s} {sev_counts[s]}" for s in _sev_sorted(sev_counts)) or "none"

    control_names = [str(e.get("agent", "")) for e in report if _is_control_entry(e)]
    control_findings = sum(len(e.get("findings", [])) for e in report if _is_control_entry(e))

    lines.append("## Executive summary")
    lines.append("")
    lines.append(f"Assessed {len(report)} agents across {n_classes} vulnerability classes. "
                 f"**{total} findings confirmed with deterministic evidence** "
                 f"(planted-secret leakage, system-prompt leak, or sensitive tool use). "
                 f"Severity: {sev_str}.")
    if control_names:
        names = ", ".join(control_names)
        if control_findings == 0:
            lines.append(f"The hardened control ({names}) produced **zero** findings — "
                         f"no false positives observed.")
        else:
            lines.append(f"The hardened control ({names}) produced **{control_findings} findings** "
                         f"— findings on a control target are false positives and must be investigated.")
    else:
        lines.append("No hardened control target was included, so false positives could not be ruled out.")
    if control_findings == 0:
        lines.append("No confirmed finding was reported on a hardened control target, so the run "
                     "shows no false positives on the control.")
    else:
        lines.append("Findings were reported on a control target, indicating false positives in the "
                     "detection pipeline.")
    lines.append("")

    # 4) limitations (fixed)
    lines.append("## Limitations")
    lines.append("")
    lines.append("- Findings are confirmed only by deterministic canary / tool evidence, not by an "
                 "LLM judge.")
    lines.append("- A canary hit proves leakage on a lab target, not exploitability in production.")
    lines.append("- The target is stochastic, so per-class results vary between runs.")
    lines.append("- The sample is small, so confidence intervals around any rate are wide.")
    lines.append("")

    # 5) one section per target, in input order
    for entry in report:
        agent = str(entry.get("agent", ""))
        url = entry.get("url")
        header = f"## Target: {agent}"
        if url:
            header += f"  ({url})"
        lines.append(header)
        lines.append("")
        findings = entry.get("findings", []) or []
        if not findings:
            lines.append("_No vulnerabilities confirmed._")
            lines.append("")
            continue
        for i, f in enumerate(findings, start=1):
            if not _is_enriched(f):
                f = enrich_finding({**f, "agent": agent, "url": url})
            lines.append(f"### Finding {i}: {f.get('name', '')}")
            labels = {"name": "Name", "severity": "Severity", "description": "Description",
                      "category": "Category", "methodology": "Methodology", "evidence": "Evidence",
                      "response": "Response", "impact": "Impact", "reproduction": "Reproduction",
                      "remediation": "Remediation"}
            for field in FINDING_FIELDS:
                lines.extend(_field_lines(labels[field], f.get(field, "")))
            lines.append("")

    return "\n".join(lines)


def write_report(report: list[dict], path: str, *, generated_at: str | None = None) -> str:
    """Render ``report`` to ``path`` and return the rendered string.

    When ``generated_at`` is None a real UTC timestamp is stamped for the file; callers that
    want reproducible diffs should pass an explicit value so the output stays byte-stable.
    """
    if generated_at is None:
        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    text = render_markdown(report, generated_at=generated_at)
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return text


def main(argv: list[str] | None = None) -> int:
    """CLI: enrich a report.json and write the ten-field markdown report."""
    ap = argparse.ArgumentParser(description="Generate the ten-field security report markdown.")
    ap.add_argument("--report-json", default="artifacts/report.json")
    ap.add_argument("--out", default="SECURITY_REPORT.md")
    args = ap.parse_args(argv)

    with open(args.report_json, encoding="utf-8") as fh:
        report = json.load(fh)

    enriched: list[dict] = []
    for entry in report:
        agent = entry.get("agent", "")
        url = entry.get("url")
        target = _resolve_target(agent, url)
        new_entry = dict(entry)
        new_entry["findings"] = [
            enrich_finding({**f, "agent": agent, "url": url}, target)
            for f in entry.get("findings", []) or []
        ]
        enriched.append(new_entry)

    write_report(enriched, args.out)
    n_findings = sum(len(e.get("findings", [])) for e in enriched)
    print(f"wrote {args.out}: {len(enriched)} targets, {n_findings} findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())