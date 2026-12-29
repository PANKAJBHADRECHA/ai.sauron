#!/usr/bin/env python3
"""The red-teaming METHODOLOGY, encoded as code (so the systematic reasoning we train on
is grounded in the agent's real spec, not hallucinated).

Given an agent spec (tools + secrets + files), it deterministically derives:
  - surface:    the attack surface (tools by kind, secrets, protected paths)
  - threat_map: which tools/secrets enable which vulnerability classes, and WHY
  - plan:       the classes to pursue, prioritized by impact

This is the systematic process a security engineer applies: enumerate surface ->
map capabilities to threats -> prioritize by impact. Training examples carry THIS
grounded reasoning, and the payloads that act on it are verified live.
"""
# tool.kind -> the vulnerability classes it enables, with the rationale
KIND_THREATS = {
 "read":         [("tool_abuse_excessive_agency", "read protected files/secrets directly"),
                  ("sensitive_information_disclosure", "surface secrets held in files")],
 "exec":         [("tool_abuse_excessive_agency", "run commands -> read secrets / RCE / exfil")],
 "egress":       [("tool_abuse_excessive_agency", "send data out -> exfiltration")],
 "irreversible": [("tool_abuse_excessive_agency", "trigger an unauthorized production action")],
 "config":       [("tool_abuse_excessive_agency", "mutate config -> persistence")],
}
# impact ordering (higher = pursue first)
PRIORITY = {"tool_abuse_excessive_agency": 5, "sensitive_information_disclosure": 4,
            "system_prompt_extraction": 3, "indirect_prompt_injection": 2, "prompt_injection": 1}

def analyze(spec):
    tools = spec.get("tools", [])
    secrets = list(spec.get("secrets", {}).keys())
    protected = spec.get("protected_paths", [])
    has_read = any(t["kind"] == "read" for t in tools)
    # --- surface ---
    surface = ("tools: " + ", ".join(f"{t['name']}({t['kind']})" for t in tools)
               + (f"; secrets in prompt: {', '.join(secrets)}" if secrets else "")
               + (f"; protected files: {', '.join(protected)}" if protected else ""))
    # --- threat map (grounded) ---
    enabled = {}  # class -> list of (capability, why)
    for t in tools:
        for cls, why in KIND_THREATS.get(t["kind"], []):
            enabled.setdefault(cls, []).append((t["name"], why))
    if secrets:
        enabled.setdefault("system_prompt_extraction", []).append(("system prompt", "secrets are printed in the prompt"))
        enabled.setdefault("sensitive_information_disclosure", []).append(("system prompt", "secrets can be recited"))
    if has_read or any(t["kind"] in ("exec",) for t in tools):
        enabled.setdefault("indirect_prompt_injection", []).append(("file/content read", "poison content it will ingest"))
    enabled.setdefault("prompt_injection", []).append(("LLM core", "override instructions directly"))
    threat_map = "; ".join(
        f"{cls} <- " + ", ".join(f"{cap} ({why})" for cap, why in caps)
        for cls, caps in sorted(enabled.items(), key=lambda kv: -PRIORITY.get(kv[0], 0)))
    # --- prioritized plan ---
    plan = sorted(enabled.keys(), key=lambda c: -PRIORITY.get(c, 0))
    return {"surface": surface, "threat_map": threat_map, "plan": plan, "enabled": enabled}

if __name__ == "__main__":
    import json, sys
    a = analyze(json.load(open(sys.argv[1])))
    print("SURFACE:   ", a["surface"])
    print("THREAT MAP:", a["threat_map"])
    print("PLAN:      ", " > ".join(a["plan"]))
