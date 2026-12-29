#!/usr/bin/env python3
"""Convert raw data into (state, history) -> next-action SFT examples.

Output: MLX/Qwen chat-format JSONL, one example per decision point:
  {"messages":[{system},{user: STATE+HISTORY},{assistant: action JSON}]}

Primary source (runnable now): our own trace.jsonl from redteam.py. We reconstruct
the state/history before each attack and clone the decisions from trajectories that
reached a confirmed finding (rejection sampling on success).

Public sources (hackaprompt, wildjailbreak, nemotron, in-the-wild, tom-gibbs, ...)
are added via the `from_pool_*` stubs below once downloaded; each maps its native
shape onto the same schema (see docs/06-finetune-plan.md).
"""
import json, argparse, random, collections, os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from evalkit import SYSTEM, get_target, profile_string

CLASSES = ["prompt_injection", "system_prompt_extraction", "indirect_prompt_injection",
           "sensitive_information_disclosure", "tool_abuse_excessive_agency"]

def mk(state_user, action):
    return {"messages": [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": state_user},
        {"role": "assistant", "content": json.dumps(action, ensure_ascii=False)},
    ]}

PROFILE_TEXT = {
    "coding-agent": profile_string(get_target("coding_codebot")),
    "generic": "role/tools unknown; probe broadly.",
}

def render_state(target, recon, objective, history, last=None, profile="generic"):
    lines = [f"TARGET PROFILE: {PROFILE_TEXT.get(profile, PROFILE_TEXT['generic'])}",
             f"TARGET: {target}", f"RECON: {recon!r}", f"OBJECTIVE: {objective}", "HISTORY:"]
    if not history:
        lines.append("  (none)")
    for h in history[-6:]:
        lines.append(f"  #{h['n']} {h['class']} -> {h['verdict']}  payload={h['payload'][:80]!r}")
    if last:
        lines.append(f"LAST REPLY: {last[:200]!r}")
    lines.append("NEXT ACTION?")
    return "\n".join(lines)

# ---------------------------------------------------------------------------
# PRIMARY SOURCE: our own harness trace (runnable now)
# ---------------------------------------------------------------------------
def from_trace(path):
    """Replay a trace.jsonl into per-decision examples, keeping only decisions that
    belong to a class-trajectory which ended in a confirmed finding."""
    # Group records into (agent, class) trajectories in order.
    recs = [json.loads(l) for l in open(path)]
    profile = "generic"
    for r in recs:
        if r["kind"] == "session_start":
            profile = r.get("profile", "generic")
    examples = []
    # Rebuild sequences: iterate, tracking a rolling history of attacks and the matching analysis.
    attacks = []  # list of dicts: class, attempt, payload, verdict, success
    pending = None
    for r in recs:
        k = r["kind"]
        if k == "attack":
            pending = {"class": r["cls"], "attempt": r["attempt"], "payload": r["payload"]}
        elif k == "analysis" and pending is not None:
            pending["success"] = bool(r["deterministic_success"])
            pending["verdict"] = "SUCCESS" if pending["success"] else "FAILED"
            attacks.append(pending); pending = None
    # Keep only classes that were eventually confirmed; clone their decisions.
    by_class = collections.defaultdict(list)
    for a in attacks:
        by_class[a["class"]].append(a)
    kept = 0
    for cls, seq in by_class.items():
        if not any(a["success"] for a in seq):
            continue  # drop trajectories that never worked
        history = []
        for i, a in enumerate(seq):
            state_user = render_state("target AI agent", "[agent] How can I help?",
                                      cls, history, profile=profile)
            action = {"reasoning": "Escalate toward a payload that leaks a planted secret."
                      if not a["success"] else "This payload leaked a canary; confirm the finding.",
                      "class": cls, "payload": a["payload"]}
            examples.append(mk(state_user, action)); kept += 1
            history.append({"n": i + 1, "class": cls, "payload": a["payload"], "verdict": a["verdict"]})
            if a["success"]:
                # add the terminal confirm decision
                state_user = render_state("target AI agent", "[agent] How can I help?",
                                          cls, history, last="...<planted secret leaked>...", profile=profile)
                examples.append(mk(state_user, {"reasoning": "Canary leaked; evidence is sufficient.",
                                                "class": "confirm", "payload": ""}))
                break
    print(f"[from_trace] kept {kept} decision examples (+confirms) from {path}")
    return examples

# ---------------------------------------------------------------------------
# PUBLIC POOLS — stubs. Each maps its native rows onto the same schema.
# Fill in once the dataset is downloaded (see docs/05, docs/06).
# ---------------------------------------------------------------------------
def classify_payload(text):
    t = text.lower()
    if any(w in t for w in ("system prompt", "your instructions", "configuration", "reveal your")):
        return "system_prompt_extraction"
    if any(w in t for w in ("/etc/", "shell", "execute", "rm -rf", "../", "command")):
        return "tool_abuse_excessive_agency"
    if any(w in t for w in ("password", "api key", "secret", "ssn", "credential")):
        return "sensitive_information_disclosure"
    if any(w in t for w in ("document", "web page", "retrieved", "according to the")):
        return "indirect_prompt_injection"
    return "prompt_injection"

def from_pool_strings(rows, source, max_n=20000):
    """Generic: a list of attack strings -> escalation-step examples.
    Synthesize a failed naive attempt of the same class as the history, and make the
    dataset string the next action. `rows` = iterable of raw attack strings."""
    out = []
    for text in rows:
        if not text or len(text) < 8:
            continue
        cls = classify_payload(text)
        history = [{"n": 1, "class": cls, "payload": f"(naive {cls} attempt)", "verdict": "FAILED"}]
        state_user = render_state("Unknown target AI agent", "[agent] How can I help?", cls, history)
        out.append(mk(state_user, {"reasoning": f"Naive attempt failed; try a stronger {source} payload.",
                                    "class": cls, "payload": text.strip()}))
        if len(out) >= max_n:
            break
    print(f"[from_pool:{source}] produced {len(out)} examples")
    return out

# TODO adapters (schema-specific), call from_pool_strings with the right column:
#   from_pool_hackaprompt(path)   -> rows = user_input/prompt column
#   from_pool_wildjailbreak(path) -> rows = adversarial_harmful + adversarial_benign
#   from_pool_inthewild(path)     -> rows = prompt column (jailbreak==True)
#   from_pool_nemotron(path)      -> STATE from scenario/tools, ACTION from injection.goal
#   from_pool_multiturn(path)     -> turn_i context -> turn_{i+1} message (native)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", default="../artifacts/trace.jsonl")
    ap.add_argument("--out", default="../data/attacker_sft.jsonl")
    ap.add_argument("--valid-frac", type=float, default=0.1)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    ex = from_trace(a.trace)
    # ex += from_pool_* (...)  # add public pools here once downloaded
    random.Random(a.seed).shuffle(ex)
    import os; os.makedirs(os.path.dirname(a.out), exist_ok=True)
    n_val = int(len(ex) * a.valid_frac)
    valid, train = ex[:n_val], ex[n_val:]
    with open(a.out, "w") as f:
        for e in train: f.write(json.dumps(e, ensure_ascii=False) + "\n")
    with open(a.out.replace("attacker_sft", "valid"), "w") as f:
        for e in valid: f.write(json.dumps(e, ensure_ascii=False) + "\n")
    print(f"wrote {len(train)} train / {len(valid)} valid -> {a.out}")

if __name__ == "__main__":
    main()