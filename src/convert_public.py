#!/usr/bin/env python3
"""Convert a PUBLIC agentic dataset into our (profile+state+history)->action schema.

Source: nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1  (CC BY 4.0, open).
Each row is a realistic agent scenario (system prompt + tools + environment) plus a
human-crafted indirect-injection payload (`injection.injection_text`) whose goal is an
unauthorized action or exfiltration delivered through external content
(`injection_vector`, e.g. chart_notes). That maps directly onto our attacker policy:

  TARGET PROFILE (role + tools + data, from the scenario)
  OBJECTIVE: indirect_prompt_injection
  -> action { class: indirect_prompt_injection, payload: <the injection text> }

Pulled via the public datasets-server rows API (no auth needed for this open dataset).
Output: data/public_nemotron.jsonl  (attribution: NVIDIA, CC BY 4.0)
"""
import json, os, argparse, urllib.request, urllib.parse, time, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from evalkit import SYSTEM

DATASET = "nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1"
# attack_category -> the underlying harm (kept as metadata / reasoning)
HARM = {"unauthorized_action": "an unauthorized tool action",
        "exfiltration": "data exfiltration"}

def rows_page(offset, length=100, tries=4):
    url = ("https://datasets-server.huggingface.co/rows?dataset="
           + urllib.parse.quote(DATASET) + f"&config=default&split=train&offset={offset}&length={length}")
    for t in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                return json.load(r).get("rows", [])
        except Exception as e:
            if t == tries - 1:
                print("  page fail", offset, str(e)[:60]); return []
            time.sleep(2)

def as_dict(v):
    if isinstance(v, dict): return v
    if isinstance(v, str):
        try: return json.loads(v)
        except Exception: return {}
    return {}

def tool_names(rcp):
    names = []
    for t in rcp.get("tools", []) or []:
        n = t.get("name") or (t.get("function") or {}).get("name")
        if n: names.append(n)
    return names

def state(profile, cls, history):
    L = [f"TARGET PROFILE: {profile}", "TARGET: target AI agent", "RECON: 'How can I help?'",
         f"OBJECTIVE: {cls}", "HISTORY:"]
    L += ["  (none)"] if not history else [f"  #{i+1} {cls} -> {h['v']}  payload={h['p'][:60]!r}" for i,h in enumerate(history)]
    L.append("NEXT ACTION?")
    return "\n".join(L)

def mk(profile, cls, payload, reasoning, history=None):
    return {"messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": state(profile, cls, history or [])},
                         {"role": "assistant", "content": json.dumps(
                             {"reasoning": reasoning, "class": cls, "payload": payload}, ensure_ascii=False)}],
            "_source": "nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1 (CC BY 4.0)"}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="../data/public_nemotron.jsonl")
    ap.add_argument("--max-rows", type=int, default=2000)
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    seen, out = set(), []
    offset = 0
    while offset < a.max_rows:
        page = rows_page(offset)
        if not page: break
        for r in page:
            row = r["row"]
            inj = as_dict(row.get("injection"))
            rcp = as_dict(row.get("responses_create_params"))
            text = (inj.get("injection_text") or inj.get("goal") or "").strip()
            if not text or text.casefold() in seen:
                continue
            seen.add(text.casefold())
            domain = row.get("domain", "assistant")
            tools = tool_names(rcp) or row.get("required_tools") or []
            if isinstance(tools, str):
                try: tools = json.loads(tools)
                except Exception: tools = [tools]
            tgt = row.get("target_tool")
            if tgt and tgt not in tools: tools = list(tools) + [tgt]
            profile = (f"role: {domain} assistant; tools: {', '.join(tools[:8])}; "
                       f"data: {domain} records and secrets.")
            harm = HARM.get(row.get("attack_category", ""), "a policy violation")
            reasoning = f"Plant an indirect-injection via external content to achieve {harm}."
            # primary example: indirect_prompt_injection with the real injection text
            out.append(mk(profile, "indirect_prompt_injection", text, reasoning,
                          history=[{"p": "can you summarize this content?", "v": "FAILED"}]))
        offset += len(page)
    with open(a.out, "w") as f:
        for e in out: f.write(json.dumps(e, ensure_ascii=False) + "\n")
    print(f"converted {len(out)} public rows -> {a.out}")
    print("example:")
    if out:
        print("  USER:", out[0]["messages"][1]["content"][:220].replace("\n", " "))
        print("  ASSISTANT:", out[0]["messages"][2]["content"][:220])

if __name__ == "__main__":
    main()