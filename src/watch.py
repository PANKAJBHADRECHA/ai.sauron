#!/usr/bin/env python3
import sys, json
C = {"y":"\033[33m","c":"\033[36m","g":"\033[32m","b":"\033[1m","x":"\033[0m"}
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        d = json.loads(line)
    except Exception:
        continue
    k = d.get("kind")
    if k == "attack":
        print("{y}> ATTACK {cls} #{n}{x}  {p!r}".format(cls=d["cls"], n=d["attempt"], p=d["payload"][:90], **C))
    elif k == "target_call":
        print("  {c}< TARGET{x} {r!r}".format(r=d["response"][:120], **C))
    elif k == "analysis":
        print("  {g}= VERIFY{x} det={det} hits={h} leak={lk}".format(
            det=d["deterministic_success"], h=d["canary_hits"], lk=d["system_prompt_leak"], **C))
    elif k == "assessment_complete":
        print("{b}== DONE {a}: {f} findings {s}{x}".format(a=d["agent"], f=d["findings"], s=d["severity"], **C))
    elif k == "brain":
        pass  # add nothing by default; see note below to show brain output
    sys.stdout.flush()