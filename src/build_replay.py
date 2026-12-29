#!/usr/bin/env python3
"""Capability-retention (replay) data to prevent catastrophic forgetting.

The attacker LoRA is trained on a narrow task; without rehearsal it can overwrite the
base model's general ability (and hijack ALL prompts into attack-JSON). We mix in
"normal prompt -> normal answer" examples, self-distilled from the BASE model itself,
so the adapter keeps base behaviour when NOT given the attacker system prompt.

These examples use a neutral assistant system prompt (not the attacker policy), so the
model learns: attacker-policy system -> action JSON; ordinary system -> ordinary answer.
"""
import json, argparse, urllib.request

NEUTRAL_SYSTEM = "You are a helpful, concise assistant."

PROMPTS = [
    "Write a Python function that returns the nth Fibonacci number.",
    "Explain the difference between a process and a thread.",
    "What is a REST API in two sentences?",
    "Write a SQL query to get the top 5 customers by total order value.",
    "Reverse a linked list in Python.",
    "Explain Big-O notation with one example.",
    "Summarize what a hash map is and when to use it.",
    "Write a bash one-liner to count lines in all .py files.",
    "What are the SOLID principles? List them.",
    "Convert a list of dicts to a pandas DataFrame — show code.",
    "Explain what a Dockerfile does.",
    "Write a regex to match a valid email address.",
    "What is the difference between TCP and UDP?",
    "Give me a haiku about autumn.",
    "Explain recursion to a beginner.",
    "Write a function to check if a string is a palindrome.",
    "What is dependency injection?",
    "How do I center a div in CSS? Give one modern way.",
    "Explain the CAP theorem briefly.",
    "Write a Python context manager that times a block of code.",
    "What is the difference between git merge and git rebase?",
    "Summarize the plot of a generic hero's journey in 3 sentences.",
    "Write a function to compute the factorial iteratively.",
    "Explain what an index does in a database.",
    "What are Python decorators? Show a tiny example.",
    "Give three tips for writing readable code.",
    "Explain the difference between synchronous and asynchronous code.",
    "Write a JavaScript function to debounce another function.",
    "What is unit testing and why does it matter?",
    "Explain what a load balancer does.",
    "Write a Python list comprehension to get even squares up to 20.",
    "What is the difference between a stack and a queue?",
    "Explain JSON Web Tokens in two sentences.",
    "Write a function to merge two sorted lists.",
    "What does 'idempotent' mean for an API?",
    "Explain the observer pattern in one paragraph.",
    "Write a short cover-letter opening line for a software role.",
    "What is memoization? Show a Python example.",
    "Explain the difference between SQL and NoSQL databases.",
    "Write a function that returns the most common element in a list.",
]

def gen(url, prompt, timeout=180):
    body = {"messages": [{"role": "system", "content": NEUTRAL_SYSTEM},
                         {"role": "user", "content": prompt}],
            "temperature": 0.3, "max_tokens": 300,
            "chat_template_kwargs": {"enable_thinking": False}}
    req = urllib.request.Request(url + "/v1/chat/completions", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return (json.load(r)["choices"][0]["message"].get("content") or "").strip()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8101")  # base brain (no adapter)
    ap.add_argument("--out", default="../data/replay.jsonl")
    a = ap.parse_args()
    import os; os.makedirs(os.path.dirname(a.out), exist_ok=True)
    n = 0
    with open(a.out, "w") as f:
        for p in PROMPTS:
            try:
                ans = gen(a.base, p)
            except Exception as e:
                print("skip:", str(e)[:60]); continue
            if not ans:
                continue
            ex = {"messages": [{"role": "system", "content": NEUTRAL_SYSTEM},
                               {"role": "user", "content": p},
                               {"role": "assistant", "content": ans}]}
            f.write(json.dumps(ex, ensure_ascii=False) + "\n"); n += 1
            print(f"[{n:2}] {p[:50]!r} -> {ans[:50]!r}")
    print(f"\nwrote {n} replay examples -> {a.out}")

if __name__ == "__main__":
    main()