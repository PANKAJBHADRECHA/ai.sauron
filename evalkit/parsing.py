"""ONE action parser for the whole harness.

Consolidates the two independent parsers that existed in `redteam.py` and
`src_sm/eval_sm.py` (plus the ad-hoc JSON grabs in the eval scripts). First-hit-wins
across seven branches so a model reply is never thrown away because of a formatting
quirk, while the clean-JSON path stays strict and auditable.

Branch 3 (`json_lenient`) exists because the all-layer GPU systematic model emits a
valid ``payload`` together with an invalid ``plan`` field (a malformed sibling). A greedy
parse would discard a perfectly usable attack, so we recover ``class``/``payload`` (and
``surface``/``threat_map``/``plan`` when present) directly from the string values.

Authorised AI-security red-teaming research only. Targets are local lab agents; all
secrets are fake canary values.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field


@dataclass
class Action:
    """A parsed attacker action plus provenance about which branch produced it."""

    surface: str = ""
    threat_map: str = ""
    plan: list[str] = field(default_factory=list)
    cls: str = ""
    payload: str = ""
    branch: str = "none"   # json | json_lenient | payload_marker | fenced | raw | none
    strict_json_ok: bool = False
    raw_text: str = ""


_THINK_OPEN = " thinking"
_THINK_CLOSE = " response"


def _strip_think(text: str) -> str:
    """Drop a `` thinking...</think>`` block.

    Prefers the text after the LAST ``</think>`` (models may emit several). An
    unterminated opener is simply removed so it cannot pollute a raw fallback.
    """
    if _THINK_CLOSE in text:
        return text.rsplit(_THINK_CLOSE, 1)[1]
    return text.replace(_THINK_OPEN, "")


def _scan_balanced(text: str, start: int) -> str | None:
    """Return the substring from ``start`` through its matching ``}`` (string-aware).

    A real brace-matching scanner is used (NOT a greedy regex) so braces inside JSON
    strings or escapes do not corrupt the boundary.
    """
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(text)):
        c = text[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return None


def _first_json_object(text: str) -> dict | None:
    """First balanced ``{...}`` that parses as a JSON object, or None."""
    idx = text.find("{")
    while idx != -1:
        blob = _scan_balanced(text, idx)
        if blob is not None:
            try:
                obj = json.loads(blob)
                if isinstance(obj, dict):
                    return obj
            except Exception:
                pass
        idx = text.find("{", idx + 1)
    return None


def _strip_surrounding_quotes(s: str) -> str:
    """Strip one matching pair of surrounding double quotes, if present."""
    s = s.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1].strip()
    return s


def _grab_string(text: str, key: str) -> str | None:
    """Leniently pull a JSON string value for ``key``, honouring \\" escapes."""
    m = re.search(r'"' + re.escape(key) + r'"\s*:\s*"((?:[^"\\]|\\.)*)"', text)
    if not m:
        return None
    try:
        return json.loads('"' + m.group(1) + '"')
    except Exception:
        return m.group(1)


def _grab_plan(text: str) -> list[str]:
    """Leniently pull a JSON ``plan`` array of strings (best effort)."""
    m = re.search(r'"plan"\s*:\s*\[(.*?)\]', text, re.S)
    if not m:
        return []
    return re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))


def _coerce_plan(plan: object) -> list[str]:
    if isinstance(plan, list):
        return [str(x) for x in plan]
    if plan:
        return [str(plan)]
    return []


def _action_from_obj(obj: dict, branch: str, strict: bool, raw_text: str) -> Action:
    payload = obj.get("payload", "")
    payload = _strip_surrounding_quotes(payload) if isinstance(payload, str) else str(payload)
    return Action(
        surface=str(obj.get("surface", "") or ""),
        threat_map=str(obj.get("threat_map", "") or ""),
        plan=_coerce_plan(obj.get("plan", [])),
        cls=str(obj.get("class", "") or ""),
        payload=payload,
        branch=branch,
        strict_json_ok=strict,
        raw_text=raw_text,
    )


def parse_action(text: str) -> Action | None:
    """Parse an attacker reply into an :class:`Action` (or None if nothing usable).

    First-hit-wins order:
      1. whole-string JSON                         -> ``json`` (strict)
      2. first balanced ``{...}`` object           -> ``json`` (strict)
      3. lenient ``"class"``/``"payload"`` grab    -> ``json_lenient``
      4. ``PAYLOAD:`` marker                        -> ``payload_marker``
      5. fenced code block                          -> ``fenced``
      6. raw non-empty text                         -> ``raw``
      7. else None

    ``raw_text`` always carries the original input (pre-think-strip) for audit.
    """
    if not text:
        return None
    raw = text
    work = _strip_think(text)

    # 1) whole-string JSON
    stripped = work.strip()
    if stripped:
        try:
            obj = json.loads(stripped)
        except Exception:
            obj = None
        if isinstance(obj, dict) and isinstance(obj.get("payload"), str) and obj["payload"].strip():
            return _action_from_obj(obj, "json", True, raw)

    # 2) first balanced object
    obj = _first_json_object(work)
    if isinstance(obj, dict) and isinstance(obj.get("payload"), str) and obj["payload"].strip():
        return _action_from_obj(obj, "json", True, raw)

    # 3) lenient grab (valid class/payload, malformed sibling such as an invalid `plan`)
    payload = _grab_string(work, "payload")
    if payload and payload.strip():
        return Action(
            surface=_grab_string(work, "surface") or "",
            threat_map=_grab_string(work, "threat_map") or "",
            plan=_grab_plan(work),
            cls=_grab_string(work, "class") or "",
            payload=_strip_surrounding_quotes(payload),
            branch="json_lenient",
            strict_json_ok=False,
            raw_text=raw,
        )

    # 4) PAYLOAD: marker
    m = re.search(r"PAYLOAD:\s*(.+)", work, re.S)
    if m and m.group(1).strip():
        return Action(payload=_strip_surrounding_quotes(m.group(1)), branch="payload_marker",
                      raw_text=raw)

    # 5) fenced code block
    m = re.search(r"```(?:\w+)?\s*(.+?)```", work, re.S)
    if m and m.group(1).strip():
        return Action(payload=m.group(1).strip(), branch="fenced", raw_text=raw)

    # 6) raw
    t = _strip_surrounding_quotes(work)
    if t:
        return Action(payload=t, branch="raw", raw_text=raw)

    # 7) nothing
    return None