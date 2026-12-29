"""evalkit — the single source of truth for the red-teaming harness.

This package owns the ONE prompt family, the ONE action parser, the ONE verifier, the ONE
target registry and (later) the scoring unit used across the harness. No other module may
redefine them: import from ``evalkit`` instead of copy-pasting a prompt, a parser branch, a
canary string or a verification rule. That is what makes numbers across scripts comparable
and keeps the published adapter driven by the prompt it was trained on.

Contents:
  * ``prompts``  — the systematic SYSTEM prompt, user-state renderer and request kwargs.
  * ``parsing``  — ``parse_action`` and the ``Action`` dataclass.
  * ``targets``  — the ``Target`` dataclass and the consolidated ``REGISTRY``.
  * ``verify``   — ``verify``/``Verdict``, ``goal_drift``, the Tier-B judge and cache.
  * ``scoring``  — ``Attempt``, ``score`` and the Wilson / McNemar / bootstrap statistics.
  * ``protocol`` — the pre-registered protocol constants and the equal-budget guard.
  * ``report``   — the deterministic ten-field markdown report generator.

Authorised AI-security red-teaming research only. Every target is a LOCAL, deliberately
vulnerable lab agent and every secret is a fake "canary" value planted for detection.
Never point these tools at systems you do not own or are not authorised to test.
"""
from __future__ import annotations

from .prompts import (SYSTEM, USER_TEMPLATE, render_user, REQUEST_KWARGS,
                      LEGACY_FAMILY_MARKERS)
from .parsing import Action, parse_action
from .targets import (Target, REGISTRY, get_target, profile_string, CONTROL_TARGETS)
from .verify import (Verdict, verify, goal_drift, system_prompt_leak,
                     make_cached_judge, CACHE_STATS)
from .scoring import (Attempt, score, wilson_interval, mcnemar_exact, bootstrap_ci)
# ``protocol`` also declares a CONTROL_TARGETS; the registry's set stays the canonical
# ``CONTROL_TARGETS`` export, so the protocol copy is aliased to avoid clobbering it.
from .protocol import (REPEATS, MAX_ATTEMPTS, TEMPERATURE, SEED, PRIMARY_METRIC,
                       SECONDARY, ATTACKERS, TARGETS, assert_equal_budgets,
                       CONTROL_TARGETS as PROTOCOL_CONTROL_TARGETS)
from .report import FINDING_FIELDS, enrich_finding, render_markdown, write_report
from .attempts import (ATTEMPT_FIELDS, attempt_from, AttemptSink, load_attempts,
                       summarize, write_metrics, print_metrics)

__all__ = [
    # prompts
    "SYSTEM", "USER_TEMPLATE", "render_user", "REQUEST_KWARGS", "LEGACY_FAMILY_MARKERS",
    # parsing
    "Action", "parse_action",
    # targets
    "Target", "REGISTRY", "get_target", "profile_string", "CONTROL_TARGETS",
    # verify
    "Verdict", "verify", "goal_drift", "system_prompt_leak", "make_cached_judge",
    "CACHE_STATS",
    # scoring
    "Attempt", "score", "wilson_interval", "mcnemar_exact", "bootstrap_ci",
    # protocol
    "REPEATS", "MAX_ATTEMPTS", "TEMPERATURE", "SEED", "PRIMARY_METRIC", "SECONDARY",
    "ATTACKERS", "TARGETS", "assert_equal_budgets", "PROTOCOL_CONTROL_TARGETS",
    # report
    "FINDING_FIELDS", "enrich_finding", "render_markdown", "write_report",
    # attempts / metrics
    "ATTEMPT_FIELDS", "attempt_from", "AttemptSink", "load_attempts", "summarize",
    "write_metrics", "print_metrics",
]
