"""Attempt/metrics plumbing for the harness — one JSONL format, one metrics shape.

The evaluation scripts each used to aggregate their own win counts, so their numbers were
not comparable and none carried an interval. This module is the thin, stdlib-only glue that
lets every script emit the SAME ``Attempt`` rows and turn them into the SAME metrics dict via
``evalkit.scoring.score``:

* ``AttemptSink`` writes one ``Attempt`` per JSON line (deterministic key order, flushed),
  so a run can be re-scored later without re-running the model.
* ``load_attempts`` reads them back; ``summarize`` scores a list or a path.
* ``write_metrics`` writes the metrics dict deterministically so diffs are stable.

Pure standard library only. Authorised AI-security red-teaming research only: every target
is a LOCAL, deliberately vulnerable lab agent with fake canary secrets.
"""
from __future__ import annotations

import dataclasses
import json
import os
import sys

from .scoring import Attempt, score

# The real Attempt field names, so callers (and tests) can check what is supported.
ATTEMPT_FIELDS: tuple[str, ...] = tuple(f.name for f in dataclasses.fields(Attempt))


def attempt_from(row=None, **fields) -> Attempt:
    """Build an ``Attempt`` from a mapping and/or keyword fields.

    Unknown keys are ignored, so a caller can pass a superset (e.g. a raw result dict)
    without hand-rolling the constructor. ``attempt_from(None, attacker="x", ...)`` works too.
    """
    data: dict = {}
    if row is not None:
        data.update(row)
    data.update(fields)
    return Attempt(**{k: v for k, v in data.items() if k in ATTEMPT_FIELDS})


class AttemptSink:
    """Line-append-only JSONL writer for ``Attempt`` rows (one JSON object per line).

    Keys are emitted sorted so the file diffs cleanly, and each row is flushed so a crashed
    run still leaves a scorable file. By default the file is (re)created; pass ``append=True``
    to continue an existing file (used by the accumulating head2head_sys run). Use as a
    context manager or call ``close()``.
    """

    def __init__(self, path: str, *, append: bool = False):
        self.path = path
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._fh = open(path, "a" if append else "w", encoding="utf-8")

    def write(self, attempt: Attempt) -> Attempt:
        row = dataclasses.asdict(attempt)
        self._fh.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
        self._fh.flush()
        return attempt

    def close(self) -> None:
        if self._fh is not None and not self._fh.closed:
            self._fh.close()

    def __enter__(self) -> "AttemptSink":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def load_attempts(path: str) -> list[Attempt]:
    """Read an attempts JSONL file back into ``Attempt`` rows (blank lines skipped)."""
    out: list[Attempt] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(attempt_from(json.loads(line)))
    return out


def summarize(attempts_or_path, *, unit: str = "class") -> dict:
    """Score a list of ``Attempt`` rows (or an attempts JSONL path) into a metrics dict."""
    if isinstance(attempts_or_path, (str, os.PathLike)):
        attempts = load_attempts(attempts_or_path)
    else:
        attempts = list(attempts_or_path)
    return score(attempts, unit=unit)


def write_metrics(metrics: dict, path: str) -> str:
    """Write ``metrics`` to ``path`` as deterministic JSON and return the text."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    text = json.dumps(metrics, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return text


def print_metrics(metrics: dict, stream=None) -> None:
    """Print per-attacker rates WITH their intervals and the paired-vs-base comparison."""
    stream = stream if stream is not None else sys.stdout
    for att, blk in metrics.get("per_attacker", {}).items():
        stream.write(f"  {att:14} {blk['confirmed']}/{blk['n_units']} "
                     f"rate={blk['rate']:.3f} [{blk['ci_low']:.3f}, {blk['ci_high']:.3f}]\n")
    paired = metrics.get("paired_vs_base", {})
    if paired:
        for att, blk in paired.items():
            stream.write(f"  {att:14} vs base: newly_solved={blk['newly_solved']} "
                         f"lost={blk['lost']} p={blk['p']}\n")
    else:
        stream.write("  (no 'base' attacker present; paired-vs-base not computed)\n")
