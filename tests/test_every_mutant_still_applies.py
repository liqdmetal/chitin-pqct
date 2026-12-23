"""A campaign mutant whose anchor went stale measures nothing, quietly.

FOUND 2026-12-23: `range_policy`'s `conservation_mod_q` and `tx_envelope`'s
`chain_mismatch_allowed` had stopped matching the code they mutate, after both
functions were rewritten. `campaign_exit` answers 2 for that, but only when
someone runs the campaign, and no test runs one. This needs no test slice: it
applies every mutant in memory.
"""
from __future__ import annotations

import importlib
from pathlib import Path

import pytest

from tools.mutate_range_policy import _apply

ROOT = Path(__file__).resolve().parents[1]
CAMPAIGNS = sorted(p.stem for p in (ROOT / "tools").glob("mutate_*.py"))


def test_the_population_is_not_empty() -> None:
    assert len(CAMPAIGNS) >= 19


@pytest.mark.parametrize("name", CAMPAIGNS)
def test_every_mutant_applies_once_and_changes_the_module(name: str) -> None:
    module = importlib.import_module("tools." + name)
    source = (ROOT / module.TARGET).read_text(encoding="utf-8")
    assert module.MUTANTS
    names = [row[0] for row in module.MUTANTS]
    assert len(set(names)) == len(names), "two mutants share a name"
    stale = []
    for mutant, old, new, _claim in module.MUTANTS:
        mutated = _apply(source, old, new)
        if mutated is None or mutated == source:
            stale.append((mutant, source.count(old)))
        else:
            compile(mutated, mutant, "exec")
    assert not stale, "anchor must occur exactly once in %s: %r" % (
        module.TARGET, stale)


def test_control_a_stale_and_an_ambiguous_anchor_are_both_refused() -> None:
    assert _apply("x = 1\n", "x = 2", "x = 3") is None
    assert _apply("x = 1\nx = 1\n", "x = 1", "x = 3") is None
