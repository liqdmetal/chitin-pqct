"""The ROADMAP's bench size figures re-derive from the tool; nothing read them.

MEASURED 2026-12-17 at 13bd182 on C:/REPOS/chitin-pqct, docs/ROADMAP.md
blob 600f178c. The "Measure proof size, proving time, verification time, RAM,
and bandwidth" bullet publishes, for the profile repeats=3 vectors=2
bit_width=4:

    `toy-ntt-32` proof 1,306 B / wire 39,725 B (statement 15 + public keys
    32,836 + commitments 5,568 + proof 1,306) ... `toy-ntt-64` proof 2,854 B
    / wire 227,195 B (statement 15 + public keys 196,678 + commitments 27,648
    + proof 2,854)
    Proof size is 3.3% of the message at n=32 and 1.3% at n=64 ... public keys
    are 83% and 87% ... understate the exchange by 30x and 80x
    32,836 B counted once vs 65,672 B counted per-argument

and NO test read any of it: `git grep -l 39,725` returns docs/ROADMAP.md alone,
0 files under tests/ carry 39,725, 39_725, 227,195 or 1,306, and the sibling
pin tests/test_bench_ram_and_wire_bytes.py asserts the tool's shape (parts sum,
aliasing counted once) but never the numbers the roadmap quotes. Edit the
roadmap figure, or change an encoder so the wire size moves, and the doc keeps
its old number with every gate green.

WHAT IS PINNED HERE

  THE DERIVATION, not the literals. The bench tool's real main() is driven at
  the roadmap's own profile (--vectors 2 --bit-width 4 --repeats 1; repeats
  affect timing and RAM, never the byte sizes) and its JSON is compared to
  what the roadmap prints: proof bytes, wire bytes, each of the four parts,
  the two proof shares (3.3%, 1.3%), the two public-key shares (83%, 87%), the
  two understatement factors (30x, 80x) and the aliased per-argument figure
  (65,672 = 2 x 32,836).

  THE NEGATIVE CONTROLS, by value: a roadmap whose proof figure is moved
  (1,306 -> 1,500) fails the same predicate; a roadmap whose part list is
  consistent with itself but not with the tool fails; and the pure percentage
  arithmetic is re-derived from the same numbers rather than compared as text.

    python -m pytest tests/test_the_roadmap_bench_size_figures_are_the_tools.py -q
"""

import contextlib
import importlib.util
import io
import json
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, 'tools', 'bench_protocol1.py')
ROADMAP = os.path.join(ROOT, 'docs', 'ROADMAP.md')

#: The roadmap's stated profile. repeats=1: byte sizes do not depend on it.
FAST = ('--vectors', '2', '--bit-width', '4', '--repeats', '1')


def _flat(text):
    return re.sub(r'\s+', ' ', text)


def _roadmap_flat():
    with io.open(ROADMAP, encoding='utf-8', newline='') as f:
        return _flat(f.read())


CAND_RE = re.compile(
    r'`(toy-ntt-\d+)` proof ([\d,]+) B / wire ([\d,]+) B \(([^)]*)\)')
PART_RE = re.compile(r'(statement|public keys|commitments|proof) ([\d,]+)')
PCT_RE = re.compile(
    r'Proof size is ([\d.]+)% of the message at n=(\d+) and ([\d.]+)% at n=(\d+)')
PKS_RE = re.compile(r'public keys are (\d+)% and (\d+)%')
X_RE = re.compile(r'understate the exchange by (\d+)x and (\d+)x')
ALIAS_RE = re.compile(
    r'([\d,]+) B counted once vs ([\d,]+) B counted per-argument')


def _num(s):
    return int(s.replace(',', ''))


def _quoted_sizes(text):
    """candidate -> {proof, wire, statement, public_key, commitment, proof_part}."""
    out = {}
    for m in CAND_RE.finditer(text):
        name = m.group(1)
        parts = {'statement': None, 'public_key': None,
                 'commitment': None, 'proof_part': None}
        for pm in PART_RE.finditer(m.group(4)):
            key = {'statement': 'statement', 'public keys': 'public_key',
                   'commitments': 'commitment', 'proof': 'proof_part'}[pm.group(1)]
            parts[key] = _num(pm.group(2))
        out[name] = {
            'proof': _num(m.group(2)),
            'wire': _num(m.group(3)),
            **parts,
        }
    return out


def _tool_sizes():
    """Drive the shipping tool's real main() at the roadmap profile."""
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    spec = importlib.util.spec_from_file_location('bench_protocol1_roadmap', TOOL)
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get('bench_protocol1_roadmap')
    sys.modules['bench_protocol1_roadmap'] = module
    try:
        spec.loader.exec_module(module)
        out = io.StringIO()
        saved = sys.argv
        sys.argv = ['bench_protocol1.py'] + list(FAST)
        try:
            with contextlib.redirect_stdout(out):
                module.main()
        finally:
            sys.argv = saved
    finally:
        if previous is None:
            sys.modules.pop('bench_protocol1_roadmap', None)
        else:
            sys.modules['bench_protocol1_roadmap'] = previous
    data = json.loads(out.getvalue())
    results = data.get('results', data) if isinstance(data, dict) else data
    sizes = {}
    for entry in results:
        by = entry.get('wire_bytes_by_part') or {}
        sizes[entry['candidate']] = {
            'proof': entry['proof_bytes'],
            'wire': entry['wire_bytes'],
            'statement': by.get('statement_bytes'),
            'public_key': by.get('public_key_bytes'),
            'commitment': by.get('commitment_bytes'),
            'proof_part': by.get('proof_bytes'),
        }
    return sizes


def _mismatches(quoted, derived):
    """(candidate, key, quoted, derived) for every disagreeing figure."""
    bad = []
    for name, q in quoted.items():
        d = derived.get(name)
        if d is None:
            bad.append((name, 'absent-from-tool', q['proof'], None))
            continue
        for key in ('proof', 'wire', 'statement', 'public_key',
                    'commitment', 'proof_part'):
            if q[key] != d[key]:
                bad.append((name, key, q[key], d[key]))
    return bad


def _pct_mismatches(text, quoted):
    """Every share the roadmap prints, recomputed from its own sizes."""
    bad = []
    m = PCT_RE.search(text)
    if not m:
        bad.append('proof-share: sentence not found')
    else:
        for pct, n in ((m.group(1), m.group(2)), (m.group(3), m.group(4))):
            name = 'toy-ntt-' + n
            s = quoted.get(name)
            if s is None:
                bad.append('proof-share: no sizes for ' + name)
                continue
            got = round(100.0 * s['proof'] / s['wire'], 1)
            if abs(got - float(pct)) > 0.05:
                bad.append('proof-share %s: doc %s%% vs derived %.2f%%'
                           % (name, pct, got))
    m = PKS_RE.search(text)
    if not m:
        bad.append('public-key-share: sentence not found')
    else:
        for pct, n in ((m.group(1), '32'), (m.group(2), '64')):
            s = quoted.get('toy-ntt-' + n)
            if s is None:
                bad.append('public-key-share: no sizes for n=' + n)
                continue
            got = round(100.0 * s['public_key'] / s['wire'])
            if abs(got - int(pct)) > 1:
                bad.append('public-key-share n=%s: doc %s%% vs derived %d%%'
                           % (n, pct, got))
    m = X_RE.search(text)
    if not m:
        bad.append('understatement-factor: sentence not found')
    else:
        for fac, n in ((m.group(1), '32'), (m.group(2), '64')):
            s = quoted.get('toy-ntt-' + n)
            if s is None:
                bad.append('understatement-factor: no sizes for n=' + n)
                continue
            got = round(s['wire'] / s['proof'])
            if got != int(fac):
                bad.append('understatement-factor n=%s: doc %sx vs derived %dx'
                           % (n, fac, got))
    m = ALIAS_RE.search(text)
    if not m:
        bad.append('alias-figure: sentence not found')
    else:
        once, per_call = _num(m.group(1)), _num(m.group(2))
        d = quoted.get('toy-ntt-32')
        if d is None:
            bad.append('alias-figure: no sizes for toy-ntt-32')
        else:
            if once != d['public_key']:
                bad.append('alias-figure: once %d vs public_key %d'
                           % (once, d['public_key']))
            if per_call != 2 * d['public_key']:
                bad.append('alias-figure: per-call %d vs 2x public_key %d'
                           % (per_call, 2 * d['public_key']))
    return bad


class RoadmapBenchFiguresTest(unittest.TestCase):
    """The roadmap's published bench sizes must be the tool's own numbers."""

    @classmethod
    def setUpClass(cls):
        cls.text = _roadmap_flat()
        cls.quoted = _quoted_sizes(cls.text)
        cls.derived = _tool_sizes()

    def test_the_roadmap_states_both_candidates(self):
        self.assertEqual(sorted(self.quoted), ['toy-ntt-32', 'toy-ntt-64'])

    def test_every_size_and_part_in_the_roadmap_is_the_tools(self):
        self.assertEqual(_mismatches(self.quoted, self.derived), [])

    def test_the_four_parts_sum_to_the_wire_figure(self):
        for name, s in self.quoted.items():
            with self.subTest(candidate=name):
                self.assertEqual(
                    s['statement'] + s['public_key'] + s['commitment']
                    + s['proof_part'], s['wire'])

    def test_every_share_and_factor_is_derived_from_the_numbers(self):
        self.assertEqual(_pct_mismatches(self.text, self.quoted), [])

    def test_control_a_moved_proof_figure_is_caught(self):
        """By value: change the roadmap's proof size and the predicate reddens."""
        broken = self.text.replace(
            'toy-ntt-32` proof 1,306 B / wire 39,725 B',
            'toy-ntt-32` proof 1,500 B / wire 39,725 B', 1)
        self.assertNotEqual(broken, self.text)
        bad = _mismatches(_quoted_sizes(broken), self.derived)
        self.assertTrue(
            any(name == 'toy-ntt-32' and key == 'proof'
                for name, key, _, _ in bad), bad)

    def test_control_a_self_consistent_but_wrong_part_list_is_caught(self):
        """A roadmap that adds up but disagrees with the tool still fails."""
        broken = self.text.replace(
            'public keys 32,836 + commitments 5,568 + proof 1,306',
            'public keys 32,000 + commitments 6,404 + proof 1,306', 1)
        self.assertNotEqual(broken, self.text)
        bad = _mismatches(_quoted_sizes(broken), self.derived)
        self.assertTrue(bad, 'a wrong part list must not pass')

    def test_control_a_moved_share_is_caught(self):
        broken = self.text.replace('Proof size is 3.3% of the message',
                                   'Proof size is 4.5% of the message', 1)
        self.assertNotEqual(broken, self.text)
        bad = _pct_mismatches(broken, self.quoted)
        self.assertTrue(bad, 'a wrong percentage must not pass')


if __name__ == '__main__':
    unittest.main()
