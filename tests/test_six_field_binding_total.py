"""Pins the six-field binding TOTAL, not just each field's verdict.

WHY THIS EXISTS
---------------
`docs/ROADMAP.md` P2 states "Specified and measured, 2 of 6 bound" and
`docs/SIX_FIELD_BINDING.md` §1 states the same figure as a table. Every
individual verdict in that table is already argued and pinned by
`tests/test_six_field_binding.py` -- prev_state_root is proven AND signed, txid
is never a statement operand, account_count is a role count, no asset/epoch
operand exists.

None of those pins can see the TOTAL. Each one asks "is this field's verdict
still true", so a field that stops being one of the six -- a row deleted, a row
renamed, a seventh row arriving -- changes what "2 of 6" describes without
turning a single existing guard red. The same shape as the amount-bound site
count this repo already repaired: a figure that is true today with no
instrument that could tell you when it stopped being true, and no instrument
that could tell you WHICH field moved.

This file is that instrument, and it is deliberately narrow. It does not
re-argue any verdict; it reads the §1 table and the §5/§6 section headings that
the document's own arithmetic names, and fails when the stated total and the
stated composition disagree with the rows that are actually there.

THE COMPOSITION, because "2 of 6" alone cannot distinguish advance from
regression
-----------------------------------------------------------------------------
The document separates four states, and collapses two of them under one
"NOT BOUND" label in the table. The prose under the table is what separates
them: two of the not-bound verdicts are defects to close, two are structural
facts argued in §5 and §6. So the pin holds both halves:

    total              2 BOUND of 6
    bound composition  previous state (full) + transaction ID (one-directional)
    not-bound split    2 defects (account, asset) + 2 structural (epoch, next
                       state), and the structural two are exactly the fields
                       whose own section says so

A count of 2 that moved which field is bound would pass a total-only check, so
the bound set is asserted by NAME. A "2 structural" that moved which fields are
structural would pass a count-only check, so the structural fields are tied to
the section headings the prose cites by number.

THE MUTATION BATTERY IS THE NEGATIVE CONTROL
--------------------------------------------
Nothing was repaired here, so nothing can fail against an older tree -- there
is no pre-fix commit to extract. The control is therefore a battery of
mutations applied to the document text in memory, each of which MUST be caught
by value: a wrong total, a substitution that keeps the total, a deleted row, and
a counter that reports a constant. If the guards passed on those, they would be
reading a constant rather than the document.

    python -m pytest tests/test_six_field_binding_total.py -q
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINDING_DOC = ROOT / 'docs' / 'SIX_FIELD_BINDING.md'
ROADMAP = ROOT / 'docs' / 'ROADMAP.md'

# The six fields, in the order the document states them. Asserted by name so a
# rename cannot hide behind an unchanged count.
FIELDS = (
    'previous state',
    'account',
    'asset',
    'epoch',
    'next state',
    'transaction ID',
)

# What the document states. Changing any of these without changing the document
# is the point of the file, so they live here as the expected side.
EXPECTED_BOUND = frozenset({'previous state', 'transaction ID'})
EXPECTED_FULLY_BOUND = frozenset({'previous state'})
EXPECTED_ONE_DIRECTIONAL = frozenset({'transaction ID'})
EXPECTED_NOT_BOUND = frozenset({'account', 'asset', 'epoch', 'next state'})
# §5 and §6 are the sections the prose under the table names as the structural
# two. Tied by section number, because the prose says "§5 and §6" and not
# anything about the fields themselves.
STRUCTURAL_SECTIONS = (5, 6)


def summary_table(text):
    """The §1 summary table as a list of (field, verdict) pairs.

    Parsed from the table's own rows rather than by searching for field names:
    a name that appears in prose is not a row, and the whole point is to measure
    what the table SAYS.
    """
    rows = []
    for line in text.splitlines():
        if not line.startswith('|'):
            continue
        cells = [cell.strip() for cell in line.strip().strip('|').split('|')]
        if len(cells) < 5:
            continue
        field = cells[0].replace('*', '').strip()
        if field in ('Field', '---') or set(field) <= set('- '):
            continue
        rows.append((field, cells[-1]))
    return rows


def classify(verdict):
    """Four states, from the verdict cell's own words.

    'NOT BOUND' must be tested before 'BOUND', or every not-bound row is
    counted as bound -- the substring failure this repo's own test header
    records twice.
    """
    flat = verdict.replace('*', '').strip()
    if flat.upper().startswith('NOT BOUND'):
        return 'not-bound'
    if 'one-directional' in flat:
        return 'one-directional'
    if flat.upper() == 'BOUND':
        return 'bound'
    return 'unrecognised'


def section_headings(text):
    """{section number: heading text} for '## N. Title' headings."""
    found = {}
    for line in text.splitlines():
        match = re.match(r'^##\s+(\d+)\.\s*(.+?)\s*$', line)
        if match:
            found[int(match.group(1))] = match.group(2)
    return found


def bound_fields(text):
    return frozenset(field for field, verdict in summary_table(text)
                     if classify(verdict) == 'bound')


def not_bound_fields(text):
    return frozenset(field for field, verdict in summary_table(text)
                     if classify(verdict) == 'not-bound')


def one_directional_fields(text):
    return frozenset(field for field, verdict in summary_table(text)
                     if classify(verdict) == 'one-directional')


def structural_fields(text):
    """The not-bound fields whose OWN section heading says the field is not
    bound, for the section numbers the table's prose names."""
    headings = section_headings(text)
    out = set()
    for number in STRUCTURAL_SECTIONS:
        heading = headings.get(number, '')
        name = heading.split('\u2014')[0].strip()
        if name:
            out.add(name.lower())
    return frozenset(out)


def roadmap_total(text):
    """The 'N of 6 bound' figure from ROADMAP P2, or None if absent."""
    match = re.search(r'(\d+)\s+of\s+6\s+bound', text)
    return int(match.group(1)) if match else None


class TotalIsRecheckable(unittest.TestCase):
    def setUp(self):
        self.text = BINDING_DOC.read_text(encoding='utf-8')
        self.rows = summary_table(self.text)

    def test_the_table_has_exactly_the_six_documented_fields(self):
        """Red if a row is deleted, renamed, or a seventh arrives."""
        names = tuple(field for field, _verdict in self.rows)
        self.assertEqual(
            FIELDS, names,
            'docs/SIX_FIELD_BINDING.md §1 no longer lists exactly the six '
            'fields roadmap P2 names, in the documented order. "2 of 6" '
            'describes this population: a row that left changes the '
            'denominator silently, and a row that arrived means a new field '
            'needs its own verdict, its own argument in a new section, and a '
            'rewritten total. The rows found were: ' + repr(names),
        )

    def test_exactly_two_fields_are_bound_and_they_are_the_documented_two(self):
        """The total AND the composition: a swap keeping the count must fail."""
        self.assertEqual(
            EXPECTED_BOUND, bound_fields(self.text) | one_directional_fields(self.text),
            'the set of fields with a BOUND verdict changed. A total of 2 is '
            'not the claim: which two are bound is. Transaction ID is bound '
            'ONE-DIRECTIONALLY (txid = H(payload), so it may not enter the '
            'statement without circularity) and previous state is fully bound; '
            'swapping those two roles keeps a count of 2 and changes what the '
            'scheme actually guarantees',
        )
        self.assertEqual(EXPECTED_FULLY_BOUND, bound_fields(self.text),
                         'the field with a plain BOUND verdict changed')
        self.assertEqual(EXPECTED_ONE_DIRECTIONAL,
                         one_directional_fields(self.text),
                         'the one-directionally bound field changed')

    def test_four_fields_are_not_bound(self):
        self.assertEqual(EXPECTED_NOT_BOUND, not_bound_fields(self.text),
                         'the set of NOT BOUND fields changed; "2 of 6 bound" '
                         'and "4 not bound" are the same fact stated twice and '
                         'the document states both')

    def test_no_verdict_falls_outside_the_documented_vocabulary(self):
        """Red on an unrecognised verdict cell, which would silently not count.

        A verdict worded some third way would be counted as neither bound nor
        not-bound, so the total would quietly stop summing to six while every
        set assertion above still passed on the rows it did recognise.
        """
        states = [classify(verdict) for _field, verdict in self.rows]
        self.assertNotIn('unrecognised', states,
                         'a §1 verdict cell no longer uses one of the four '
                         'documented states, so the totals above are computed '
                         'from a smaller population than the table shows: '
                         + repr(self.rows))

    def test_the_prose_arithmetic_names_the_structural_two(self):
        """The two structural not-bound fields are §5's and §6's, by number.

        The prose claims two defects and two structural facts "argued as such
        in §5 and §6". If a structural argument moved to another section, the
        sentence is describing sections that no longer make that argument.
        """
        structural = structural_fields(self.text)
        self.assertTrue(structural, 'no section headings parsed at all, so this '
                                    'pin would be vacuous')
        self.assertTrue(
            structural <= EXPECTED_NOT_BOUND,
            'a section the prose cites as a structural not-bound argument now '
            'heads a field that is not in the not-bound set: '
            + repr(sorted(structural)),
        )
        self.assertEqual(
            2, len(structural),
            'the prose states exactly two of the four not-bound verdicts are '
            'structural facts; the cited sections name '
            + repr(sorted(structural)),
        )

    def test_roadmap_and_the_document_state_the_same_total(self):
        """One number in two documents is one number or it is drift."""
        stated = roadmap_total(ROADMAP.read_text(encoding='utf-8'))
        self.assertIsNotNone(
            stated, 'docs/ROADMAP.md P2 no longer states an "N of 6 bound" '
                    'figure, so this pin cannot compare it to the table')
        measured = len(bound_fields(self.text)) + len(one_directional_fields(
            self.text))
        self.assertEqual(
            measured, stated,
            'docs/ROADMAP.md states ' + str(stated) + ' of 6 bound while '
            'docs/SIX_FIELD_BINDING.md §1 lists ' + str(measured) + '. The '
            'roadmap figure is the one a reader trusts and the table is the '
            'one that can be re-checked; they must be the same number',
        )


class MutationBattery(unittest.TestCase):
    """The negative control: nothing was repaired, so nothing can fail against
    an older tree. Each mutation MUST be caught by value."""

    def setUp(self):
        self.text = BINDING_DOC.read_text(encoding='utf-8')

    def _swap_verdicts(self, a, b):
        """Swap two rows' verdict cells without changing the total."""
        lines = self.text.splitlines()
        out = []
        verdict_of = {}
        for line in lines:
            if line.startswith('|'):
                cells = [c.strip() for c in line.strip().strip('|').split('|')]
                if len(cells) >= 5:
                    verdict_of[cells[0].replace('*', '').strip()] = cells[-1]
        for line in lines:
            if line.startswith('|'):
                cells = [c.strip() for c in line.strip().strip('|').split('|')]
                if len(cells) >= 5:
                    field = cells[0].replace('*', '').strip()
                    if field == a:
                        cells[-1] = verdict_of[b]
                    elif field == b:
                        cells[-1] = verdict_of[a]
                    line = '| ' + ' | '.join(cells) + ' |'
            out.append(line)
        return '\n'.join(out) + '\n'

    def test_m1_a_wrong_total_is_caught(self):
        """Drop one bound verdict: total falls to 1."""
        mutated = self.text.replace(
            '| previous state | yes (`prev_state_root`) | **YES** | YES | **BOUND** |',
            '| previous state | yes (`prev_state_root`) | **YES** | YES | '
            '**NOT BOUND** |')
        self.assertNotEqual(self.text, mutated, 'mutation did not apply')
        self.assertEqual(frozenset(), bound_fields(mutated),
                         'the battery could not drive the total off 2, so it '
                         'bounds nothing')

    def test_m2_a_substitution_that_keeps_the_total_is_caught(self):
        """Swap which field is fully bound: total stays 2, composition changes.

        This is the mutation a total-only instrument cannot see.
        """
        mutated = self._swap_verdicts('previous state', 'account')
        self.assertEqual(
            len(bound_fields(mutated)) + len(one_directional_fields(mutated)),
            2, 'the mutation changed the total, so it does not test the '
               'composition')
        self.assertNotEqual(
            EXPECTED_BOUND, bound_fields(mutated) | one_directional_fields(mutated),
            'a substitution under an unchanged total was not distinguishable '
            'from the real document, so the composition pin is decorative',
        )

    def test_m3_a_deleted_row_is_caught(self):
        """The denominator dropping from 6 to 5."""
        lines = [line for line in self.text.splitlines()
                 if not line.startswith('| asset |')]
        mutated = '\n'.join(lines) + '\n'
        names = tuple(field for field, _v in summary_table(mutated))
        self.assertEqual(5, len(names), 'the row deletion did not apply')
        self.assertNotEqual(FIELDS, names,
                            'a deleted row was invisible to the population pin')

    def test_m4_a_constant_counter_is_caught(self):
        """An instrument that returns 2 regardless of the document."""
        empty = '# nothing here\n\nNo table at all.\n'
        self.assertEqual(0, len(bound_fields(empty)))
        self.assertNotEqual(2, len(bound_fields(empty)),
                            'an empty document still reported 2 bound fields, '
                            'which means the count is a constant and not a '
                            'reading of the table')

    def test_control_the_real_document_reads_as_documented(self):
        """Green on the real document, so the mutations above mean something."""
        self.assertEqual(6, len(summary_table(self.text)))
        self.assertEqual(EXPECTED_BOUND,
                         bound_fields(self.text) | one_directional_fields(self.text))
        self.assertEqual(EXPECTED_NOT_BOUND, not_bound_fields(self.text))


if __name__ == '__main__':
    unittest.main()
