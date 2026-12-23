"""The doc's negative claim about asset and epoch, executed instead of trusted.

``docs/SIX_FIELD_BINDING.md`` §4 states *"The word `asset` occurs in **zero**
modules under `pqct/`"* and §5 makes the same claim for `epoch`. Both sentences
carry a real consequence: they are the reason the item is recorded as NOT BOUND,
and the reason no asset identifier may be assumed to exist anywhere.

A count of zero is exactly the shape this tree has already learned to distrust.
A grep that reads the wrong tree, a scope that silently included no files, or a
parser that cannot see identifiers all produce the same reassuring zero. So the
census is pinned here with a positive control that must find real words in the
same scope, and a guard that FAILS the day either word appears.

MEASURED 2026-11-29 at ``47ab00c``::

    files parsed under pqct/               72
    parse failures                          0
    distinct identifiers + short constants  2318
    asset/epoch identifiers                 0
    positive controls found                 expiry_height, note_commitment,
                                            note_id, prev_state_root, profile_id
    textual grep: asset 0, epoch 0, across 17,507 lines

RE-MEASURED 2026-12-04 at ``5a72b1e`` after the collection rule was widened
(see ``_record_constant``)::

    files parsed under pqct/               72
    parse failures                          0
    distinct identifiers + short constants  2372   (was 2318)
    asset/epoch identifiers                 0
    positive controls found                 all five, still present

The 54 newly visible names are domain labels. The original rule kept a
string constant only when it was alnum-plus-underscore, so
``pqct.commit.asset`` -- the likeliest shape of the violation, since a
commitment domain label is exactly what would separate one asset from
another -- was DROPPED while the census printed a confident zero. Measured
on seven word-carrying shapes: FIVE were dropped, including every
separator-bearing label. That made the zero a reach hole rather than a live
leak -- nothing in the tree uses such a label today, so the count was right
for the wrong reason. Prose stays excluded by both rules, because the doc's
sentence is about modules.

and the positive-control words appear 317 / 57 / 11 / 31 times at the same
instant, so the census was reading the tree rather than reading nothing.

WHY THE AST AND NOT A GREP
--------------------------
The doc's sentence is about *modules*, not about prose. A grep would also match
a comment or a docstring, which would make the claim false for a reason that
does not matter, and it would miss nothing that matters: every way an asset could
actually enter this tree is an identifier -- a name, an attribute, an argument, a
keyword, a dataclass field name (which arrives as a string constant). The census
reads all of those.

SCOPE GUARD
-----------
``test_the_census_actually_reads_the_package`` pins the file count and forbids a
parse failure. Without it, a refactor that moved ``pqct/`` would make the census
walk an empty tree and report the same zero the doc quotes -- a vacuous pass on
both sides. The threshold is a floor, not an equality: adding modules is normal
and must not turn the guard red for the wrong reason.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG = ROOT / 'pqct'

#: Words that must be visible to the census, or the census is reading nothing.
POSITIVE_CONTROLS = ('note_commitment', 'note_id', 'prev_state_root',
                     'profile_id', 'expiry_height')

#: The claim: neither of these appears anywhere in the package today.
FORBIDDEN = ('asset', 'epoch')

#: What a string constant must look like to enter the census.
FIELD_NAME_MAX = 40
LABEL_MAX = 64
LABEL_SEPARATORS = '.:/-'


def _record_constant(value: str) -> bool:
    """Should this string constant enter the census?

    Two shapes matter and they need different rules.

      * A FIELD NAME. A dataclass field arrives as a string constant, so a
        field named ``asset_id`` would otherwise be invisible. These are
        alphanumeric plus underscores, and short.
      * A DOMAIN LABEL. The string that separates one commitment domain from
        another is where an asset identifier would ACTUALLY land, because that
        is what makes two assets share or not share a commitment. These carry
        separators (``pqct.commit.asset``) and were dropped outright by the
        first rule alone.

    MEASURED 2026-12-04 at ``5a72b1e``, seven shapes carrying the forbidden
    word through the original alnum-only filter::

        'asset'                  kept
        'asset_id'               kept
        'pqct.commit.asset'      DROPPED
        'pqct:asset:v1'          DROPPED
        'pqct/commit/asset'      DROPPED
        'pqct commit asset'      DROPPED  (prose -- still correctly excluded)
        'PQCT.COMMIT.ASSET'      DROPPED

    so five of seven were invisible, and the likeliest real arrival was among
    them. The tree carries zero such constants today, which is why this was a
    reach hole rather than a live leak: the census said "0" either way.

    Prose is excluded from BOTH rules, deliberately. A sentence has whitespace,
    and ``docs/SIX_FIELD_BINDING.md`` already states that a grep matching prose
    would make the claim false for a reason that does not matter.
    """
    if not value:
        return False
    if any(character.isspace() for character in value):
        return False
    if 0 < len(value) < FIELD_NAME_MAX and value.replace('_', '').isalnum():
        return True
    return len(value) < LABEL_MAX and any(c in value for c in LABEL_SEPARATORS)


def _visible(source: str) -> set:
    """The names one parsed source contributes. Shared with the controls."""
    names = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _record_constant(node.value):
                names.add(node.value)
    return names


def _identifiers():
    """Every identifier-shaped string in the package, plus the file count."""
    names = set()
    files = sorted(PKG.rglob('*.py'))
    parse_failures = []
    for path in files:
        try:
            tree = ast.parse(path.read_text(encoding='utf-8', errors='replace'))
        except SyntaxError as exc:      # pragma: no cover - pin, not logic
            parse_failures.append((str(path), str(exc)))
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.Attribute):
                names.add(node.attr)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.add(node.name)
            elif isinstance(node, ast.ClassDef):
                names.add(node.name)
            elif isinstance(node, ast.arg):
                names.add(node.arg)
            elif isinstance(node, ast.keyword) and node.arg:
                names.add(node.arg)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if _record_constant(node.value):
                    names.add(node.value)
    return names, files, parse_failures


class CensusScopeTests(unittest.TestCase):
    """These bound the instrument itself and pass on any tree."""

    def test_the_census_actually_reads_the_package(self):
        _, files, parse_failures = _identifiers()
        self.assertEqual([], parse_failures,
                         'the census could not parse the package, so its zero '
                         'count means nothing: %r' % (parse_failures,))
        self.assertGreaterEqual(
            len(files), 60,
            'the census walked only %d module(s) under pqct/: a scope this '
            'small would report the doc\'s zero without reading the tree the '
            'doc is about' % len(files))

    def test_the_census_sees_words_that_are_definitely_there(self):
        names, _, _ = _identifiers()
        for word in POSITIVE_CONTROLS:
            self.assertIn(
                word, names,
                'the census cannot see `%s`, which exists in this package, so '
                'it could not have seen an asset or an epoch either' % word)


class AssetAndEpochAreAbsentTests(unittest.TestCase):
    """A guard that goes red the day §4 or §5 closes -- which is the guard."""

    def test_no_asset_identifier_exists_in_any_module(self):
        names, _, _ = _identifiers()
        found = sorted(n for n in names if 'asset' in n.lower())
        self.assertEqual(
            [], found,
            'the package now reads %r. docs/SIX_FIELD_BINDING.md §4 records '
            'asset as NOT BOUND: rewrite that section to state the binding and '
            'its commitment-domain separation rather than deleting this '
            'assertion' % (found,))

    def test_no_epoch_identifier_exists_in_any_module(self):
        names, _, _ = _identifiers()
        found = sorted(n for n in names if 'epoch' in n.lower())
        self.assertEqual(
            [], found,
            'the package now reads %r. docs/SIX_FIELD_BINDING.md §5 records '
            'epoch as NOT BOUND and structural: state the decision that put it '
            'in the statement before deleting this assertion' % (found,))


class DetectorControlTests(unittest.TestCase):
    """A fabricated module must be DETECTED, or the guards above are vacuous."""

    def _visible(self, source):
        return _visible(source)

    def test_control_an_asset_attribute_is_detected(self):
        seen = self._visible('def f(self):\n    h.update(self.asset)\n')
        self.assertTrue([n for n in seen if 'asset' in n.lower()],
                        'the detector cannot see an asset attribute, so '
                        'test_no_asset_identifier_exists_in_any_module could '
                        'never fire on the day the gap closes')

    def test_control_an_asset_field_name_is_detected(self):
        """A dataclass field is a string constant; it must still be seen."""
        seen = self._visible(
            'from dataclasses import dataclass\n'
            '@dataclass\n'
            'class S:\n'
            '    asset_id: bytes\n')
        self.assertTrue([n for n in seen if 'asset' in n.lower()],
                        'the detector is blind to dataclass field names, which '
                        'is how a statement field would actually arrive')

    def test_control_an_epoch_parameter_is_detected(self):
        seen = self._visible('def f(epoch):\n    return epoch\n')
        self.assertTrue([n for n in seen if 'epoch' in n.lower()],
                        'the detector cannot see an epoch parameter')

    def test_control_a_dotted_commitment_domain_is_detected(self):
        """The likeliest real arrival: an asset inside a domain label.

        A commitment domain is a string constant. The original alnum-only rule
        dropped every domain label, so this shape was invisible; measured at
        5a72b1e, five of seven word-carrying shapes were dropped, this among
        them.
        """
        seen = self._visible('DOMAIN = "pqct.commit.asset"\n')
        self.assertTrue([n for n in seen if 'asset' in n.lower()],
                        'a dotted commitment domain label carrying `asset` was '
                        'not seen, so the package-wide zero could not detect '
                        'an asset entering by the one route a domain label is '
                        'for')

    def test_control_colon_and_slash_domains_are_detected(self):
        for label in ('pqct:asset:v1', 'pqct/commit/asset', 'PQCT.COMMIT.ASSET'):
            seen = self._visible('LABEL = %r\n' % (label,))
            self.assertTrue([n for n in seen if 'asset' in n.lower()],
                            'the detector is blind to the domain label %r' % (label,))

    def test_control_prose_is_still_excluded(self):
        """COUNTER. A sentence is not a module identifier, by design.

        docs/SIX_FIELD_BINDING.md already states that a grep matching prose
        would make the claim false for a reason that does not matter. This arm
        keeps the widened rule from swallowing whole docstrings -- the failure
        mode of 'widen it until it sees everything'.
        """
        seen = self._visible(
            'def f():\n'
            '    """This paragraph mentions an asset and an epoch in prose."""\n'
            '    return 1\n')
        self.assertFalse([n for n in seen if 'asset' in n.lower()],
                         'a docstring sentence was collected as an identifier; '
                         'the claim is about modules, not prose')

    def test_control_a_plain_field_name_still_works(self):
        """COUNTER. Widening must not lose the original field-name arm."""
        seen = self._visible('FIELDS = "asset_id"\n')
        self.assertTrue([n for n in seen if 'asset' in n.lower()],
                        'the widened rule dropped the field-name shape it '
                        'already handled')


if __name__ == '__main__':
    unittest.main()
