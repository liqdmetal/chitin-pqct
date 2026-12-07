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
                # A dataclass field arrives as a string constant; a field named
                # "asset_id" would otherwise be invisible to this census.
                if 0 < len(node.value) < 40 and node.value.replace('_', '').isalnum():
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
        names = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.Attribute):
                names.add(node.attr)
            elif isinstance(node, ast.arg):
                names.add(node.arg)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if 0 < len(node.value) < 40 and node.value.replace('_', '').isalnum():
                    names.add(node.value)
        return names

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


if __name__ == '__main__':
    unittest.main()
