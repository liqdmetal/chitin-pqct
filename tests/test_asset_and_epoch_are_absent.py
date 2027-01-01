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

RE-MEASURED AGAIN 2026-12-04 at ``7faca6c`` after the carriers were widened to
import-bound names (see ``_visible_tree``)::

    files parsed under pqct/               72
    parse failures                          0
    distinct identifiers + short constants  2446   (was 2372)
    asset/epoch identifiers                 0
    positive controls found                 all five, still present

The 74 newly visible names are module paths, import aliases, ``global`` /
``nonlocal`` targets and ``except ... as`` / ``match ... as`` captures. Ten of
the sixteen carriers measured were invisible to the rule before this, including
``import asset``, ``from pkg import asset`` and ``import x as asset``, each of
which binds the word into the module namespace exactly as an assignment does.
A module path is split on its dots, so ``pqct.asset.verify`` and
``pqct.verify.asset`` are both seen.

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
import importlib.util
import pathlib
import unittest

from tests import prefix_snapshots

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


def _visible_tree(tree) -> set:
    """The names one parsed tree contributes. THE census rule, for both callers.

    Single source of truth on purpose. Before this, ``_identifiers`` and
    ``_visible`` carried SEPARATE collection loops, and they did not agree:
    the control class drove ``_visible`` while the guard read ``_identifiers``,
    so every control graded a detector the census never used. MEASURED
    2026-12-04 at ``7faca6c``: ``_visible('def asset(): pass')`` returned
    nothing while ``_identifiers`` collected the name from ``FunctionDef`` --
    the controls would have passed on a fabricated module containing
    ``def asset()``, which is the "a test that NAMES a property it does not
    check" class one level down: the control named the census's reach and
    measured a weaker instrument's.

    CARRIERS. The earlier reach hole was string constants, fixed at ``5a72b1e``
    for domain labels. Import-bound names were the next hole and were not
    covered by that fix. MEASURED 2026-12-04 over sixteen hand-written
    carriers, ten invisible to the pre-fix rule:  ``import asset``,
    ``import pkg.asset as a``, ``import x as asset``, ``from pkg import
    asset``, ``from pkg.asset import f``, ``from pkg import x as asset``,
    ``except E as asset``, ``global asset``, ``nonlocal asset``, and a
    ``match`` capture. Every one binds the word into the module namespace
    exactly as an assignment does, so the doc's sentence -- *the word occurs
    in zero modules* -- is false the moment any of them lands.

    A module path is split, because the word can sit in either segment:
    ``pqct.asset.verify`` and ``pqct.verify.asset`` are the same offence to a
    reader and different strings to a parser. ``asname`` is collected too: an
    alias is the name the code then uses, so ``import x as asset`` puts `asset`
    in the namespace even though the imported module never mentions it.

    Prose stays excluded for the same reason it always was: this claim is about
    modules, not about comments or docstrings.
    """
    names = set()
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
        # --- names bound by import and by statement, invisible before this ---
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    names.add(alias.asname)
                for segment in alias.name.split('.'):
                    names.add(segment)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                for segment in node.module.split('.'):
                    names.add(segment)
            for alias in node.names:
                if alias.asname:
                    names.add(alias.asname)
                for segment in alias.name.split('.'):
                    names.add(segment)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            names.update(node.names)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            names.add(node.name)
    return names


def _visible(source: str) -> set:
    """The names one parsed source contributes. Shared with the controls."""
    return _visible_tree(ast.parse(source))


def _identifiers():
    """Every identifier-shaped string in the package, plus the file count.

    Delegates to ``_visible_tree`` rather than carrying its own loop, so the
    guards below and the controls in ``DetectorControlTests`` judge the SAME
    rule. A second copy of the collection logic is how the two came apart.
    """
    names = set()
    files = sorted(PKG.rglob('*.py'))
    parse_failures = []
    for path in files:
        try:
            tree = ast.parse(path.read_text(encoding='utf-8', errors='replace'))
        except SyntaxError as exc:      # pragma: no cover - pin, not logic
            parse_failures.append((str(path), str(exc)))
            continue
        names |= _visible_tree(tree)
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


class ImportCarrierControlTests(unittest.TestCase):
    """The next reach hole: names bound by import, global, except and match.

    MEASURED 2026-12-04 at ``7faca6c`` over sixteen hand-written carriers, ten
    invisible to the rule that shipped then::

        import asset                    invisible
        import pkg.asset as a           invisible
        import x as asset               invisible
        from pkg import asset           invisible
        from pkg.asset import f         invisible
        from pkg import x as asset      invisible
        except ValueError as asset      invisible
        global asset                    invisible
        nonlocal asset                  invisible
        match x: case asset:            invisible
        def asset(): ...                invisible to _visible, seen by _identifiers
        class Asset: ...                same divergence
        f(asset=1)                      same divergence

    Every one binds the word into the module namespace, which is what the doc's
    sentence -- *the word occurs in zero modules* -- is about. The census
    printed a confident zero for all of them, so the doc's claim was right
    about the tree and not yet supported about the carriers.

    Each arm drives ``_visible``, which now delegates to the same
    ``_visible_tree`` the guard reads, so a green arm here is a statement about
    the census and not about a parallel instrument.
    """

    CARRIERS = (
        ('import', 'import asset\n'),
        ('import dotted', 'import pkg.asset as a\n'),
        ('import alias', 'import x as asset\n'),
        ('from-import', 'from pkg import asset\n'),
        ('from-dotted', 'from pkg.asset import f\n'),
        ('from-alias', 'from pkg import x as asset\n'),
        ('except-as',
         'try:\n    pass\nexcept ValueError as asset:\n    pass\n'),
        ('global', 'def f():\n    global asset\n'),
        ('nonlocal', 'def f():\n    def g():\n        nonlocal asset\n'),
        ('match-as', 'match x:\n    case asset:\n        pass\n'),
    )

    def test_control_every_import_bound_carrier_is_detected(self):
        """One subTest per carrier, so a failure names the shape that broke."""
        for label, source in self.CARRIERS:
            with self.subTest(carrier=label):
                seen = _visible(source)
                self.assertTrue(
                    [n for n in seen if 'asset' in str(n).lower()],
                    'the census cannot see `%s`, which binds `asset` into the '
                    'module namespace: %r' % (label, source))

    def test_control_a_dotted_module_path_is_split(self):
        """The word can sit in either segment of a path, so both are read."""
        for source in ('import pqct.asset.verify\n',
                       'import pqct.verify.asset\n'):
            with self.subTest(source=source):
                self.assertIn('asset', _visible(source))

    def test_the_control_detector_is_the_census_detector(self):
        """THE DIVERGENCE GUARD.

        ``_visible`` and ``_identifiers`` were two separate collection loops.
        MEASURED at 7faca6c: ``_visible('def asset(): pass')`` returned
        nothing while ``_identifiers`` collected the name from FunctionDef, so
        every arm in ``DetectorControlTests`` graded an instrument the guard
        never used -- a control that names the census's reach and measures a
        weaker detector's.
        """
        for source in ('def asset():\n    pass\n',
                       'class Asset:\n    pass\n',
                       'f(asset=1)\n'):
            with self.subTest(source=source):
                self.assertIn(
                    'asset', {str(n).lower() for n in _visible(source)},
                    'the control detector is weaker than the census detector '
                    'for %r' % (source,))
        self.assertEqual(_visible('import asset\n'),
                         _visible_tree(ast.parse('import asset\n')),
                         'the controls no longer run the census rule itself')

    def test_control_prose_naming_an_import_is_still_excluded(self):
        """COUNTER. Widening must not start reading sentences.

        The claim is about modules. A docstring naming an import is prose, and
        collecting it would make the doc's sentence false for a reason that
        does not matter -- the failure mode of widening until it sees
        everything.
        """
        seen = _visible(
            'def f():\n'
            '    """Do not import asset; see the epoch notes."""\n'
            '    return 1\n')
        self.assertFalse([n for n in seen if 'asset' in str(n).lower()])


# ---------------------------------------------------------------------------
# NEGATIVE CONTROL: the pre-fix rule, measured on the same carriers.
# ---------------------------------------------------------------------------
#: The last commit before the carriers were widened. Pinned by sha, never read
#: as ``HEAD``: committing this change moves HEAD onto the fixed tree, which
#: would leave these controls nothing to fail on and turn them red for the
#: wrong reason. Its blob is carried as a frozen snapshot under
#: tests/fixtures/prefix/ because no ref reaches the commit.
PREFIX_SHA = '7faca6c6c3f864d553e22885705d9c0923e282fd'


def _prefix_module():
    """Load the census from the PRE-FIX sha into its own directory.

    Outside the repo so ``sys.path`` cannot resolve back to the fixed file.
    The pre-fix source is a frozen snapshot of the pinned commit's blob,
    hash-checked by tests/prefix_snapshots.py (the commit is reachable from no
    ref, so ``git show`` fails in a fresh clone). The pinned source is verified
    to BE pre-fix before use: if a rewrite or a bad sha moved it onto the fixed
    side, every arm below would go red claiming the hole is present, which is
    the one failure this pin exists to keep loud.
    """
    import pathlib
    import shutil
    import tempfile

    src = prefix_snapshots.read_text(
        PREFIX_SHA, 'tests/test_asset_and_epoch_are_absent.py')
    assert '_visible_tree' not in src, (
        'PREFIX_SHA %s already carries the widened carriers, so it is not the '
        'pre-fix tree' % PREFIX_SHA[:12])
    directory = pathlib.Path(tempfile.mkdtemp(prefix='chitin-census-prefix-'))
    try:
        target = directory / 'test_asset_and_epoch_are_absent.py'
        target.write_text(src, encoding='utf-8', newline='')
        spec = importlib.util.spec_from_file_location(
            'census_prefix', target)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        # The module lives on in memory; the file is only read by exec_module.
        shutil.rmtree(directory, ignore_errors=True)
    return mod


class PrefixTreeControlTests(unittest.TestCase):
    """Every arm here FAILS on the pre-fix tree by VALUE, not by absence."""

    @classmethod
    def setUpClass(cls):
        cls.pre = _prefix_module()

    def test_the_prefix_tree_cannot_see_an_import_bound_name(self):
        """THE GUARD on the reach hole: ``import asset`` was invisible."""
        pre_hits = [n for n in self.pre._visible('import asset\n')
                    if 'asset' in str(n).lower()]
        self.assertEqual(
            [], pre_hits,
            'the pre-fix tree already saw an import-bound name, so this '
            'control bounds nothing')
        post_hits = [n for n in _visible('import asset\n')
                     if 'asset' in str(n).lower()]
        self.assertEqual(['asset'], post_hits,
                         'the fixed tree did not pick up `import asset`: %r'
                         % (post_hits,))

    def test_the_prefix_tree_control_detector_disagrees_with_its_census(self):
        """The divergence, restated on the tree that had it.

        Both trees collect ``def asset()`` in ``_identifiers``; the question is
        whether the CONTROL detector does. Pre-fix it does not, so the controls
        that shipped were grading the wrong instrument.
        """
        pre_hits = [n for n in self.pre._visible('def asset():\n    pass\n')
                    if 'asset' in str(n).lower()]
        self.assertEqual([], pre_hits,
                         'the pre-fix control detector already saw a '
                         'function name')
        post_hits = [n for n in _visible('def asset():\n    pass\n')
                     if 'asset' in str(n).lower()]
        self.assertEqual(['asset'], post_hits)

    def test_the_prefix_tree_still_reads_the_word_in_a_field_name(self):
        """COUNTER: this arm must pass on BOTH trees.

        The pre-fix rule was not blind to everything -- a plain field name was
        visible, which is why the earlier hole was about labels and carriers
        rather than about constants as a whole. If this went red pre-fix, the
        control above would be measuring a scanner walking nothing.
        """
        self.assertIn('asset_id', self.pre._visible('FIELDS = "asset_id"\n'))
        self.assertIn('asset_id', _visible('FIELDS = "asset_id"\n'))


if __name__ == '__main__':
    unittest.main()
