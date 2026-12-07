"""Rule 3 of docs/AMOUNT_CEILING.md: `params.k` is never the amount width.

WHY THIS EXISTS
---------------
`docs/AMOUNT_CEILING.md` fixes the testnet ceiling at 31 and states four rules
two implementations must both apply. Rules 1, 2 and 4 are pinned by
`tests/test_amount_ceiling.py`. Rule 3 was not:

    3. `params.k` is NEVER the amount width. It denotes a ring/matrix quantity
       (see RING_PARAMETER_K.md), it is unconstrained by HMCKey, and reading a
       value ceiling off it is a category error -- one this profile's own header
       invites by carrying k=1 beside a 5-bit amount field.

The document says so itself: the residual is "a documentation dependency, not a
code guarantee". A rule that is only stated is exactly the shape this repo has
been burned by -- a correct predicate with no enforcement. This file turns the
statement into a census: nothing in `pqct/` or `tools/` may compute an amount
bound from `params.k`.

WHAT MAKES IT NON-VACUOUS
-------------------------
Three measured facts, and the census is built so none of them can fake it:

  1. The allowed and forbidden spellings are one character apart. `p5.k` IS the
     amount width and must not be flagged; `params.k` is forbidden. The demo
     profile carries both -- params.k == 1, p5.k == 5 -- so a census that
     matched the substring "k" would report 30 sites and prove nothing.
  2. The width argument is not syntactically first or last: `decompose_unsigned
     (value, width)` takes it second, `amount_upper_bound(width)` first. A
     positional guess would misread half the call sites.
  3. Laundering is the realistic way this rule breaks -- assigning
     `w = key.params.k` in one line and passing `w` the next. A substring test
     over the call alone would miss it, so the detector resolves local aliases
     within the enclosing function before judging.

The AST is read as (receiver, attribute) pairs and the width argument is
resolved through local assignments, because source text is what lied in this
repo's own measuring instruments before (see tests/test_six_field_binding.py's
two false positives).

WHAT GOES RED WHEN
------------------
`test_no_amount_bound_is_computed_from_params_k`
    red the day any amount bound is derived from `params.k` -- which is the day
    the header's k=1 starts outlawing every transaction the profile produces,
    the exact defect AMOUNT_CEILING.md measures and rules out.

Controls (green on any tree; they bound the instrument, not the code):

    test_control_the_census_sees_a_violation_it_is_shown      a fabricated
        violating source is reported at the right line
    test_control_a_laundered_width_is_still_caught             the alias
        resolution is doing work, not decoration
    test_control_p5_k_is_never_reported                         the allowed
        spelling is not confused with the forbidden one
    test_control_the_walk_actually_reads_the_packages           a census that
        walked no file would report zero violations and mean nothing
"""

import ast
import os
import unittest

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PACKAGES = ('pqct', 'tools')

# The functions that decide an amount bound, and which positional argument is
# the bit width at each one. Measured off the definitions, not guessed.
WIDTH_POSITION = {
    'decompose_unsigned': 1,      # (value, width)
    'amount_fits': 1,             # (value, bit_width)
    'amount_upper_bound': 0,      # (bit_width)
    'modulus_covers_amounts': 0,  # (bit_width, q)
    'collision_witness': 0,       # (bit_width, q)
    'describe': 0,                # (bit_width, q)
}

# Attribute names that ARE the amount width. `p5.k` and `message_width` are
# cross-checked equal at VerifierConfig construction (public_transaction.py:89)
# and are the sanctioned source of the bound.
_ALLOWED_WIDTH_ATTRIBUTES = frozenset({'message_width'})


def _callee_name(call):
    node = call.func
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _mentions_forbidden_params_k(node):
    """Whether an expression reads `params.k` (and not `p5.k`).

    The receiver is inspected rather than the text, because `p5.k` and
    `params.k` differ only in the receiver and both appear in this profile.
    """
    for inner in ast.walk(node):
        if not isinstance(inner, ast.Attribute) or inner.attr != 'k':
            continue
        receiver = inner.value
        name = None
        if isinstance(receiver, ast.Name):
            name = receiver.id
        elif isinstance(receiver, ast.Attribute):
            name = receiver.attr
        if name is not None and name.endswith('params'):
            return True
    return False


def _local_aliases(fn):
    """Names assigned inside fn, mapped to the expression text they hold.

    One entry per name; a later reassignment replaces an earlier one, which is
    the strictest reading -- the census judges what the name holds at its last
    assignment rather than hoping the first one was benign.
    """
    aliases = {}
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    aliases[target.id] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.value is not None:
                aliases[node.target.id] = node.value
    return aliases


def _width_is_forbidden(argument, aliases):
    """Whether a width argument, after resolving local aliases, reads params.k."""
    if _mentions_forbidden_params_k(argument):
        return True
    if isinstance(argument, ast.Name):
        seen = set()
        current = aliases.get(argument.id)
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            if _mentions_forbidden_params_k(current):
                return True
            if isinstance(current, ast.Name):
                current = aliases.get(current.id)
            else:
                break
    return False


def _own_nodes(scope):
    """Every node belonging to `scope`, not descending into nested functions.

    Each call must be judged EXACTLY ONCE, against the aliases of the scope that
    encloses it. Walking a module and then each of its functions separately
    visits a call inside a function twice -- measured, this reported 2
    violations for a source holding 1 -- so the walk stops at the nested def and
    the nested def is judged on its own.
    """
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not scope:
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def violations_in_source(text, filename='<memory>'):
    """Every amount-bound call in `text` whose width comes from params.k.

    Returns (filename, lineno, callee, width_expression) tuples, so a failure
    names the site instead of asserting a bare count.
    """
    found = []
    tree = ast.parse(text)
    # A module-level call has no enclosing function; treat the module as one so
    # a top-level `w = params.k` is resolved too.
    scopes = [tree] + [node for node in ast.walk(tree)
                       if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for scope in scopes:
        aliases = _local_aliases(scope)
        for node in _own_nodes(scope):
            if not isinstance(node, ast.Call):
                continue
            name = _callee_name(node)
            position = WIDTH_POSITION.get(name)
            if position is None or len(node.args) <= position:
                continue
            if _width_is_forbidden(node.args[position], aliases):
                found.append((filename, node.lineno, name,
                              ast.unparse(node.args[position])))
    return found


def census():
    """Run violations_in_source over every module in the walked packages."""
    found, walked = [], 0
    for package in _PACKAGES:
        root = os.path.join(_REPO, package)
        for dirpath, _dirnames, filenames in os.walk(root):
            for filename in sorted(filenames):
                if not filename.endswith('.py'):
                    continue
                path = os.path.join(dirpath, filename)
                with open(path, encoding='utf-8', errors='replace') as handle:
                    text = handle.read()
                try:
                    ast.parse(text)
                except SyntaxError:
                    continue
                walked += 1
                relative = os.path.relpath(path, _REPO).replace('\\', '/')
                found.extend(violations_in_source(text, relative))
    return found, walked


class AmountCeilingRule3(unittest.TestCase):
    """Rule 3 of docs/AMOUNT_CEILING.md, enforced rather than stated."""

    def test_no_amount_bound_is_computed_from_params_k(self):
        """The rule. Red the day a value ceiling is read off the ring header."""
        found, walked = census()
        self.assertGreater(walked, 0, 'a census that read no file proves nothing')
        self.assertEqual(
            [], found,
            'an amount bound is derived from params.k, which AMOUNT_CEILING.md '
            'rule 3 forbids: the ring header carries k=1 beside a 5-bit amount '
            'field, so this outlaws every transaction the profile produces. '
            'sites: %r' % (found,))

    # ------------------------------------------------------------- controls --

    def test_control_the_census_sees_a_violation_it_is_shown(self):
        """CONTROL: the detector must fire on a violating source it is given.

        Without this, the rule above could pass because the detector never
        reports anything at all.
        """
        source = (
            'def f(value, params):\n'
            '    return decompose_unsigned(value, params.k)\n'
        )
        found = violations_in_source(source, 'fabricated.py')
        self.assertEqual(1, len(found))
        self.assertEqual('fabricated.py', found[0][0])
        self.assertEqual(2, found[0][1])
        self.assertEqual('decompose_unsigned', found[0][2])
        self.assertEqual('params.k', found[0][3])

    def test_control_a_laundered_width_is_still_caught(self):
        """CONTROL: the alias resolution is doing work, not decoration.

        The realistic way this rule breaks is one assignment away, and a census
        that only read the call's own argument would sleep through it.
        """
        source = (
            'def f(value, key):\n'
            '    width = key.params.k\n'
            '    return amount_fits(value, width)\n'
        )
        found = violations_in_source(source, 'laundered.py')
        self.assertEqual(1, len(found), 'a laundered width must still be caught')
        self.assertEqual('width', found[0][3])

    def test_control_p5_k_is_never_reported(self):
        """CONTROL: `p5.k` IS the amount width and must not be flagged.

        The two spellings are one character apart and both appear in the demo
        profile, so a detector keyed on the substring 'k' would report the
        correct code as broken -- and a pin that fires on correct code gets
        deleted rather than fixed.
        """
        source = (
            'def f(value, config):\n'
            '    return decompose_unsigned(value, config.p5.k)\n'
            'def g(value, key):\n'
            '    return decompose_unsigned(value, key.message_width)\n'
            'def h(value, config):\n'
            '    return amount_upper_bound(config.p5.k)\n'
        )
        self.assertEqual([], violations_in_source(source, 'allowed.py'))

    def test_control_the_walk_actually_reads_the_packages(self):
        """CONTROL: bound the walk itself.

        A directory typo would make `walked` zero and the rule vacuously green.
        The demo profile's own bound site lives in tools/, so the walk must see
        at least the packages it names.
        """
        _found, walked = census()
        self.assertGreaterEqual(walked, 40, 'the walk found too few modules')
        for package in _PACKAGES:
            self.assertTrue(os.path.isdir(os.path.join(_REPO, package)), package)

    def test_control_the_sanctioned_width_is_reachable_and_correct(self):
        """CONTROL, end to end: rule 3's alternative actually computes 31.

        The rule says the width is `p5.k`. That is only useful if p5.k yields
        the stated ceiling, so the sanctioned path is exercised rather than
        assumed -- and the forbidden one is shown to disagree at the same time.
        """
        import sys
        if _REPO not in sys.path:
            sys.path.insert(0, _REPO)
        from tools.run_testnet import demo_config
        from pqct.relations import decompose_unsigned

        config = demo_config()
        self.assertEqual(5, config.p5.k)
        self.assertEqual(1, config.key.params.k, 'the header still carries k=1')
        self.assertEqual(5, len(decompose_unsigned(31, config.p5.k)))
        # The forbidden reading, exhibited: as a width it calls 31 illegal.
        self.assertFalse(31 < (1 << config.key.params.k))


if __name__ == '__main__':
    unittest.main()
