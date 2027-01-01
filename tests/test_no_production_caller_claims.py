"""The caller counts the binding spec argues from were figures nobody could re-check.

WHAT IS CLAIMED, AND WHERE
--------------------------
`docs/BINDING_SPEC.md` and `docs/ROADMAP.md` do not merely describe three
binding gaps -- they argue each one is CLOSED to live traffic by counting its
callers. Whitespace-collapsed, the load-bearing sentences are:

    ROADMAP.md      "`ReplayGuard.check_and_record()` has ZERO production callers"
    BINDING_SPEC.md "it has zero callers outside its own module, and
                     `NoteRegistry.authorize_spend()` (its only caller) has zero
                     callers outside the test suite"
    BINDING_SPEC.md "`address_for` has **zero production callers**: it is
                     reachable only from `Keypair.address`, which the test suite
                     exercises and nothing else does"

Each of those is the reason a reader is told to treat the gap as dormant
rather than as a live hole. `check_and_record` is the only code that looks at a
nonce for uniqueness; `authorize_spend` is superseded by the node's own
authorization path; `address_for` is display-only. All three arguments reduce to
"nothing in the shipping code calls this", and **nothing in this tree counted**.
A reader had no cheaper way to check than grepping by hand, and a grep by hand
is exactly the instrument this repo has already replaced twice: `f7b2530` fixed
a true "54 HMCKey sites" that no instrument could re-check, `c5fefec` pinned the
amount-bound site count for the same reason.

THE FAILURE MODE THIS PINS IS SILENT AND ONE-SIDED
--------------------------------------------------
The number is TRUE today. That is the state this repo has decided to stop
accepting rather than a reason to relax. Wiring ONE call to `check_and_record`
into `experimental_node.submit()` would turn a documented guarantee into a false
statement about the node's replay protection, and every existing test would stay
green -- `tests/test_binding_spec.py` pins that `guard.seen` stays EMPTY, which
is consistent with both "never called" and "called and returning early", so it
cannot see the difference. The sentence would go on reassuring readers while
the thing it says is dormant became load-bearing.

WHY THE CENSUS REPORTS `unparsed` AS WELL AS SITES
--------------------------------------------------
A walk that silently skips a file reports zero callers over a smaller
population, which is the ABSENT-vs-ZERO defect class in its most dangerous form:
a shrinking census reads as a stable all-clear. So the walk returns
`(sites, walked, unparsed)`, the census asserts `unparsed == 0`, and the control
for that arm feeds the counter a deliberately broken source to prove the
instrument CAN report an unparsed file rather than swallowing it.

WHAT THIS DOES NOT CLAIM
------------------------
It does not claim the callers are absent for the reasons the docs give, nor that
absent callers make a gap harmless -- `ROADMAP.md` already says the opposite
about the nonce, whose uniqueness is "enforced by NOTHING". It counts call
nodes and one attribute load. A caller reached through `getattr` or through a
re-exported alias would not be seen as a call; the tree is measured to have no
`getattr` on any of these four names and no `__init__` re-export of them, and
that is recorded here so a future dynamic caller is not mistaken for a
counting bug.

NOT PINNED
----------
The guard/control split. As in `tests/test_documented_test_counts.py`, a count
of this file's own arms would need this file to count itself.
"""

from __future__ import annotations

import ast
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PRODUCTION_PACKAGES = ("pqct", "tools")
TEST_PACKAGES = ("tests",)

#: The four symbols whose caller count is the evidence for a documented claim.
WATCHED = (
    "check_and_record",
    "authorize_spend",
    "address_for",
    "authorization_message",
)

#: Measured 2026-12-02 over the tree at `044c3b8`. Production call sites, and
#: the enclosing function of every non-zero one -- a count of 1 that moved to a
#: different function would still be "one caller" while meaning something else.
DOCUMENTED_PRODUCTION_CALLERS = {
    # "has ZERO production callers" -- ROADMAP.md, BINDING_SPEC.md
    "check_and_record": 0,
    # "(its only caller) has zero callers outside the test suite" -- BINDING_SPEC
    "authorize_spend": 0,
    # "zero production callers: reachable only from Keypair.address" -- BINDING_SPEC
    "address_for": 1,
    # "zero callers outside its own module" -- BINDING_SPEC
    "authorization_message": 1,
}

DOCUMENTED_PRODUCTION_SITES = {
    "address_for": {("pqct/authorization.py", "address")},
    "authorization_message": {("pqct/authorization.py", "authorize_spend")},
}

#: Test-package call sites. Pinned so "the test suite exercises it and nothing
#: else does" is a measured sentence on both halves, not half of one.
#:
#: `check_and_record` moved 10 -> 13 on 2026-12-05, and the delta is recorded here
#: rather than absorbed: tests/test_guard_stores_are_two_populations.py adds
#: exactly three calls, all to the guard directly (two in the key-shape arm --
#: one accepted, one refused duplicate -- and one in the counter-arm that pins
#: the guard's own nonce semantics are unchanged by the store split). No call was
#: added to production code; the production figure for this name is still zero
#: and is asserted separately.
#:
#: `check_and_record` moved 13 -> 24 on 2026-12-16, and this delta is recorded
#: for the same reason. tests/test_replay_guard_scope_is_stated.py adds exactly
#: eleven calls, all to the guard directly, because the scope fix had to measure
#: what the unscoped mode does and does not give up -- three in the unscoped
#: accept-reason arm, one in the scoped arm, two in the replay-refusal arm, two
#: in the namespace-separation arm, one in the wrong-chain arm, and two in the
#: by-value control that must see the pre-fix guard accept three chains. Again
#: NO call was added to production code: the production figure for this name is
#: still zero and is asserted by its own arm above. The eleven are test-side
#: evidence for a stated rule, which is exactly what this count exists to show.
#:
#: `check_and_record` moved 24 -> 29 on 2026-12-06, and this delta is recorded
#: for the same reason. tests/test_a_refusal_reason_names_its_own_store.py adds
#: exactly five calls, all to the guard directly: one accepted + one refused in
#: the shared `_refusal()` helper that three arms use, one in the accept side of
#: the scope-versus-store arm, one in the substring arm, and one in the by-value
#: control that must see the pre-fix blob answer with the bare phrase. Again NO
#: call was added to production code: the production figure for this name is
#: still zero and is asserted by its own arm above.
#:
#: `authorize_spend` moved 13 -> 14, `address_for` 1 -> 2 and
#: `authorization_message` 9 -> 13 on 2026-12-24, and the delta is recorded for
#: the same reason. tests/test_mutation_survivors_authorization.py, which closes
#: the survivors of the `authorization` mutation campaign, adds exactly these
#: calls: one `authorize_spend` (an output that was already spent), one
#: `address_for` (the address against a second implementation), and four
#: `authorization_message` (one in the loop against a second implementation,
#: two in the statement re-grouping arm, one to build the message the spent-
#: output arm signs). NO call was added to production code.
#:
#: `check_and_record` moved 29 -> 34, `authorize_spend` 14 -> 16, `address_for`
#: 2 -> 5 and `authorization_message` 13 -> 16 on 2027-01-01, and the delta is
#: recorded for the same reason. tests/test_hostile_input_envauth.py, which had
#: pinned the type rules only in the helpers, now pins that the four entry points
#: consult them: five `check_and_record` (three unreadable pairs, the height too
#: wide to print, and a well-typed control), two `authorize_spend` (a statement
#: and a spent-id collection of the wrong type), three `address_for` (the
#: refusal arm and the bytes-versus-bytearray control) and three
#: `authorization_message` (two refusals and a control). NO call was added to
#: production code.
DOCUMENTED_TEST_CALLERS = {
    "check_and_record": 34,
    "authorize_spend": 16,
    "address_for": 5,
    "authorization_message": 16,
}

#: `address_for`'s own documentation says it is reachable only from
#: `Keypair.address`, "which the test suite exercises and nothing else does".
#: `Keypair.address` is a property, so its reachability is an attribute LOAD,
#: not a call: production must load `.address` zero times.
DOCUMENTED_PRODUCTION_ADDRESS_LOADS = 0

#: Population sizes, so a walk that stops reaching a package cannot read as an
#: all-clear. Measured 2026-12-02: 72 + 19 production modules, 119 test modules.
DOCUMENTED_PRODUCTION_FILES = 91
DOCUMENTED_TEST_FILES = 119

_ATTRIBUTE_SUBJECT = "ATTR.address"


def census(sources):
    """Count call sites and `.address` loads in `sources`.

    `sources` yields `(package, relative_path, text)`. Each site is recorded
    with its ENCLOSING FUNCTION, because "one production caller" and "one
    production caller somewhere else entirely" are different facts and a bare
    total cannot tell them apart.

    Returns `(sites, walked, unparsed)`: `sites` maps each watched name (plus
    `ATTR.address`) to a list of `(package, path, enclosing_function)`;
    `unparsed` names every source this instrument could not read, so a file
    dropping out of the population is visible rather than absorbed.
    """
    sites = {name: [] for name in WATCHED + (_ATTRIBUTE_SUBJECT,)}
    walked = 0
    unparsed = []
    for package, relative, text in sources:
        walked += 1
        try:
            tree = ast.parse(text)
        except SyntaxError as error:
            unparsed.append((relative, error.lineno))
            continue
        enclosing = _enclosing_functions(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _callee_name(node)
                if name in sites:
                    sites[name].append(
                        (package, relative, enclosing.get(id(node), "<module>"))
                    )
            elif (
                isinstance(node, ast.Attribute)
                and isinstance(node.ctx, ast.Load)
                and node.attr == "address"
            ):
                sites[_ATTRIBUTE_SUBJECT].append(
                    (package, relative, enclosing.get(id(node), "<module>"))
                )
    return sites, walked, unparsed


def _enclosing_functions(tree):
    """Map each call/attribute node to its NEAREST enclosing function name.

    A plain `ast.walk` yields the outer `def` before the nodes inside a nested
    one, so attributing sites by first-seen assigns an inner call to the outer
    function and reports a caller in the wrong place. Descent with the current
    name passed down gets the nearest one. `<module>` is module level.
    """
    names = {}

    def visit(node, current):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.Call, ast.Attribute)):
                names[id(child)] = current
            descent = child.name if isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) else current
            visit(child, descent)

    visit(tree, "<module>")
    return names


def _callee_name(node):
    """The called name, whether it is `f(...)` or `obj.f(...)`."""
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


def walk_tree(packages):
    """Yield every `.py` source under `packages`, skipping `__pycache__`."""
    for package in packages:
        for dirpath, dirnames, filenames in os.walk(ROOT / package):
            dirnames[:] = [name for name in dirnames if name != "__pycache__"]
            for filename in sorted(filenames):
                if not filename.endswith(".py"):
                    continue
                path = Path(dirpath) / filename
                relative = str(path.relative_to(ROOT)).replace(os.sep, "/")
                yield package, relative, path.read_text(
                    encoding="utf-8", errors="replace"
                )


def measure_production():
    """The census over the packages that ship."""
    return census(walk_tree(PRODUCTION_PACKAGES))


def measure_tests():
    """The census over the test package."""
    return census(walk_tree(TEST_PACKAGES))


def _collapse(text):
    """Whitespace-collapsed text, because both documents hard-wrap mid-phrase."""
    return " ".join(text.split())


def _document(name):
    return _collapse((ROOT / "docs" / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Guards. Each fails when the documented claim stops being true of the tree.
# ---------------------------------------------------------------------------


def test_production_caller_counts_are_what_the_documents_state():
    sites, _walked, unparsed = measure_production()
    assert unparsed == [], f"sources this instrument could not read: {unparsed!r}"
    measured = {name: len(sites[name]) for name in WATCHED}
    assert measured == DOCUMENTED_PRODUCTION_CALLERS, (
        "the documents argue each binding gap is dormant by counting its "
        "production callers; the walk disagrees. If a count rose, the sentence "
        "citing it is now a false statement about the node, and the fix is the "
        "sentence as well as this number. If it fell, work was removed. "
        "Measured %r, documented %r. Sites: %r"
        % (measured, DOCUMENTED_PRODUCTION_CALLERS, sites)
    )


def test_the_nonzero_caller_counts_name_the_function_they_sit_in():
    sites, _walked, _unparsed = measure_production()
    for name, expected in DOCUMENTED_PRODUCTION_SITES.items():
        assert {(path, enclosing) for _pkg, path, enclosing in sites[name]} == expected, (
            "`%s` is documented as reachable only from %r; the walk puts it at "
            "%r. A count that stayed at one while moving to a different caller "
            "reads as unchanged and means something else."
            % (name, sorted(expected), sorted(
                (path, enclosing) for _pkg, path, enclosing in sites[name]))
        )


def test_the_undeclared_symbols_really_have_no_site_at_all():
    """A count of 0 must mean "walked and found none", not "not looked for"."""
    sites, walked, unparsed = measure_production()
    assert walked >= DOCUMENTED_PRODUCTION_FILES, (
        "the walk reached only %d production modules (documented %d); a census "
        "over a shrinking population reports the same zeros as an all-clear"
        % (walked, DOCUMENTED_PRODUCTION_FILES)
    )
    assert unparsed == [], f"unreadable production modules: {unparsed!r}"
    for name in ("check_and_record", "authorize_spend"):
        assert sites[name] == [], (
            "`%s` is documented as having zero production callers; the walk "
            "found %r" % (name, sites[name])
        )


def test_the_test_suite_half_of_the_sentence_is_also_measured():
    sites, walked, unparsed = measure_tests()
    assert unparsed == [], f"unreadable test modules: {unparsed!r}"
    assert walked >= DOCUMENTED_TEST_FILES, (
        "the test-side walk reached only %d modules (documented %d)"
        % (walked, DOCUMENTED_TEST_FILES)
    )
    measured = {name: len(sites[name]) for name in WATCHED}
    assert measured == DOCUMENTED_TEST_CALLERS, (
        "BINDING_SPEC.md's argument is two-sided -- `address_for` is reachable "
        "only from `Keypair.address`, \"which the test suite exercises and "
        "nothing else does\". The exercise half is this number. Measured %r, "
        "documented %r" % (measured, DOCUMENTED_TEST_CALLERS)
    )


def test_a_keypair_address_is_never_read_from_shipping_code():
    sites, _walked, _unparsed = measure_production()
    loads = sites[_ATTRIBUTE_SUBJECT]
    assert len(loads) == DOCUMENTED_PRODUCTION_ADDRESS_LOADS, (
        "`address_for` is display-only because nothing in the shipping paths "
        "reads a `Keypair.address`. Production loads of `.address`: %r" % (loads,)
    )


def test_no_watched_symbol_is_reached_by_dynamic_dispatch():
    """The census reads call nodes; `getattr` and re-export would slip past it.

    This measures the assumption rather than asserting it, so a future dynamic
    caller reds here with the reason instead of silently shrinking the count.
    """
    offenders = []
    for _package, relative, text in walk_tree(PRODUCTION_PACKAGES):
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if _callee_name(node) != "getattr" or len(node.args) < 2:
                continue
            argument = node.args[1]
            if isinstance(argument, ast.Constant) and argument.value in WATCHED:
                offenders.append((relative, node.lineno, argument.value))
    assert offenders == [], (
        "a watched symbol is fetched by name, so the call census cannot see it "
        "being called: %r" % (offenders,)
    )


def test_the_documents_still_carry_the_sentences_this_pins():
    """A pin must not outlive its subject: the sentence is what goes stale."""
    roadmap = _document("ROADMAP.md")
    spec = _document("BINDING_SPEC.md")
    assert "check_and_record()` has ZERO production callers" in roadmap, (
        "ROADMAP.md no longer states the nonce guard's caller count; this "
        "census has lost its subject"
    )
    assert "it has zero callers outside its own module" in spec
    assert "has zero callers outside the test suite" in spec
    assert (
        "`address_for` has **zero production callers**: it is reachable only "
        "from `Keypair.address`" in spec
    ), "BINDING_SPEC.md's address sentence moved or was rewritten"


# ---------------------------------------------------------------------------
# Controls. Nothing was repaired, so the negative control is a FABRICATION: each
# arm drives the SAME counter over synthetic source and proves it can count, can
# report zero, can attribute to the enclosing function, can tell the packages
# apart, and can report a source it could not read. A counter that returned the
# documented numbers for any input would pass every guard above; these arms are
# what make that impossible. Each must pass in every tree, since none of them
# depends on the tree at all.
# ---------------------------------------------------------------------------


def _synthetic(text, relative="synthetic.py", package="pqct"):
    return [(package, relative, text)]


def test_control_the_counter_counts_a_call_it_is_shown():
    """CONTROL. If this failed, every zero above would be an unfalsifiable 0."""
    sites, walked, unparsed = census(_synthetic(
        "def submit(node):\n"
        "    node.guard.check_and_record(envelope, 7)\n"
    ))
    assert (walked, unparsed) == (1, [])
    assert [(path, enclosing) for _p, path, enclosing in sites["check_and_record"]] == [
        ("synthetic.py", "submit")
    ]


def test_control_a_source_without_the_call_counts_zero():
    """CONTROL. Zero is the answer here, and it is reached by walking."""
    sites, walked, _unparsed = census(_synthetic("def submit(node):\n    pass\n"))
    assert walked == 1
    assert {name: len(sites[name]) for name in WATCHED} == {n: 0 for n in WATCHED}


def test_control_the_enclosing_function_is_the_nearest_one():
    """CONTROL. A nested call must be attributed inward, not to the outer def."""
    sites, _walked, _unparsed = census(_synthetic(
        "def outer(node):\n"
        "    def inner():\n"
        "        node.guard.check_and_record(envelope, 1)\n"
        "    return inner\n"
    ))
    assert [enclosing for _p, _path, enclosing in sites["check_and_record"]] == ["inner"]


def test_control_production_and_test_sites_are_told_apart_by_package():
    """CONTROL. The whole argument turns on which package the caller sits in."""
    source = "node.guard.check_and_record(envelope, 1)\n"
    production, _w, _u = census(_synthetic(source, package="pqct"))
    tests, _w2, _u2 = census(_synthetic(source, relative="tests/fake_test.py",
                                        package="tests"))
    assert len(production["check_and_record"]) == 1
    assert len(tests["check_and_record"]) == 1
    assert production["check_and_record"][0][0] == "pqct"
    assert tests["check_and_record"][0][0] == "tests"


def test_control_an_address_load_is_seen_and_a_definition_is_not():
    """CONTROL. `.address` reachability is an attribute load; a `def` is not."""
    sites, _walked, _unparsed = census(_synthetic(
        "def render(keypair):\n"
        "    return len(keypair.address)\n"
        "\n"
        "def address(self):\n"
        "    return b'\\x00' * 20\n"
        "\n"
        "LABEL = 'address_for'\n"
    ))
    loads = sites[_ATTRIBUTE_SUBJECT]
    assert [(path, enclosing) for _p, path, enclosing in loads] == [
        ("synthetic.py", "render")
    ], "the load census either missed the load or counted a def or a string"


def test_control_an_unreadable_source_is_reported_not_absorbed():
    """CONTROL. This is the arm that keeps the census from shrinking silently."""
    sites, walked, unparsed = census(_synthetic(
        "def broken(:\n    node.guard.check_and_record(envelope, 1)\n"
    ))
    assert walked == 1
    assert unparsed and unparsed[0][0] == "synthetic.py", (
        "a source that does not parse was silently skipped, so its callers "
        "would be missing from a count reported as complete"
    )
    assert sites["check_and_record"] == []
