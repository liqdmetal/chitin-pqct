"""IR-003 TOLD A REVIEWER THE CODE ENFORCES `p`. IT ENFORCES ONE SHARED MAGNITUDE.

THE DEFECT, MEASURED 2026-12-22 on DESKTOP-V52NF2O
--------------------------------------------------
`docs/INDEPENDENT_REVIEW.md` IR-003 read:

    `pqct.challenge` enforces degree `n-1`, exactly `w` nonzero coefficients,
    and every nonzero coefficient of absolute value exactly `p`.

and closed with "challenge-set shape is closed for vector experiments".

Two of those clauses are not properties of the class. `SparseChallenge` carries
`element`, `positions` and `coefficients` and has NO field naming `w` or `p`, so
nothing binds a constructed instance to either number. MEASURED through the
public constructor at n=8, q=12289, blob `b81f16bf`:

    positions=(0,7), coefficients=(2,2)   ACCEPTED, magnitudes {2}
      -> not a member of C_{w,5} for any w; the sampler called with
         coefficient_bound=5 never emits it.

What the class DOES enforce is `len({abs(c) for c in coefficients}) == 1` -- one
shared magnitude, `|c| = P` for any positive `P`. That is the weaker rule, and
`pqct/challenge.py` says so in its own comment ("the class does not carry `p`").
So the doc and the code disagreed about a security-relevant claim, and the doc
was the surface a reviewer reads.

THIS IS NOT A SAMPLER DEFECT AND NOT A LIVE PATH. MEASURED over n in {4, 8, 16},
every weight 1..n and every bound 1..3, 84 constructions through the real
sampler: the top slot is occupied and every magnitude equals the bound that was
passed, in all 84. The one production construction site in the tree is
`sample_sparse_challenge` itself (`grep -rn 'SparseChallenge(' pqct/ tools/`
returns one hit, its own return). So the pin below has to keep BOTH halves
true, or it will "fix" a doc by claiming the class is more broken than it is.

THE REPAIR is the doc only: IR-003 now states the shape rules the class can
express, names the two family parameters it cannot, and calls carrying `p` on
`SparseChallenge` the open piece. The class is deliberately NOT changed here --
that would alter a public dataclass constructor for every caller, including
`ring_challenge`, and it is a decision rather than a wording fix.

WHY NO EXISTING GUARD SAW IT. `tests/test_challenge_space_names_its_population.py`
carries this doc in a table (line 9) but only as a DESCRIPTION of which set each
surface names; it asserts the two populations, not that the doc's enforcement
claim matches `__post_init__`. A doc sentence about what code does is judged by
nothing.
"""
import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

CORE = Path(__file__).resolve().parents[1]
DOC = CORE / "docs" / "INDEPENDENT_REVIEW.md"
MODULE = CORE / "pqct" / "challenge.py"

if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

#: `INDEPENDENT_REVIEW.md` BEFORE this repair. A literal sha, never `HEAD:`,
#: which becomes the fix the moment this commits.
PRE_FIX_DOC_BLOB = "b952c46ad194c3217826b85a440fd7024d3496a3"

#: `pqct/challenge.py` at the same revision. It is NOT modified by this change;
#: pinning it is what lets the control reproduce the defect on a blob that
#: still has the pre-fix doc beside it.
CHALLENGE_BLOB = "b81f16bf1e232368cf8a9c039e0bd8faf5d6c779"


def _load_live():
    """The shipped `pqct.challenge`, imported as the package imports it.

    NOT by path: `challenge.py` does `from .ring_commitment import ...`, so
    loading the file as a standalone module raises "attempted relative import
    with no known parent package" -- which is how the first draft of this file
    failed all four code arms. This change touches the doc only, so there is no
    pre-fix module to overlay and the ordinary import is the honest one.
    """
    from pqct import challenge as module
    return module


def _ir003(doc):
    """The IR-003 section of the review doc, as one whitespace-normalised string.

    A SECTION, not a line: the claim and its disposition are four paragraphs
    apart, and judging one without the other is how the original sentence
    survived -- the overclaim sat above a paragraph that contradicted it.
    """
    text = doc
    start = text.find("### IR-003")
    assert start != -1, "the review doc no longer carries an IR-003 section"
    end = text.find("### IR-004")
    assert end != -1 and end > start, "IR-003 is not followed by IR-004"
    return " ".join(text[start:end].split())


# ------------------------------------------------------------------ premises ---

def test_the_carrier_has_no_field_naming_either_family_parameter():
    """The premise the whole repair rests on, measured on the class itself.

    If `SparseChallenge` ever gains a `p` or `w` field, the constructor CAN
    enforce membership and the doc's "cannot as written" becomes false -- so
    this arm fails in that direction too, rather than silently blessing a doc
    that has become stale again.
    """
    module = _load_live()
    import dataclasses

    fields = {f.name for f in dataclasses.fields(module.SparseChallenge)}
    assert fields == {"element", "positions", "coefficients"}, (
        "SparseChallenge's fields moved to %r; IR-003's claim that it carries no "
        "weight or magnitude parameter must be re-measured" % (sorted(fields),))


def test_the_class_accepts_a_uniform_magnitude_that_is_not_the_samplers_p():
    """THE GUARD. Pre-fix, IR-003 said this object could not exist.

    It is a uniform magnitude, so it satisfies every rule the class DOES
    enforce, and it is not in `C_{w,5}`. The sampler called with
    `coefficient_bound=5` never emits it -- asserted here by construction, so
    the arm cannot pass for a sampler that happens to agree.
    """
    module = _load_live()
    params = module.ToyParameters(n=8, q=12289, k=2)
    values = [0] * params.n
    values[0], values[7] = 2, 2
    challenge = module.SparseChallenge(
        module.RingElement.from_coeffs(values, params), (0, 7), (2, 2))
    assert {abs(c) for c in challenge.coefficients} == {2}, (
        "the fixture is not a single shared magnitude, so it does not test the "
        "rule the class enforces: %r" % (challenge.coefficients,))
    assert challenge.hamming_weight == 2
    assert max(challenge.positions) == params.n - 1, (
        "the degree rule is what would refuse this fixture; it must pass for "
        "the magnitude claim to be the reason it is accepted")


def test_the_sampler_honours_both_parameters_the_class_cannot_check():
    """The OTHER half: this is a membership gap, not a sampler defect.

    Swept over n in {4, 8, 16}, every weight 1..n and every bound 1..3. If this
    ever fails, the finding changed from "the doc overclaimed" to "the sampler
    does not honour p", which is a much larger repair.
    """
    module = _load_live()
    built = 0
    for n in (4, 8, 16):
        params = module.ToyParameters(n=n, q=12289, k=2)
        for weight in range(1, n + 1):
            for bound in (1, 2, 3):
                challenge = module.sample_sparse_challenge(
                    b"ir003", params, weight, bound)
                built += 1
                assert max(challenge.positions) == n - 1, (
                    "n=%d w=%d b=%d: the sampler left the top slot empty"
                    % (n, weight, bound))
                assert {abs(c) for c in challenge.coefficients} == {bound}, (
                    "n=%d w=%d b=%d: the sampler emitted magnitudes %r, not the "
                    "bound it was given"
                    % (n, weight, bound, sorted({abs(c) for c in
                                                 challenge.coefficients})))
    assert built == 84, "the sweep built %d challenges, want 84" % built


def test_the_class_still_refuses_the_three_shapes_the_last_repair_closed():
    """The shape rules must survive this doc repair unchanged.

    A doc edit is not a licence to widen or narrow the code. These three are
    the arms `test_a_challenge_outside_the_named_set_is_refused.py` added; they
    are re-asserted here so a future reader cannot read "the class enforces
    less than the doc said" as "the class enforces nothing".
    """
    module = _load_live()
    params = module.ToyParameters(n=8, q=12289, k=2)

    def build(positions, coefficients):
        values = [0] * params.n
        for position, coefficient in zip(positions, coefficients):
            values[position] = coefficient
        return module.SparseChallenge(
            module.RingElement.from_coeffs(values, params), positions,
            coefficients)

    with pytest.raises(module.ChallengeError):
        build((), ())                     # weight 0
    with pytest.raises(module.ChallengeError):
        build((0, 3), (5, 5))             # degree not n-1
    with pytest.raises(module.ChallengeError):
        build((0, 7), (2, 5))             # two magnitudes
    build((0, 7), (5, 5))                 # the control: a legal member


# ------------------------------------------------------------- the doc's words ---

#: The retracted overclaim. IR-003 used to ASSERT this sentence; the repair
#: QUOTES it while withdrawing it.
OVERCLAIM = "absolute value exactly"


def _unquoted(text):
    """``text`` with every span inside straight double quotes removed.

    MEASURED 2026-12-22 at `99cd587` on DESKTOP-V52NF2O, and it is why this
    helper exists. The repair this file records made the doc QUOTE the sentence
    it retracts -- 'The previous sentence here read "every nonzero coefficient
    of absolute value exactly `p`", which was true of the SAMPLER and false of
    the class' -- so a raw substring sweep reddens on the CORRECTED doc and is
    green only while the retraction stays unwritten. Measured on the IR-003
    section of both artefacts, same sweep:

        pre-fix blob `b952c46a`   phrase present  RAW: yes   UNQUOTED: yes
        worktree doc (repaired)   phrase present  RAW: yes   UNQUOTED: no

    A guard that cannot tell a claim from a quotation of the claim already
    withdrawn punishes the honest edit, and the cheap repair for it is to delete
    the retraction. So the sweep runs on the unquoted text, and the quoted
    remainder is asserted SEPARATELY, by the arm below: the retraction has to
    stay legible rather than merely stop tripping the sweep.

    This is the repository's standing defect class one layer out: a sweep that
    reports "the phrase is present" without stating WHERE cannot tell evidence
    from the record of evidence.
    """
    out = []
    inside = False
    for char in text:
        if char == '"':
            inside = not inside
            continue
        if not inside:
            out.append(char)
    return "".join(out)


def test_the_doc_no_longer_claims_the_class_enforces_p():
    """THE GUARD, on the artefact a reviewer actually reads.

    Scoped to UNQUOTED text on purpose: the doc is allowed -- required -- to
    name the sentence it retracts. The scanner is measured against both the
    pre-fix section (must still carry the claim, unquoted) and a plain synthetic
    assertion (must fire) in the control below, so this narrowing cannot be
    quietly widened into a guard that sees nothing.
    """
    section = _ir003(DOC.read_text(encoding="utf-8"))
    unquoted = _unquoted(section)
    assert OVERCLAIM not in unquoted, (
        "IR-003 again ASSERTS that the code enforces a magnitude of exactly p, "
        "which the class cannot check: %s" % unquoted[:400])
    assert "shares one magnitude" in section.lower(), (
        "IR-003 no longer states the rule the class DOES enforce, so a reader "
        "cannot tell what is checked: %s" % section[:400])


def test_the_sweep_still_fires_on_an_unquoted_claim():
    """NEGATIVE CONTROL for the narrowing above, both directions.

    `_unquoted` is the only thing standing between "the doc withdrew the claim"
    and "the doc never made it", so it is measured on synthetic text rather than
    trusted:

      * an UNQUOTED claim must survive the sweep -- otherwise the narrowing is a
        guard that sees nothing, which is the state this file exists to prevent;
      * a QUOTED claim must be stripped -- otherwise the repair still reddens.

    The real artefact is covered by the by-value arm below, which reads the
    pinned pre-fix blob: this arm proves the mechanism, that one proves it agrees
    with the document history.
    """
    asserting = 'IR-003 said every coefficient of absolute value exactly `p`.'
    retracting = 'The previous sentence read "absolute value exactly `p`".'

    assert OVERCLAIM in _unquoted(asserting), (
        "the sweep dropped an UNQUOTED claim, so the guard above cannot fail "
        "and IR-003 could re-assert the overclaim with the build green")
    assert OVERCLAIM not in _unquoted(retracting), (
        "the sweep kept a QUOTED phrase, so the repaired doc reddens the build "
        "-- which is the defect this change fixes")
    assert OVERCLAIM in retracting, (
        "the fixture does not contain the phrase at all, so neither arm above "
        "measured the quoting axis")
    # And the fixture's asymmetry is the axis, not the phrase's presence.
    assert _unquoted(asserting) != asserting or _unquoted(retracting) != retracting, (
        "_unquoted changed neither input, so it is not editing quoted spans")


def test_the_doc_states_the_rule_it_does_enforce():
    """One magnitude, not one of each -- the half the repair must never lose.

    A doc that dropped the overclaim by saying LESS would satisfy the sweep and
    leave a reviewer with no statement of what is checked, so the positive half
    of IR-003 is asserted on its own line: the shared-magnitude rule, named.
    """
    section = _ir003(DOC.read_text(encoding="utf-8"))
    assert "shares one magnitude" in section.lower(), (
        "IR-003 no longer states the rule the class DOES enforce, so a reader "
        "cannot tell what is checked: %s" % section[:400])


def test_the_doc_names_the_gap_and_the_open_piece():
    """A disposition is only a disposition if it says what is still open."""
    section = _ir003(DOC.read_text(encoding="utf-8"))
    assert "no field naming" in section.lower(), (
        "IR-003 does not say WHY membership cannot be checked, which is the "
        "only thing that distinguishes a defect from a wording preference")
    assert "open piece" in section.lower() or "remains open" in section.lower(), (
        "IR-003 closes the matter again; the magnitude/weight pins are the "
        "named open piece and must be stated as one")


def test_the_doc_keeps_the_sampler_and_the_class_apart():
    """The cheap misreading is "the sampler is broken too". It is not."""
    section = _ir003(DOC.read_text(encoding="utf-8"))
    assert "sampler" in section.lower(), (
        "IR-003 must name the sampler, so a reader can tell the 84-construction "
        "measurement from the constructor gap")
    assert "84" in section, (
        "IR-003 states the sampler is measured but not how; the sweep size is "
        "what makes the claim checkable")


# ------------------------------------------------------------ by value control ---

def _blob(path_in_repo):
    """Read a pinned blob from the git object store, never from the worktree."""
    root = CORE.parents[0] if (CORE.parent / ".git").exists() else CORE
    out = subprocess.run(["git", "-C", str(root), "cat-file", "blob",
                          path_in_repo],
                         capture_output=True)
    if out.returncode != 0:
        # Try the repo root discovered by git itself; the core directory sits
        # inside a larger tree whose root differs between checkouts.
        top = subprocess.run(["git", "-C", str(CORE), "rev-parse",
                              "--show-toplevel"],
                             capture_output=True)
        if top.returncode != 0:
            return None
        rel = str(Path(path_in_repo))
        out = subprocess.run(["git", "-C",
                              top.stdout.decode("utf-8", "replace").strip(),
                              "cat-file", "blob", rel],
                             capture_output=True)
        if out.returncode != 0:
            return None
    return out.stdout.decode("utf-8", "replace")


def test_the_pinned_pre_fix_doc_still_carries_the_overclaim():
    """BY VALUE: the defect is reproduced on the pinned blob.

    If this ever passes vacuously -- because the blob was not reachable -- then
    the guard above proves nothing, so an unreachable blob FAILS rather than
    skips. The distinction is the whole point of the repository's defect class.

    BINARY-SAFE PIPES ON PURPOSE. The pinned blob carries a byte that cp1252
    (this box's default pipe encoding) cannot map, and `text=True` decodes in a
    reader thread -- so the first draft of this arm died as an unhandled thread
    exception, left `stdout` EMPTY, and reported the blob unreachable. A control
    that fails because it could not read is the same shape as a guard that
    passes because it did not look.
    """
    top = subprocess.run(["git", "-C", str(CORE), "rev-parse",
                          "--show-toplevel"],
                         capture_output=True)
    assert top.returncode == 0, (
        "git cannot answer from %s, so this control never read the object "
        "store: %s" % (CORE, top.stderr.decode("utf-8", "replace")))
    root = Path(top.stdout.decode("utf-8", "replace").strip())
    rel = DOC.relative_to(root).as_posix() if DOC.is_relative_to(root) else \
        DOC.relative_to(CORE).as_posix()
    out = subprocess.run(["git", "-C", str(root), "cat-file", "blob",
                          "%s:%s" % (PRE_FIX_DOC_BLOB, rel)],
                         capture_output=True)
    if out.returncode != 0:
        out = subprocess.run(["git", "-C", str(root), "cat-file", "blob",
                              PRE_FIX_DOC_BLOB],
                             capture_output=True)
    assert out.returncode == 0, (
        "the pinned pre-fix doc blob %s is not in this object store, so this "
        "control measured nothing: %s"
        % (PRE_FIX_DOC_BLOB, out.stderr.decode("utf-8", "replace")))
    pre = _ir003(out.stdout.decode("utf-8", "replace"))
    assert OVERCLAIM in pre, (
        "the pinned blob does not carry the overclaim, so the guard above is "
        "not testing the sentence this file says it removed")
    # BY VALUE, on the narrowing's own axis: the pre-fix sentence is an
    # ASSERTION, so it survives a quote-stripping sweep. If this ever stops
    # holding, the repair's doc grew quotation marks where it had a claim and
    # `_unquoted` would be hiding it.
    assert OVERCLAIM in _unquoted(pre), (
        "the pinned pre-fix section carries the phrase only inside quotation "
        "marks, so it is not the asserting artefact this control claims: %s"
        % pre[:400])
    assert "shares one magnitude" not in pre.lower(), (
        "the pinned blob already carries the repair, so it is not the pre-fix "
        "artefact")
