"""Campaign 13's NINE BOUNDARY REFUSALS: eight pinned, and four of them do not
merely accept -- they move the failure to a place the caller cannot attribute.

WHY THIS FILE EXISTS
--------------------
`tools/mutate_protocol1_sampling.py` applies 27 mutants to
`pqct/protocol1_sampling.py` and MEASURED 2026-12-09: 7 killed, 19 survived,
1 hung, SCORE 0.269. The nineteen survivors were split into three groups on the
record, and the NINE in the boundary group were described as ones "whose callers
reject the input earlier, so testing them means testing at the boundary":

    gaussian_accepts_a_negative_tail
    gaussian_accepts_a_zero_sigma
    xof_accepts_an_empty_seed
    xof_read_accepts_a_negative_count
    uniform_bounded_accepts_a_zero_bound
    sample_box_accepts_a_negative_bound
    gaussian_sample_count_is_not_checked
    ring_vector_accepts_a_short_value_list
    ringwise_accepts_a_partial_block      <- pinned in the algebra file

`ringwise_accepts_a_partial_block` was closed with the comparison/algebra group.
These eight are the rest of that group, and the sentence above was a PREDICTION
about what the mutants would do. The measurement says it was half right, and the
half it got wrong is the finding.

NAME DRIFT, CORRECTED HERE
--------------------------
`docs/ROADMAP.md` called two of these `gaussian_accepts_negative_tail` and
`gaussian_accepts_zero_sigma`. The campaign file spells them
`gaussian_accepts_a_negative_tail` and `gaussian_accepts_a_zero_sigma`. MEASURED
2026-12-10: the roadmap's spellings occur ZERO times in the campaign tool, so a
reader following the roadmap's name could not find the mutant it names. The
roadmap is corrected in the same commit as this pin.

WHAT WAS ACTUALLY MEASURED, at `719aa5d`
----------------------------------------
Shipped behaviour, all eight, one call each:

    FiniteDiscreteGaussian(Decimal(1), -1)      SamplingError  sigma must be
                                                                positive and
                                                                tail nonnegative
    FiniteDiscreteGaussian(Decimal(0), 4)       SamplingError  (same message)
    XofByteSource(b"")                          SamplingError  seed cannot be
                                                                empty
    XofByteSource(b"x"*32).read(-1)             SamplingError  byte count cannot
                                                                be negative
    _uniform_bounded(src, 0)                    SamplingError  uniform bound
                                                                must be positive
    sample_box(src, 2, bound=-1)                SamplingError  box dimensions and
                                                                bound must be
                                                                nonnegative
    sample_gaussian(src, gauss, -1)             SamplingError  Gaussian sample
                                                                count cannot be
                                                                negative
    _ring_vector([1, 2], params, 1)             SamplingError  ring-vector
                                                                coefficient
                                                                count mismatch

Every one is a `SamplingError`, i.e. an error the sampler's own callers can catch
by one name. That is the property at stake, and it is not the property "nothing
bad happens downstream".

THE MUTANTS SPLIT THREE WAYS, NOT ONE
-------------------------------------
FOUR ACCEPT SILENTLY -- the refusal is simply gone:

    gaussian_accepts_a_negative_tail   -> a FiniteDiscreteGaussian(sigma=1,
                                          tail=-1) is CONSTRUCTED, with an empty
                                          support: a sampler that can return no
                                          value at all
    xof_accepts_an_empty_seed          -> XofByteSource(b"") is constructed; the
                                          docstring's own reason stands, that the
                                          seed is the only entropy and every
                                          source then shares one stream
    xof_read_accepts_a_negative_count  -> read(-1) returns b"", the while loop's
                                          test being trivially false, so a caller
                                          gets silence instead of an error
    gaussian_sample_count_is_not_checked -> sample_gaussian(..., -1) returns ()
                                          because range() over a negative is
                                          empty

THREE RAISE A DIFFERENT, UNNAMED-BY-THE-SAMPLER FAILURE -- the guard's real job is
to keep the error at the call site, and these are the arms that prove it:

    gaussian_accepts_a_zero_sigma      -> decimal.DivisionByZero from
                                          `Decimal(2) * sigma * sigma` in the
                                          denominator, i.e. a bare decimal
                                          exception escaping a sampling call
    uniform_bounded_accepts_a_zero_bound -> ZeroDivisionError from
                                          `modulus % bound`, an integer modulo by
                                          zero, from inside the rejection loop
    ring_vector_accepts_a_short_value_list -> EncodingError "wrong coefficient
                                          count" from RingElement.from_coeffs
                                          one frame down, so the length mismatch
                                          is reported by the RING rather than by
                                          the sampler that was asked for a vector

ONE RAISES THE RIGHT CLASS WITH THE WRONG SUBJECT -- the subtlest of the eight:

    sample_box_accepts_a_negative_bound -> the mutant deletes `or bound < 0` from
                                          sample_box, and the negative bound
                                          reaches `_uniform_bounded` as
                                          -1, which refuses it with "uniform
                                          bound must be positive". A SamplingError
                                          is raised, so a test asserting only "it
                                          raises SamplingError" passes -- but it
                                          names the MODULUS to a caller who passed
                                          a BOX, two frames below the mistake.

That last one is why "it still raises" is not the assertion. Every arm below
asserts the SHIPPED message at the SHIPPED call site, and requires the mutant to
differ BY VALUE: either it returns, or it raises a different exception class, or
it raises the shipped class measured at a different call site.

WHY NOT ASSERT ON THE ABSENCE OF A CRASH: a mutant that turns a named refusal into
a `ZeroDivisionError` is not "safe", and a test that only required "no value came
back" would score it as pinned. The distinction is the whole subject of this file.

Nothing here asserts a distribution or a timing bound -- the distributional and
the algebra pins own those. Every arm is deterministic: fixed seeds, fixed
operands, exception types and messages compared by value.
"""
import sys
import types
import unittest
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pqct import protocol1_sampling as P                              # noqa: E402

SOURCE = (Path(__file__).resolve().parents[1]
          / "pqct" / "protocol1_sampling.py").read_text(encoding="utf-8")

GAUSSIAN_GUARD = "if self.sigma <= 0 or self.tail < 0:"
READ_GUARD = ('if count < 0:\n'
              '            raise SamplingError("byte count cannot be negative")')
GAUSS_COUNT_GUARD = ('if count < 0:\n'
                     '        raise SamplingError("Gaussian sample count cannot '
                     'be negative")')


def _mutant(name, old, new):
    """Apply the campaign's own replacement string to the real source, in memory.

    Executed inside the `pqct` package so the module's relative imports resolve
    to the same objects the shipped module uses. FIRST DRAFT EXECUTED IT AS A
    TOP-LEVEL MODULE AND DIED ON `ImportError: attempted relative import with no
    known parent package` -- which is the difference between a pin that measures
    a mutant and a pin that measures an import error.
    """
    assert SOURCE.count(old) == 1, (
        "%s: the replacement target occurs %d times, not once -- the campaign's "
        "premise has moved and this arm measures nothing"
        % (name, SOURCE.count(old)))
    module = types.ModuleType("pqct.mutant_" + name)
    module.__file__ = "<mutant %s>" % name
    module.__package__ = "pqct"
    sys.modules[module.__name__] = module
    exec(compile(SOURCE.replace(old, new), module.__file__, "exec"),
         module.__dict__)
    return module


def _outcome(call):
    """(value, None) or (None, exception instance) -- never a bare pass."""
    try:
        return call(), None
    except BaseException as exc:                       # noqa: BLE001
        return None, exc


def _gauss(sigma=1, tail=4):
    return P.FiniteDiscreteGaussian(Decimal(sigma), tail)


def _src(seed=b"\x01" * 32):
    return P.XofByteSource(seed)


# --------------------------------------------------------------------------- #
# 1. the shipped refusals, one arm each, asserted by message
# --------------------------------------------------------------------------- #

class TheShippedCodeRefusesAllEight(unittest.TestCase):
    """Eight named refusals. These are the arms a mutant has to break."""

    def _refuses(self, call, fragment):
        value, exc = _outcome(call)
        self.assertIsNone(value, "the shipped code RETURNED %r instead of "
                                 "refusing" % (value,))
        self.assertIsInstance(exc, P.SamplingError,
                              "the shipped code raised %s, not SamplingError"
                              % type(exc).__name__)
        self.assertIn(fragment, str(exc))

    def test_a_negative_tail_is_refused(self):
        self._refuses(lambda: _gauss(1, -1), "tail nonnegative")

    def test_a_zero_sigma_is_refused(self):
        self._refuses(lambda: _gauss(0, 4), "sigma must be positive")

    def test_an_empty_seed_is_refused(self):
        self._refuses(lambda: _src(b""), "seed cannot be empty")

    def test_a_negative_byte_count_is_refused(self):
        self._refuses(lambda: _src().read(-1), "byte count cannot be negative")

    def test_a_zero_bound_is_refused(self):
        self._refuses(lambda: P._uniform_bounded(_src(), 0),
                      "uniform bound must be positive")

    def test_a_negative_box_bound_is_refused(self):
        self._refuses(lambda: P.sample_box(_src(), 2, -1),
                      "box dimensions and bound must be nonnegative")

    def test_a_negative_gaussian_count_is_refused(self):
        self._refuses(lambda: P.sample_gaussian(_src(), _gauss(), -1),
                      "Gaussian sample count cannot be negative")

    def test_a_short_value_list_is_refused(self):
        self._refuses(
            lambda: P._ring_vector([1, 2], P.ToyParameters(), 1),
            "ring-vector coefficient count mismatch")


# --------------------------------------------------------------------------- #
# 2. the four that accept silently
# --------------------------------------------------------------------------- #

class TheFourThatAcceptSilently(unittest.TestCase):
    """The refusal is gone: a well-formed-looking object comes back."""

    def test_negative_tail_builds_a_gaussian_with_no_support(self):
        mutant = _mutant("negative_tail", GAUSSIAN_GUARD, "if self.sigma <= 0:")
        gauss = mutant.FiniteDiscreteGaussian(Decimal(1), -1)
        # Measured: it CONSTRUCTS. Its support is range(-(-1), -1+1) = range(1,0)
        # = empty, so the object can return no sample at all and nothing raised.
        self.assertEqual(gauss.tail, -1)
        self.assertEqual(len(gauss._weights), 0,
                         "the mutant's support is not empty, so this arm is not "
                         "measuring the degenerate sampler it describes")

    def test_empty_seed_builds_a_source(self):
        mutant = _mutant("empty_seed", "if not seed:", "if False:")
        source = mutant.XofByteSource(b"")
        # Two 'independent' sources from one empty seed produce one stream.
        self.assertEqual(source.read(8),
                         mutant.XofByteSource(b"").read(8))

    def test_negative_byte_count_returns_nothing(self):
        mutant = _mutant("negative_count", READ_GUARD,
                         READ_GUARD.replace("if count < 0:", "if False:"))
        value = mutant.XofByteSource(b"x" * 32).read(-1)
        self.assertEqual(value, b"",
                         "silence, not an error: the while loop's test is false "
                         "at once and the caller gets an empty buffer")

    def test_negative_gaussian_count_returns_an_empty_tuple(self):
        mutant = _mutant("gauss_count", GAUSS_COUNT_GUARD,
                         GAUSS_COUNT_GUARD.replace("if count < 0:", "if False:"))
        value = mutant.sample_gaussian(
            mutant.XofByteSource(b"x" * 32),
            mutant.FiniteDiscreteGaussian(Decimal(1), 4), -1)
        self.assertEqual(value, (),
                         "range() over a negative count yields nothing, so a "
                         "caller pairing this with another vector gets a silent "
                         "length mismatch one level up")


# --------------------------------------------------------------------------- #
# 3. the three that move the failure class -- the arms that matter most
# --------------------------------------------------------------------------- #

class TheThreeThatMoveTheFailureOutOfTheCallersReach(unittest.TestCase):
    """The named refusal becomes an exception the sampler's callers never catch.

    The roadmap predicted these would "reject the input earlier". Measured, the
    guard is the ONLY thing keeping the failure inside `SamplingError`; delete it
    and a bare decimal / integer exception escapes a sampling call.
    """

    def test_zero_sigma_becomes_a_decimal_division_by_zero(self):
        mutant = _mutant("zero_sigma", GAUSSIAN_GUARD,
                         "if self.tail < 0:")
        value, exc = _outcome(
            lambda: mutant.FiniteDiscreteGaussian(Decimal(0), 4))
        self.assertIsNone(value)
        self.assertEqual(type(exc).__name__, "DivisionByZero",
                         "expected the decimal failure the mutant produces, got "
                         "%r" % (exc,))
        self.assertNotIsInstance(exc, P.SamplingError,
                                 "a SamplingError means the sampler still refused "
                                 "and this arm measures nothing")

    def test_zero_bound_becomes_an_integer_modulo_by_zero(self):
        mutant = _mutant("zero_bound", "if bound <= 0:", "if bound < 0:")
        value, exc = _outcome(
            lambda: mutant._uniform_bounded(mutant.XofByteSource(b"x" * 32), 0))
        self.assertIsNone(value)
        self.assertIsInstance(exc, ZeroDivisionError,
                              "expected integer modulo by zero, got %r" % (exc,))
        self.assertNotIsInstance(exc, P.SamplingError)

    def test_a_short_value_list_is_reported_by_the_ring_not_the_sampler(self):
        mutant = _mutant("short_values",
                         "if width < 0 or len(values) != width * params.n:",
                         "if width < 0:")
        value, exc = _outcome(
            lambda: mutant._ring_vector([1, 2], mutant.ToyParameters(), 1))
        self.assertIsNone(value)
        self.assertNotIsInstance(exc, P.SamplingError,
                                 "the sampler still refused, so this arm does not "
                                 "measure the displaced failure")
        # Measured: RingElement.from_coeffs raises EncodingError one frame down.
        self.assertEqual(type(exc).__name__, "EncodingError")
        self.assertIn("coefficient count", str(exc))


# --------------------------------------------------------------------------- #
# 4. the one that keeps the class and loses the subject
# --------------------------------------------------------------------------- #

class TheOneThatKeepsTheClassAndNamesTheWrongThing(unittest.TestCase):
    """`sample_box`'s guard is what makes the error name the BOX.

    This is the arm that stops "it still raises SamplingError" from standing in
    for coverage: the mutant raises the right CLASS from the wrong FRAME, about
    the wrong SUBJECT.
    """

    def test_the_mutant_still_raises_samplingerror_but_about_the_bound(self):
        mutant = _mutant("box_negative_bound",
                         "if count < 0 or bound < 0:", "if count < 0:")
        value, exc = _outcome(
            lambda: mutant.sample_box(mutant.XofByteSource(b"x" * 32), 2, -1))
        self.assertIsNone(value)
        # COMPARED BY NAME, NOT BY IDENTITY. Each mutant module execs its own copy
        # of the source, so it carries its own `SamplingError` CLASS OBJECT --
        # `isinstance(exc, P.SamplingError)` is False for a mutant exception even
        # though both are named SamplingError and both subclass ValueError.
        # (Caught by running: the first draft asserted identity and reported the
        # mutant as having changed the exception class when it had not.)
        self.assertEqual(type(exc).__name__, "SamplingError",
                         "the mutant was expected to keep the class")
        self.assertIsInstance(exc, ValueError)
        self.assertIn("uniform bound must be positive", str(exc),
                      "the mutant was expected to name the bound")
        self.assertNotIn("box", str(exc).lower(),
                         "if the mutant's message names the BOX then the guard "
                         "under test is not the one that was deleted")

    def test_the_positive_control_is_the_shipped_message_at_the_shipped_site(self):
        """Same class NAME, same call, DIFFERENT words -- that is the whole pin."""
        _value, shipped = _outcome(lambda: P.sample_box(_src(), 2, -1))
        mutant = _mutant("box_negative_bound_control",
                         "if count < 0 or bound < 0:", "if count < 0:")
        _value, mutated = _outcome(
            lambda: mutant.sample_box(mutant.XofByteSource(b"x" * 32), 2, -1))
        self.assertEqual(type(shipped).__name__, type(mutated).__name__,
                         "the premise of this pair is that both raise the SAME "
                         "class name; if that changed, the pair tests nothing")
        self.assertNotEqual(str(shipped), str(mutated),
                            "the two messages are identical, so deleting the "
                            "guard changed nothing observable and the guard is "
                            "not load-bearing")


# --------------------------------------------------------------------------- #
# 5. the mutation apparatus itself
# --------------------------------------------------------------------------- #

class TheMutantsAreRealDifferences(unittest.TestCase):
    """A pin over mutants is vacuous if the mutant is the shipped module."""

    def test_every_replacement_actually_splices(self):
        """A mutant must CHANGE the source, asserted by measuring the splice.

        The first draft asserted the mutant's text was absent from the shipped
        source. That is wrong: `if count < 0:` legitimately appears TWICE in this
        module (read() and sample_gaussian()), so its presence proves nothing --
        the assertion failed on a correct mutant. A splice is proven by replacing
        a UNIQUE multi-line target and requiring the result to differ.
        """
        pairs = [
            (GAUSSIAN_GUARD, "if self.sigma <= 0:"),
            (GAUSSIAN_GUARD, "if self.tail < 0:"),
            ("if not seed:", "if False:"),
            (READ_GUARD, READ_GUARD.replace("if count < 0:", "if False:")),
            ("if bound <= 0:", "if bound < 0:"),
            ("if count < 0 or bound < 0:", "if count < 0:"),
            (GAUSS_COUNT_GUARD,
             GAUSS_COUNT_GUARD.replace("if count < 0:", "if False:")),
            ("if width < 0 or len(values) != width * params.n:",
             "if width < 0:"),
        ]
        for old, new in pairs:
            self.assertNotEqual(old, new, "a no-op 'mutation' proves nothing")
            self.assertEqual(SOURCE.count(old), 1,
                             "the target %r occurs %d times, so the replacement "
                             "is not the single splice this pin assumes"
                             % (old, SOURCE.count(old)))
            spliced = SOURCE.replace(old, new)
            self.assertNotEqual(spliced, SOURCE,
                                "the replacement left the source unchanged: %r"
                                % (new,))
            self.assertEqual(len(spliced) + len(old) - len(new), len(SOURCE),
                             "the splice changed more than the target")

    def test_a_mutant_module_differs_from_the_shipped_one(self):
        mutant = _mutant("difference_probe", "if not seed:", "if False:")
        self.assertIsNot(mutant.XofByteSource, P.XofByteSource)
        self.assertEqual(P.XofByteSource.__module__, "pqct.protocol1_sampling")


if __name__ == "__main__":
    unittest.main()
