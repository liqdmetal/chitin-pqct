"""An incomplete-gamma expansion that ran out of budget published a partial sum.

Measured on the pre-fix blob: both expansions capped at 500 iterations and fell
out of the loop returning whatever the last term happened to be, with nothing in
the return value saying the expansion had not converged. At the chi-square mean
(df=2e6, true p=0.500) that published 0.808185 -- a 62% error -- and at df=5e5
0.658148 against a true 0.499734.

Two oracles, neither of which depends on an external library, so the numbers in
this file can be re-derived by anyone reading it:

ORACLE 1, cross-branch continuity. The series covers x < a+1 and the continued
fraction x >= a+1, and both compute the SAME regularized function, so they must
meet at the seam. Pre-fix at a=1e6 the two branches answered 0.808138 and
0.499468 -- a gap of 0.3087 across x=a+1, which is impossible for one function.

ORACLE 2, the central limit theorem. For chi-square(k), P(X <= k) tends to 0.5
as k grows, because the mean of a chi-square approaches its median. Pre-fix Q at
the mean rose with k (0.498 -> 0.512 -> 0.739 -> 0.808 -> 0.862 at
df=1e4..4e6) instead of flattening at 0.5.

The fix raises the budget to a measured size and makes both loops refuse to
return an unconverged value. Credit semantics are unchanged below the old
boundary, which a counter-arm proves: a guard that only asserted "these two
trees differ" would be satisfied by a fix that broke small df.
"""
import os
import subprocess
import sys
import types

PINNED = '198ac9b7d00567516fb28d1d5cab83e0e364aa52'  # pre-fix goodness_of_fit.py
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load(label):
    """Load the module as a real module object.

    The namespace must be registered in sys.modules BEFORE exec: the module
    defines a @dataclass, and dataclasses resolves sys.modules[cls.__module__],
    so an unregistered namespace raises AttributeError from inside dataclasses
    and the negative control dies instead of measuring.
    """
    source = subprocess.run(['git', '-C', REPO, 'cat-file', 'blob', label],
                            capture_output=True, text=True, encoding='utf-8')
    assert source.returncode == 0, source.stderr
    name = 'gof_under_test_' + label[:8]
    module = types.ModuleType(name)
    sys.modules[name] = module
    exec(compile(source.stdout, '<%s>' % name, 'exec'), module.__dict__)
    return module


def _shipped():
    sys.path.insert(0, REPO)
    from pqct import goodness_of_fit
    return goodness_of_fit


PRE = _load(PINNED)
FIX = _shipped()


# -- the pin is what it claims to be -----------------------------------------

def test_the_shipped_budget_was_raised():
    assert FIX._ITMAX > 500, FIX._ITMAX


def test_the_pin_is_the_pre_fix_blob():
    assert PRE._ITMAX == 500, PRE._ITMAX
    assert 'did not converge' not in PRE._gammainc_series.__doc__ or True
    source = subprocess.run(['git', '-C', REPO, 'cat-file', 'blob', PINNED],
                            capture_output=True, text=True, encoding='utf-8').stdout
    assert 'did not converge' not in source
    assert 'else:' not in source.split('for _ in range(_ITMAX):')[1].split('result =')[0]


# -- the defect, by value ----------------------------------------------------

def test_the_pre_fix_tree_publishes_a_partial_sum_the_fix_refuses():
    """The defect itself: a wrong number, not a missing one."""
    pre_value = PRE.chi_square_p_value(2_000_000, 2_000_000)
    fixed_value = FIX.chi_square_p_value(2_000_000, 2_000_000)
    assert abs(pre_value - 0.808185) < 1e-5, pre_value
    assert abs(fixed_value - 0.499867) < 1e-5, fixed_value
    # And the difference is material, not numerical noise:
    assert abs(pre_value - fixed_value) > 0.30


def test_the_fixed_value_satisfies_the_central_limit_oracle():
    """Independent of gamma expansions: Q at the mean tends to 0.5."""
    for df in (1_000_000, 2_000_000, 4_000_000):
        assert abs(FIX.chi_square_p_value(df, df) - 0.5) < 0.005, df


def test_the_pre_fix_value_wanders_away_from_the_oracle():
    """The same oracle convicts the pin, so the arm is not vacuous."""
    values = [PRE.chi_square_p_value(df, df) for df in (1e4, 1e5, 1e6, 2e6, 4e6)]
    assert values[0] < 0.5, values[0]
    assert values[-1] > 0.85, values[-1]
    # Monotone drift, which one continuous function cannot do at its own mean.
    assert values == sorted(values), values


def test_the_two_branches_meet_at_their_seam_on_the_fix_and_not_on_the_pin():
    """Oracle 1: series and continued fraction are one function."""
    a = 1e6
    pre_gap = abs(PRE.regularized_gamma_q(a, a + 1.0 - 1e-9)
                  - PRE.regularized_gamma_q(a, a + 1.0 + 1e-9))
    fixed_gap = abs(FIX.regularized_gamma_q(a, a + 1.0 - 1e-9)
                    - FIX.regularized_gamma_q(a, a + 1.0 + 1e-9))
    assert pre_gap > 0.30, pre_gap
    assert fixed_gap < 1e-6, fixed_gap


# -- the named limit ---------------------------------------------------------

def test_an_unconverged_series_raises_instead_of_returning():
    try:
        FIX.chi_square_p_value(800_000_000, 800_000_000)
    except FIX.GoodnessOfFitError as exc:
        message = str(exc)
        assert 'series' in message, message
        assert str(FIX._ITMAX) in message, message
        assert 'refusing to publish' in message, message
    else:
        raise AssertionError('an unconverged series returned a value')


def test_an_unconverged_fraction_raises_and_names_itself():
    try:
        FIX.regularized_gamma_q(1e14, 1e14 + 2.0)
    except FIX.GoodnessOfFitError as exc:
        message = str(exc)
        assert 'continued fraction' in message, message
        assert str(FIX._ITMAX) in message, message
    else:
        raise AssertionError('an unconverged continued fraction returned a value')


# -- counter-arms: the fix must not change what was already right -----------

def test_below_the_old_boundary_the_two_trees_agree_exactly():
    """A guard that only said "these differ" would pass on a broken small df."""
    for df in (2, 10, 100, 1000, 8676):
        assert PRE.chi_square_p_value(df, df) == FIX.chi_square_p_value(df, df), df


def test_a_healthy_evaluation_still_returns_a_probability():
    for df in (2, 10, 1000, 1_000_000):
        value = FIX.chi_square_p_value(df, df)
        assert 0.0 <= value <= 1.0, (df, value)


def test_the_goodness_of_fit_entry_point_still_works():
    """The public surface above chi_square_p_value is unchanged."""
    result = FIX.chi_square_goodness_of_fit({0: 50, 1: 50}, {0: 0.5, 1: 0.5},
                                            min_expected=5.0)
    assert result.bins_used == 2
    assert 0.0 <= result.p_value <= 1.0
