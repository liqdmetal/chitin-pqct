"""describe() promised measured numbers; the nonce claim was a bare literal.

THE DEFECT
----------
`pqct/recovery.py::describe()` opens with this promise:

    "Every number here is measured in this environment, not quoted from a spec
     document"

and `nonce_transmitted` was neither measured nor derived -- it was the literal
`False`, written into the dict and asserted back by
`tests/test_recovery.py::test_describe_matches_the_library` (`is False`).

A literal cannot notice the day the payload layout changes underneath it. The
claim it means is "the wire budget includes no nonce", which is arithmetic over
`PAYLOAD_SIZE` and the four size constants -- and that arithmetic was nowhere in
the tree. Measure it: let the payload start carrying a nonce and describe()
still says `nonce_transmitted: False` while reporting `nonce_bytes: 12`, i.e. it
would tell a second implementation that a 12-byte field it must transmit is not
transmitted. Every note it built would fail to open, and the document that exists
to make a second implementation possible would be the reason.

THE SECOND HALF, found while measuring the first
------------------------------------------------
`describe()` stated the KDF domain (`"kdf": "SHAKE256, domain
CHITIN-RECOVERY-KDF-V1"`) and did NOT state `NONCE_DOMAIN`
(`b"CHITIN-RECOVERY-NONCE-V1"`), though `_nonce_for` derives the AEAD nonce
through exactly that domain. So a second implementation could derive the AEAD key
and could not derive the nonce, which means it could not open a single payload --
and the only guidance on offer was `nonce_transmitted: False`, which says the
nonce is not the missing piece. The constant was in the module and unreachable
from the record.

`describe()`'s own docstring says it exists "so a second implementation can be
built". Deriving half the key material and stating none of the nonce recipe is a
record that cannot serve its stated purpose.

WHAT IS ASSERTED
----------------
  * `nonce_transmitted` is DERIVED: an AST check that its value node is a
    comparison over the size constants, not a `Constant`. A literal fails.
  * `nonce_derivation` exists and names the `NONCE_DOMAIN` that `_nonce_for`
    actually uses, read from the module rather than restated.
  * the two agree: the record's stated nonce length is `NONCE_SIZE`, and the
    domain it names is the domain the code derives through.

CONTROLS (must pass on BOTH trees)
----------------------------------
  * `test_control_the_claim_is_still_false_here` -- the derived value is `False`
    on this tree, so the fix did not flip the answer.
  * `test_control_a_payload_carrying_a_nonce_flips_the_claim` -- the derivation is
    LIVE: with `PAYLOAD_SIZE` including the nonce, the expression must yield True.
    This is the arm that proves the claim is arithmetic and not a reworded
    literal. It evaluates the record's own expression source, so it goes red if
    anyone puts a `False` back.
  * `test_control_the_kdf_domain_was_already_stated` -- the half that was correct
    stays correct, so this commit is additive.
"""

import ast
import inspect
import unittest

from pqct import recovery as R


def describe_ast():
    return ast.parse(inspect.getsource(R.describe).strip())


def describe_dict_node():
    """The literal dict describe() returns."""
    for node in ast.walk(describe_ast()):
        if isinstance(node, ast.Dict) and node.keys:
            names = [k.value for k in node.keys
                     if isinstance(k, ast.Constant) and isinstance(k.value, str)]
            if 'algorithm' in names:
                return node
    raise AssertionError('describe() no longer returns a literal dict')


def value_node_for(field):
    node = describe_dict_node()
    for key, value in zip(node.keys, node.values):
        if isinstance(key, ast.Constant) and key.value == field:
            return value
    return None


# ---------------------------------------------------------------- the guards

class TheNonceClaimIsDerivedNotAssertedTests(unittest.TestCase):
    """Red on the pre-fix tree: the value was a bare Constant."""

    def test_nonce_transmitted_is_not_a_bare_literal(self):
        """The pin. `False` was a Constant and nothing could check it."""
        node = value_node_for('nonce_transmitted')
        self.assertIsNotNone(node, 'describe() no longer states '
                                   'nonce_transmitted at all')
        self.assertNotIsInstance(
            node, ast.Constant,
            'nonce_transmitted is a bare literal again (%r). A literal cannot '
            'notice the payload layout changing, so describe() would report '
            '"no nonce on the wire" beside a payload that carries one -- the '
            'exact pair the docstring promises is measured.'
            % (ast.dump(node),))

    def test_nonce_transmitted_is_arithmetic_over_the_size_constants(self):
        """It must READ the sizes, not merely avoid being a Constant."""
        node = value_node_for('nonce_transmitted')
        self.assertIsNotNone(node)
        names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
        needed = {'PAYLOAD_SIZE', 'NONCE_SIZE'}
        missing = needed - names
        self.assertEqual(
            missing, set(),
            'the claim does not mention %s, so it is not derived from the wire '
            'budget it describes; it reads only %r'
            % (sorted(missing), sorted(names)))

    def test_the_record_states_the_nonce_derivation(self):
        """Red on the pre-fix tree: key absent."""
        described = R.describe()
        self.assertIn(
            'nonce_derivation', described,
            'describe() states the AEAD nonce length and not the domain it is '
            'derived through, so a second implementation built from this record '
            'cannot derive the nonce and cannot open a payload. NONCE_DOMAIN '
            'is a module constant and was unreachable from the record.')

    def test_the_stated_domain_is_the_one_the_code_derives_through(self):
        """Read the domain from the module, not from the prose."""
        text = R.describe()['nonce_derivation']
        self.assertIn(
            R.NONCE_DOMAIN.decode(), text,
            'the record names a nonce domain that is not the one _nonce_for '
            'uses (%r); a recipe that differs from the code is worse than none'
            % (R.NONCE_DOMAIN,))

    def test_the_stated_nonce_length_is_the_one_the_code_derives(self):
        """`NONCE_SIZE` is the length; the record must not round or restate."""
        text = R.describe()['nonce_derivation']
        self.assertIn(
            str(R.NONCE_SIZE), text,
            'the record does not state the %d-byte length the code derives'
            % (R.NONCE_SIZE,))

    def test_the_derivation_is_not_the_kdf(self):
        """Two domains, two inputs. One string for both would be a silent reuse.

        The key and the nonce are derived from the same (shared secret, note id)
        pair through DIFFERENT domains. A record that named one domain for both
        would tell an implementer to derive them identically, which is a
        catastrophic (key, nonce) reuse -- the thing `_nonce_for`'s docstring
        says the fresh-per-note key exists to prevent.
        """
        described = R.describe()
        self.assertIn('kdf', described)
        self.assertNotEqual(
            R.KDF_DOMAIN, R.NONCE_DOMAIN,
            'the KDF and nonce domains are identical in the module, so the '
            'record cannot distinguish them and neither can an implementer')
        self.assertIn(R.KDF_DOMAIN.decode(), described['kdf'])
        self.assertIn(R.NONCE_DOMAIN.decode(), described['nonce_derivation'])
        self.assertNotIn(
            R.NONCE_DOMAIN.decode(), described['kdf'],
            'the kdf line now names the NONCE domain, which would derive the '
            'key and the nonce identically')


    def test_the_claim_flips_when_the_payload_carries_a_nonce(self):
        """The derivation is LIVE, not a reworded literal.

        Evaluate the record's own expression with PAYLOAD_SIZE redefined to
        include the nonce. A `False` literal left in place would stay False and
        this arm fails -- which is what makes the guard non-vacuous.

        GUARD, not control: it fails on the pre-fix tree by construction (a
        Constant cannot flip), so calling it a control would be the
        "control wearing a guard's name" defect this lane keeps finding.
        """
        node = value_node_for('nonce_transmitted')
        self.assertIsNotNone(node)
        expr = ast.Expression(body=node)
        ast.fix_missing_locations(expr)
        # the sizes the expression names, with the payload made to carry a nonce
        env = {
            'PAYLOAD_SIZE': (R.KEM_CIPHERTEXT_SIZE + R.AMOUNT_BYTES
                             + R.TAG_SIZE + R.NONCE_SIZE),
            'KEM_CIPHERTEXT_SIZE': R.KEM_CIPHERTEXT_SIZE,
            'AMOUNT_BYTES': R.AMOUNT_BYTES,
            'TAG_SIZE': R.TAG_SIZE,
            'NONCE_SIZE': R.NONCE_SIZE,
        }
        flipped = eval(compile(expr, '<describe>', 'eval'), {'__builtins__': {}},
                       env)  # noqa: S307 - evaluating the module's own expression
        self.assertIs(
            flipped, True,
            'a payload that includes the nonce still reports '
            'nonce_transmitted = %r, so the claim is not derived from the wire '
            'budget at all' % (flipped,))


# ------------------------------------------------------------------- controls

class TheFixDidNotChangeTheAnswerTests(unittest.TestCase):
    """Controls: green on BOTH trees, so the fix is additive and live."""

    def test_control_the_claim_is_still_false_here(self):
        """The answer is unchanged: this payload carries no nonce."""
        self.assertIs(
            R.describe()['nonce_transmitted'], False,
            'the derived claim is not False for this payload, so the '
            'derivation changed the answer rather than the reason')

    def test_control_the_real_sizes_still_yield_false(self):
        """Same expression, real constants: the two arms differ only in input."""
        node = value_node_for('nonce_transmitted')
        expr = ast.Expression(body=node)
        ast.fix_missing_locations(expr)
        env = {
            'PAYLOAD_SIZE': R.PAYLOAD_SIZE,
            'KEM_CIPHERTEXT_SIZE': R.KEM_CIPHERTEXT_SIZE,
            'AMOUNT_BYTES': R.AMOUNT_BYTES,
            'TAG_SIZE': R.TAG_SIZE,
            'NONCE_SIZE': R.NONCE_SIZE,
        }
        real = eval(compile(expr, '<describe>', 'eval'), {'__builtins__': {}},
                    env)  # noqa: S307
        self.assertIs(real, False,
                      'the expression does not yield False on the real payload '
                      'sizes, so describe() contradicts RecoveryPayload')

    def test_control_the_kdf_domain_was_already_stated(self):
        """The correct half stays correct: this commit is additive."""
        self.assertIn('kdf', R.describe())
        self.assertIn(R.KDF_DOMAIN.decode(), R.describe()['kdf'])

    def test_control_a_real_payload_still_opens(self):
        """End to end, so the record is not describing a broken payload."""
        import os
        note_id = os.urandom(32)
        kp = R.generate_keypair()
        payload = R.seal(kp.public, 1234, note_id)
        self.assertEqual(len(payload.encode()), R.PAYLOAD_SIZE)
        self.assertEqual(R.open_payload(kp.secret, payload, note_id), 1234)


if __name__ == '__main__':
    unittest.main()
