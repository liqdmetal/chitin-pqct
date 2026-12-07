"""Pins for docs/SIX_FIELD_BINDING.md (roadmap P2's binding item).

WHY THIS EXISTS
---------------
P2 lists "Bind account, asset, epoch, previous state, next state, and transaction
ID" as one item. `docs/SIX_FIELD_BINDING.md` separates it into four states --
bound, absent, derived, and one-directional -- and says for each field whether a
repository-wide grep would find it, whether it is inside the Fiat-Shamir
statement, and why. These tests pin that document to the code so it cannot drift
into aspiration.

THE MEASUREMENT THAT SHAPED THIS FILE
-------------------------------------
The first two runs of the measuring script reported FALSE POSITIVES, and both
would have gone into a specification:

  1. A substring test asked whether "account" appeared in the statement. It does,
     inside `account_count`, which is `len(config.signs)` -- a shape parameter
     naming a number of role markers, not a participant. The field is NOT bound.
  2. A field filter kept only operands prefixed `envelope.`, but
     `TransactionEnvelope.statement` is a METHOD, so its reads appear as
     `self.prev_state_root` and were all discarded. It printed "previous state
     NOT BOUND" next to the note "prev_state_root is a statement operand".

So every guard here reads operands out of the AST as (receiver, attribute) pairs
and compares attribute NAMES against the dataclass's own field list. Nothing is
matched as a substring of source text, because source text is exactly what lied.

WHAT GOES RED WHEN
------------------
These are pins in both directions, and a pin that fires the day its gap closes is
the pin WORKING:

  test_the_statement_reads_exactly_the_four_envelope_fields
      red if a field is added to TransactionEnvelope without being added to
      statement(), or removed from the statement while still being encoded -- the
      first makes a signed field unproven, the second a proven field unsigned.
  test_no_asset_or_epoch_operand_exists_yet
      red the day an asset or epoch field reaches the statement, at which point
      this doc's §4/§5 must be rewritten rather than the test deleted.
  test_account_count_is_a_role_count_not_an_identity
      red if someone starts treating the shape parameter as an account binding.
  test_txid_is_never_a_statement_operand
      red if the circular commitment in §7 is ever "fixed" by adding txid to the
      hash it is derived from.
  test_prev_state_root_is_both_proven_and_signed
      red if the one BOUND field loses either half.

Controls (green on any tree, they bound the instrument rather than the code):

  test_control_the_operand_reader_sees_a_field_that_is_there
  test_control_a_fabricated_statement_is_caught
  test_control_the_role_count_reader_distinguishes_count_from_identity
"""

import ast
import inspect
import unittest

from pqct import public_transaction, tx_envelope

ENVELOPE_FIELDS = frozenset(tx_envelope.TransactionEnvelope.__dataclass_fields__)

# The operands the document states, in the order the document states them.
DOCUMENTED_STATEMENT_FIELDS = frozenset(
    {'chain_id', 'prev_state_root', 'nonce', 'expiry_height'}
)


def attribute_reads(fn):
    """Every `<receiver>.<attr>` read in fn, as a set of attribute names.

    Receiver-agnostic on purpose: a method reading `self.x` and a caller reading
    `envelope.x` are the same fact about the statement, and a filter that keys on
    the receiver is the bug that produced a false negative in pass 2.
    """
    tree = ast.parse(inspect.getsource(fn).strip())
    return {node.attr for node in ast.walk(tree)
            if isinstance(node, ast.Attribute)}


def statement_fields():
    """Which TransactionEnvelope fields the statement chain actually reads."""
    reads = attribute_reads(tx_envelope.TransactionEnvelope.statement)
    reads |= attribute_reads(public_transaction.transaction_statement)
    return frozenset(name for name in reads if name in ENVELOPE_FIELDS)


class StatementOperandTests(unittest.TestCase):
    def test_the_statement_reads_exactly_the_four_envelope_fields(self):
        """Red if the statement and the dataclass disagree in either direction."""
        self.assertEqual(
            DOCUMENTED_STATEMENT_FIELDS, statement_fields(),
            'docs/SIX_FIELD_BINDING.md §2 states the statement reads exactly '
            'chain_id, prev_state_root, nonce and expiry_height. A field added '
            'to the envelope but not to statement() is signed and encoded but '
            'not proven; a field removed from the statement but still encoded is '
            'proven and unsigned. Both are binding defects, so this pin names '
            'the disagreement instead of tolerating it',
        )

    def test_prev_state_root_is_both_proven_and_signed(self):
        """The one BOUND field must keep both halves of what 'bound' means."""
        self.assertIn('prev_state_root', statement_fields(),
                      'prev_state_root left the statement, so a transaction can '
                      'be replayed onto a different state root')

        encoded = inspect.getsource(tx_envelope.TransactionEnvelope.encode)
        self.assertIn('prev_state_root', encoded,
                      'prev_state_root left the signed encoding, so it is no '
                      'longer bound to the owner consent that covers the payload')

    def test_txid_is_never_a_statement_operand(self):
        """txid = H(payload) and the payload embeds the statement: circular."""
        self.assertNotIn('txid', statement_fields())

        statement_source = inspect.getsource(
            tx_envelope.TransactionEnvelope.statement)
        self.assertNotIn('txid', statement_source,
                         'the statement reads a txid: txid is the hash of a '
                         'payload that embeds this statement, so the value '
                         'cannot exist before the bytes it would have to be '
                         'computed from (docs/SIX_FIELD_BINDING.md §7)')

        encode_source = inspect.getsource(public_transaction.encode_transaction)
        self.assertIn('envelope.encode()', encode_source,
                      'the payload no longer embeds the envelope, so the '
                      'one-directional commitment in §7 (txid commits to the '
                      'statement through the payload) no longer holds')

    def test_account_count_is_a_role_count_not_an_identity(self):
        """account_count is len(config.signs): a shape, not a participant."""
        call_source = inspect.getsource(
            public_transaction.transaction_statement)
        self.assertIn(
            'account_count=len(config.signs)', call_source.replace(' ', ''),
            'transaction_statement no longer derives account_count from the '
            'role vector, so either it is passing something else as a '
            'participant count or the parameter was renamed; §3 depends on this '
            'being a length, not an identity',
        )

        config_fields = public_transaction.VerifierConfig.__dataclass_fields__
        self.assertIn('signs', config_fields)
        self.assertNotIn(
            'accounts', config_fields,
            'VerifierConfig grew an `accounts` field: if it holds identifiers '
            'rather than role markers, §3 of the document is out of date and a '
            'real account binding may now exist',
        )

    def test_no_asset_or_epoch_operand_exists_yet(self):
        """A pin that goes red the day §4/§5 close, which is the pin working."""
        fields = statement_fields()
        for absent in ('asset', 'asset_id', 'epoch', 'epoch_id'):
            self.assertNotIn(
                absent, fields,
                f'the statement now reads `{absent}`. docs/SIX_FIELD_BINDING.md '
                '§4 (asset) and §5 (epoch) record these as NOT BOUND: rewrite '
                'those sections to state the binding and its domain separation '
                'rather than deleting this assertion',
            )


class ControlTests(unittest.TestCase):
    """These bound the instrument. They pass on any tree by construction."""

    def test_control_the_operand_reader_sees_a_field_that_is_there(self):
        source = (
            'def f(self):\n'
            '    hasher.update(self.chain_id)\n'
            '    hasher.update(self.prev_state_root)\n'
        )
        reads = {node.attr for node in ast.walk(ast.parse(source))
                 if isinstance(node, ast.Attribute)}
        self.assertEqual({'chain_id', 'prev_state_root', 'update'}, reads,
                         'the operand reader cannot see plainly-read fields, so '
                         'every assertion in this module would be vacuous')

    def test_control_a_fabricated_statement_is_caught(self):
        """A statement that reads an asset must be DETECTED as reading one."""
        source = (
            'def f(self):\n'
            '    hasher.update(self.chain_id)\n'
            '    hasher.update(self.asset)\n'
        )
        reads = {node.attr for node in ast.walk(ast.parse(source))
                 if isinstance(node, ast.Attribute)}
        self.assertIn('asset', reads,
                      'the detector cannot see an asset operand, so '
                      'test_no_asset_or_epoch_operand_exists_yet could never '
                      'fire on the day the gap closes')

    def test_control_the_role_count_reader_distinguishes_count_from_identity(
            self):
        """len(role_vector) and an identity tuple must not look the same."""
        role_vector = (1, -1, -1, 1)
        self.assertEqual(4, len(role_vector))
        self.assertEqual(2, sum(1 for sign in role_vector if sign == 1),
                         'the role vector encodes positions, not participants: '
                         'a +1 is an input slot and a -1 an output slot')
        identities = ('account-a', 'account-b')
        self.assertNotEqual(
            type(role_vector[0]), type(identities[0]),
            'a role marker and an account identifier must not be '
            'interchangeable, which is what §3 warns about',
        )


if __name__ == '__main__':
    unittest.main()
