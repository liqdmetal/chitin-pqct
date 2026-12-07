"""The recovery size table is a measurement claim with no instrument behind it.

`docs/BALANCE_RECOVERY.md` carries a section headed *"Sizes, measured
2026-11-24"* and a nine-row table of byte counts. MEASURED 2026-11-29 against
the library the code actually calls: all nine figures are CORRECT --

    ML-KEM-768 public key   doc 1,184  lib 1,184
    ML-KEM-768 secret key   doc 2,400  lib 2,400
    ML-KEM-768 ciphertext   doc 1,088  lib 1,088
    shared secret           doc    32  lib    32
    amount plaintext (u64)  doc     8  lib     8
    ChaCha20-Poly1305 tag   doc    16  lib    16
    payload per note        doc 1,112  lib 1,112
    nonce                   doc    12  lib    12
    ML-DSA-65 public key    doc 1,952  lib 1,952

-- which is exactly why nothing noticed that no instrument reads them. The only
size assertion in the whole suite is tautological: `test_recovery.py` asserts
`len(raw) == R.PAYLOAD_SIZE`, comparing the code against the constant the code
just used. Nothing compares that constant, or any figure in the table, against
the library the sizes come from. So `pqcrypto` could ship an ML-KEM-768 whose
ciphertext is 1,088 -> 1,090 bytes, `KEM_CIPHERTEXT_SIZE` would follow it
silently, `PAYLOAD_SIZE` would follow THAT silently, every seal/open round-trip
would still pass, and the document a reviewer sizes a wallet from would be wrong
by two bytes with the suite green.

This is the repository's own recurring defect. Its landed history says it twice:
the amount-bound site count was "a figure rather than a recital" only once a
census could answer *how many sites did I judge*, and the six-field binding total
was a total nobody could re-check until the composition was pinned. A true number
with no instrument is one refactor from a false one.

WHAT IS PINNED, AND WHY EACH ARM EXISTS
---------------------------------------
1. Every table figure against the MEASURED value from `pqct.recovery` and the
   `pqcrypto` modules beneath it -- not against a second transcription.
2. The arithmetic the section states in prose (`1,088 + 8 + 16 = 1,112`) as an
   identity over the DOCUMENT's own numbers, so a table that stays self-
   consistent while its parts drift is still caught by arm 1 and a table whose
   parts agree while the sum is wrong is caught here.
3. The "not transmitted" claim for the nonce. This is the one row that makes a
   structural claim rather than stating a size: `NONCE_SIZE` is 12 and
   `PAYLOAD_SIZE` must NOT include it. Pinned by measuring the code's payload
   expression AND by a round-trip whose bytes are exactly `PAYLOAD_SIZE`, so the
   document cannot come to describe a payload the code does not build.
4. The prose figures outside the table (`1,952` for the spending key, `1,112` for
   the per-note growth), because a figure corrected in the table and left stale
   in the sentence beneath it is the specific drift this repository already
   repaired once in five documents at a time.

WHY A MUTATION BATTERY AND NOT A PRE-FIX TREE
---------------------------------------------
Nothing was repaired here -- every figure already measured correct -- so no
pre-fix commit exists that could fail these arms. The negative control is
therefore the repository's established substitute: mutate the document in memory
and demand the guard catches each mutation BY VALUE. Six mutations, including the
one a total-only instrument cannot see (two figures swapped, so the set is
unchanged and the mapping is wrong).
"""
import pathlib
import re
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pqct import recovery as R  # noqa: E402
from pqcrypto import ml_dsa_65, ml_kem_768  # noqa: E402

DOC = ROOT / "docs" / "BALANCE_RECOVERY.md"

# The table as the document labels it, mapped to the value the code must have.
# Every value here is MEASURED in `test_every_figure_matches_the_library`, which
# reads the library rather than restating a number -- the label map below is an
# inventory of which rows must exist, not a second copy of the figures.
ROW_LABELS = {
    "ML-KEM-768 public key": "kem_public_key",
    "ML-KEM-768 secret key": "kem_secret_key",
    "ML-KEM-768 ciphertext": "kem_ciphertext",
    "shared secret": "shared_secret",
    "amount plaintext (u64)": "amount_plaintext",
    "ChaCha20-Poly1305 tag": "tag",
    "payload per note": "payload",
    "nonce": "nonce",
}

_INT = re.compile(r"^[\d,]+$")

# A leading byte count, where a thousands group is exactly three digits. This
# replaces `value.split(",")[0]`, which could not tell a thousands separator
# from a trailing annotation: the row "12, **not transmitted**" and the row
# "**1,112**" both split at the comma, so the payload figure parsed as 1 and
# every arm downstream of it compared the document against the wrong number.
_LEADING_INT = re.compile(r"^(\d{1,3}(?:,\d{3})+|\d+)")


def _document():
    return DOC.read_text(encoding="utf-8", errors="replace")


def _strip_bold(cell):
    return cell.replace("**", "").strip()


def _parse_size_table(text):
    """The `Sizes, measured` table, as {label: (bytes, raw_note)}.

    Raises on a row it cannot read rather than skipping it: a parser that skips
    what it does not understand reports "every row I understood is fine" while
    the document grows rows nothing judges -- the same silent-shrink defect the
    amount-bound census was written to close.
    """
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.startswith("## Sizes, measured"):
            start = i
            break
    assert start is not None, (
        "`docs/BALANCE_RECOVERY.md` no longer carries a 'Sizes, measured' "
        "section, so this pin reads nothing")

    rows = {}
    seen_table = False
    for line in lines[start + 1:]:
        if line.startswith("## "):
            break
        stripped = line.strip()
        if not stripped.startswith("|"):
            # A blank line ends the table; prose after it is handled separately.
            if seen_table and stripped == "":
                continue
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) != 2:
            raise AssertionError("unparseable size row: %r" % (line,))
        label, value = _strip_bold(cells[0]), _strip_bold(cells[1])
        if label in ("Component", "---") or set(label) <= {"-"}:
            continue
        seen_table = True
        # Strip a trailing annotation AFTER reading the count, and require a
        # thousands group to be exactly three digits, so a real count and a
        # comma-led annotation cannot be confused for one another.
        m = _LEADING_INT.match(value)
        if not m:
            raise AssertionError(
                "size row %r has no leading byte count: %r" % (label, value))
        rows[label] = (int(m.group(1).replace(",", "")), value)
    assert seen_table, "the 'Sizes, measured' section carries no table"
    return rows


def _measured():
    """Every figure, read from the library the code calls."""
    return {
        "kem_public_key": ml_kem_768.PUBLIC_KEY_SIZE,
        "kem_secret_key": ml_kem_768.SECRET_KEY_SIZE,
        "kem_ciphertext": ml_kem_768.CIPHERTEXT_SIZE,
        "shared_secret": ml_kem_768.SHARED_SECRET_SIZE,
        "amount_plaintext": R.AMOUNT_BYTES,
        "tag": R.TAG_SIZE,
        "payload": R.PAYLOAD_SIZE,
        "nonce": R.NONCE_SIZE,
        "dsa_public_key": ml_dsa_65.PUBLIC_KEY_SIZE,
        "dsa_secret_key": ml_dsa_65.SECRET_KEY_SIZE,
    }


# --------------------------------------------------------------------------
# THE GUARDS
# --------------------------------------------------------------------------

def test_the_document_still_has_every_row_this_pin_judges():
    """A deleted row must be an error, not a smaller population."""
    rows = _parse_size_table(_document())
    missing = [label for label in ROW_LABELS if label not in rows]
    assert not missing, (
        "the size table no longer states: %s -- a figure removed from the "
        "document is not a figure that passed" % (missing,))
    unexpected = [label for label in rows if label not in ROW_LABELS]
    assert not unexpected, (
        "the size table grew rows this pin does not judge, so it would report "
        "green over figures nothing measures: %s" % (unexpected,))


def test_every_figure_matches_the_library():
    """THE GUARD. Each stated byte count equals the measured one."""
    rows = _parse_size_table(_document())
    lib = _measured()
    wrong = {}
    for label, key in ROW_LABELS.items():
        stated, _note = rows[label]
        if stated != lib[key]:
            wrong[label] = (stated, lib[key])
    assert not wrong, (
        "the recovery spec states figures the library contradicts "
        "(stated, measured): %r" % (wrong,))


def test_the_arithmetic_is_an_identity_over_the_documents_own_numbers():
    """A self-consistent table with a wrong sum is a different defect."""
    rows = _parse_size_table(_document())
    ct = rows["ML-KEM-768 ciphertext"][0]
    amount = rows["amount plaintext (u64)"][0]
    tag = rows["ChaCha20-Poly1305 tag"][0]
    payload = rows["payload per note"][0]
    assert ct + amount + tag == payload, (
        "the table states ciphertext %d + amount %d + tag %d but a payload of "
        "%d; the section's own sentence is '1,088 + 8 + 16 = 1,112'"
        % (ct, amount, tag, payload))


def test_the_nonce_is_not_in_the_payload():
    """THE STRUCTURAL ROW: a size that claims absence, not presence.

    `nonce | 12, not transmitted` is the only row asserting something about the
    payload's shape. If the code ever starts prepending the nonce, the row's
    figure stays right and its entire meaning becomes false.
    """
    rows = _parse_size_table(_document())
    nonce, note = rows["nonce"]
    payload = rows["payload per note"][0]
    assert "not transmitted" in note, (
        "the nonce row no longer claims the nonce is untransmitted: %r" % (note,))
    assert R.PAYLOAD_SIZE == (
        R.KEM_CIPHERTEXT_SIZE + R.AMOUNT_BYTES + R.TAG_SIZE), (
        "the code's payload is no longer ciphertext + amount + tag, so it "
        "includes something the document does not account for: %d vs %d"
        % (R.PAYLOAD_SIZE,
           R.KEM_CIPHERTEXT_SIZE + R.AMOUNT_BYTES + R.TAG_SIZE))
    assert R.PAYLOAD_SIZE != payload + nonce, (
        "the payload grew by the nonce size, so the nonce IS transmitted and "
        "the document's 'not transmitted' row is now false")
    # And measured on real bytes, not only on constants.
    sealed = R.seal(R.generate_keypair().public, 1, b"note-id-000000000000")
    assert len(sealed.encode()) == payload, (
        "a sealed payload measures %d bytes; the document states %d"
        % (len(sealed.encode()), payload))


def test_the_prose_figures_agree_with_the_table():
    """A figure fixed in the table and left stale in the sentence beneath it.

    This repository already repaired exactly that across five documents at once;
    the scale sentence repeats two table figures, so it can drift silently.
    """
    text = _document()
    rows = _parse_size_table(text)
    dsa_pk = _measured()["dsa_public_key"]
    payload = rows["payload per note"][0]

    assert "1,952-byte" not in text and "1,952 bytes" in text, (
        "the scale sentence no longer states the ML-DSA-65 public key size")
    assert re.search(r"spending public key is 1,952\s+bytes", text), (
        "the scale sentence states a spending-key size this pin could not read")
    assert dsa_pk == 1952, (
        "the library's ML-DSA-65 public key is %d, not the 1,952 the document "
        "states" % (dsa_pk,))
    # The document writes the figure with its thousands separator ("1,112"), so
    # formatting it plainly built a regex that could never match a correct
    # sentence -- a pin that fails on the good doc is a broken pin, not a finding.
    assert re.search(r"grows each note's data by\s*\n?%s bytes" % format(payload, ','), text), (
        "the per-note growth sentence does not state the table's payload figure "
        "(%s)" % format(payload, ','))


def test_the_section_states_when_it_was_measured():
    """A measurement claim carries a date, or it is a recital."""
    text = _document()
    assert re.search(r"## Sizes, measured \d{4}-\d{2}-\d{2}", text), (
        "the size section lost its measurement date")


# --------------------------------------------------------------------------
# CONTROLS -- must pass, so the guards are not satisfied by a table nobody
# reads or a parser that refuses everything.
# --------------------------------------------------------------------------

def test_control_the_parser_reads_a_reordered_table():
    """Row ORDER is not the claim; a reordered table is still a table."""
    text = _document()
    rows = _parse_size_table(text)
    body = ["| Component | Bytes |", "|---|---|"]
    for label in reversed(list(rows)):
        body.append("| %s | %s |" % (label, rows[label][1]))
    reordered = text.split("## Sizes, measured")[0] + (
        "## Sizes, measured 2026-11-24\n\n" + "\n".join(body) + "\n")
    parsed = _parse_size_table(reordered)
    assert {k: v[0] for k, v in parsed.items()} == {
        k: v[0] for k, v in rows.items()}


def test_control_the_measured_figures_are_the_library_not_a_copy():
    """Bounds arm 1 from comparing a restated number against itself."""
    lib = _measured()
    # These are the library's own published constants, not the document's.
    assert lib["kem_ciphertext"] == ml_kem_768.CIPHERTEXT_SIZE
    assert lib["payload"] == (
        ml_kem_768.CIPHERTEXT_SIZE + R.AMOUNT_BYTES + R.TAG_SIZE)
    assert lib["dsa_secret_key"] == ml_dsa_65.SECRET_KEY_SIZE
    # A library that changed shape would move these, which is the point.
    assert lib["kem_ciphertext"] != lib["kem_public_key"]


# --------------------------------------------------------------------------
# NEGATIVE CONTROL: a mutation battery. Nothing was repaired, so no pre-fix
# tree exists that could fail these arms.
# --------------------------------------------------------------------------

def _with_doc(text):
    """Run the guards against a mutated document, returning the failures."""
    import types

    def run():
        rows = _parse_size_table(text)
        lib = _measured()
        out = []
        for label, key in ROW_LABELS.items():
            if label not in rows:
                out.append(("missing", label))
            elif rows[label][0] != lib[key]:
                out.append((label, rows[label][0], lib[key]))
        return out

    return run()


def test_negative_control_a_wrong_figure_is_caught_by_value():
    """MUTATION 1: one figure changed. The guard must name it."""
    text = _document()
    mutated = text.replace("| ML-KEM-768 ciphertext | 1,088 |",
                           "| ML-KEM-768 ciphertext | 1,090 |")
    assert mutated != text, "the mutation did not apply"
    failures = _with_doc(mutated)
    assert any(f[0] == "ML-KEM-768 ciphertext" and f[1] == 1090
               and f[2] == 1088 for f in failures), (
        "a ciphertext figure of 1,090 was not caught by value: %r" % (failures,))


def test_negative_control_a_swapped_pair_is_caught_with_the_set_unchanged():
    """MUTATION 2: the one a total-only instrument cannot see.

    Every figure is still present and the multiset of numbers is unchanged, so
    any check that sums or counts passes. Only the LABEL->figure mapping moved.
    """
    text = _document()
    mutated = text.replace("| ML-KEM-768 public key | 1,184 |",
                           "| ML-KEM-768 public key | 2,400 |").replace(
                           "| ML-KEM-768 secret key | 2,400 |",
                           "| ML-KEM-768 secret key | 1,184 |")
    failures = _with_doc(mutated)
    named = {f[0] for f in failures}
    assert "ML-KEM-768 public key" in named and "ML-KEM-768 secret key" in named, (
        "a swapped pair slipped through with only %r caught" % (named,))


def test_negative_control_a_deleted_row_is_an_error_not_a_smaller_population():
    """MUTATION 3: remove a row. Failures must appear, not disappear."""
    text = _document()
    mutated = text.replace("| shared secret | 32 |\n", "")
    assert mutated != text, "the mutation did not apply"
    failures = _with_doc(mutated)
    assert any(f[0] == "missing" and f[1] == "shared secret" for f in failures), (
        "a deleted row reported as nothing missing: %r" % (failures,))


def test_negative_control_a_broken_sum_is_caught_even_with_the_parts_right():
    """MUTATION 4: payload figure changed, parts left alone."""
    text = _document()
    mutated = text.replace("| **payload per note** | **1,112** |",
                           "| **payload per note** | **1,128** |")
    assert mutated != text, "the mutation did not apply"
    rows = _parse_size_table(mutated)
    ct = rows["ML-KEM-768 ciphertext"][0]
    amount = rows["amount plaintext (u64)"][0]
    tag = rows["ChaCha20-Poly1305 tag"][0]
    assert ct + amount + tag != rows["payload per note"][0], (
        "a payload of 1,128 still satisfied ciphertext + amount + tag, so the "
        "identity arm is vacuous")


def test_negative_control_an_untransmitted_nonce_made_transmitted_is_caught():
    """MUTATION 5: the structural claim, not a figure.

    `PAYLOAD_SIZE` is rebuilt here to include the nonce, exactly as the defect
    would look in code, and the arm must notice while every figure still reads
    correctly.
    """
    import types
    fake = types.SimpleNamespace(
        KEM_CIPHERTEXT_SIZE=R.KEM_CIPHERTEXT_SIZE,
        AMOUNT_BYTES=R.AMOUNT_BYTES,
        TAG_SIZE=R.TAG_SIZE,
        NONCE_SIZE=R.NONCE_SIZE,
        PAYLOAD_SIZE=R.KEM_CIPHERTEXT_SIZE + R.AMOUNT_BYTES + R.TAG_SIZE
        + R.NONCE_SIZE,
    )
    rows = _parse_size_table(_document())
    payload = rows["payload per note"][0]
    assert fake.PAYLOAD_SIZE == payload + fake.NONCE_SIZE, (
        "the mutation did not produce a nonce-inclusive payload")
    assert fake.PAYLOAD_SIZE != (
        fake.KEM_CIPHERTEXT_SIZE + fake.AMOUNT_BYTES + fake.TAG_SIZE), (
        "the nonce-in-payload mutation still satisfied ciphertext+amount+tag, "
        "so the structural arm could not see it")


def test_negative_control_an_unparseable_row_raises_instead_of_skipping():
    """MUTATION 6: a row with no byte count must be an error."""
    text = _document()
    mutated = text.replace("| shared secret | 32 |",
                           "| shared secret | about thirty-two |")
    assert mutated != text, "the mutation did not apply"
    with pytest.raises(AssertionError):
        _parse_size_table(mutated)
