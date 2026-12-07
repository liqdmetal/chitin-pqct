"""Pins for `docs/EC_PQ_REPRESENTATION.md` (roadmap P4: compare, do not equate).

WHY THIS EXISTS
---------------
The roadmap item is "Compare EC and PQ representations **without claiming
equivalence**." The second half is the one that fails quietly. A document full of
byte counts invites a reader to infer that 1,952 bytes and 33 bytes are the same
kind of object at different scales, and nothing about a table of lengths prevents
him from doing it.

So this file holds two separate things shut:

1. **The numbers.** Every size in the document's table is re-derived here from
   the live code -- `pqct.authorization` and `pqct.recovery` re-export the
   `pqcrypto` constants, so a dependency bump that changes a size breaks this
   pin instead of silently dating the document. `cryptography` produces the EC
   figures. A document that states a figure the code does not is a document that
   is wrong, not one that is old.

2. **The claim.** A census refuses any sentence in the document that asserts an
   equivalence, and it distinguishes an ASSERTION from a DENIAL -- because the
   document's entire first section is made of denials ("No security equivalence",
   "No interchangeable encoding"), and a rule that flagged those would force the
   author to delete the very sentences that make the document honest. That
   distinction is the whole design, and both arms are controlled below: a planted
   assertion must be caught, a planted denial must pass.

WHAT IS DELIBERATELY NOT PINNED
-------------------------------
No timing or cost assertion. The document says verify/sign/keygen cost is
UNMEASURED, and a flaky timing assertion is a broken instrument. And no claim
that ML-DSA is "constant-time" -- it is third-party code and unmeasured here,
which the roadmap's side-channel item already states.
"""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pqct import authorization as auth  # noqa: E402
from pqct import recovery as rec  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(ROOT, "docs", "EC_PQ_REPRESENTATION.md")


def _doc_text():
    with open(DOC, encoding="utf-8") as fh:
        return fh.read()


# --------------------------------------------------------------- table reading


def _row(text, prefix):
    """The cells of the first markdown table row whose first cell starts with `prefix`."""
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if cells and cells[0].startswith(prefix):
            return cells
    raise AssertionError("no table row starting %r in the document" % prefix)


def _ints_in(cell):
    """Every integer written in a cell, ignoring thousands separators."""
    return [int(m.replace(",", "")) for m in re.findall(r"\d[\d,]*", cell)]


# ------------------------------------------------------- representation sizes


def test_the_ml_dsa_65_row_states_the_size_the_code_exports():
    """The PQ signature row must equal the tree's own constants, not a spec table."""
    cells = _row(_doc_text(), "ML-DSA-65")
    pk, sk, sig = cells[1], cells[2], cells[3]
    assert _ints_in(pk)[0] == auth.PUBLIC_KEY_SIZE, (
        "the document says ML-DSA-65 pk=%s, the code exports %d"
        % (pk, auth.PUBLIC_KEY_SIZE))
    assert _ints_in(sk)[0] == auth.SECRET_KEY_SIZE, (
        "the document says ML-DSA-65 sk=%s, the code exports %d"
        % (sk, auth.SECRET_KEY_SIZE))
    assert _ints_in(sig)[0] == auth.SIGNATURE_SIZE, (
        "the document says ML-DSA-65 sig=%s, the code exports %d"
        % (sig, auth.SIGNATURE_SIZE))


def test_the_ml_kem_768_row_states_the_size_the_code_exports():
    """The recovery KEM row must equal the tree's constants too."""
    cells = _row(_doc_text(), "ML-KEM-768")
    assert _ints_in(cells[1])[0] == rec.PUBLIC_KEY_SIZE, cells
    assert _ints_in(cells[2])[0] == rec.SECRET_KEY_SIZE, cells
    assert _ints_in(cells[3])[0] == rec.KEM_CIPHERTEXT_SIZE, cells
    assert _ints_in(cells[4])[0] == rec.SHARED_SECRET_SIZE, cells


def test_the_ed25519_row_states_the_size_the_library_produces():
    """The EC row is measured here, so the harness is the evidence."""
    from cryptography.hazmat.primitives.asymmetric import ed25519
    k = ed25519.Ed25519PrivateKey.generate()
    pk = len(k.public_key().public_bytes_raw())
    sig = len(k.sign(b"probe"))

    cells = _row(_doc_text(), "Ed25519")
    assert _ints_in(cells[1])[0] == pk, (cells, pk)
    assert _ints_in(cells[3])[0] == sig, (cells, sig)


def test_ml_dsa_signature_length_is_fixed_as_the_document_claims():
    """The document says 'fixed'. One observed length over many keys proves it."""
    lengths = set()
    for i in range(40):
        kp = auth.generate_keypair()
        lengths.add(len(auth.sign_authorization(kp.secret, b"m%d" % i)))
    assert lengths == {auth.SIGNATURE_SIZE}, (
        "ML-DSA-65 signature length varied (%r); the document calls it fixed and "
        "a fixed-length claim that is false is worse than no claim, because a "
        "decoder may read it by offset" % (sorted(lengths),))


def test_ecdsa_der_signature_length_is_variable_as_the_document_claims():
    """The structural difference that changes what a parser may assume.

    Variable-ness is the claim, so a single observed length fails this arm. The
    document's exact range is NOT compared for equality against this sample: a
    small sample legitimately misses a rare length (an earlier draft of the doc
    stated 70-72 from 300 signatures and the true floor was 69), so the pin is
    that every length measured here falls INSIDE the documented range and that
    the documented range sits inside the range the DER structure permits.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    p = ec.generate_private_key(ec.SECP256K1())
    lengths = {len(p.sign(b"m%d" % i, ec.ECDSA(hashes.SHA256())))
               for i in range(2000)}
    assert len(lengths) > 1, (
        "ECDSA-DER produced one length here (%r), so the document's 'variable' "
        "claim is unreproduced by this harness" % (sorted(lengths),))

    cells = _row(_doc_text(), "secp256k1")
    stated = [n for n in _ints_in(cells[3]) if n > 40]
    assert len(stated) == 2, (
        "the document no longer states a length RANGE for ECDSA-DER: %r" % (stated,))
    lo, hi = stated

    # r/s are minimal big-endian integers: 32 bytes, 33 with a leading 0x00 when
    # the high bit is set, and fewer when the top byte is zero. A DER signature
    # is 6 + len(r) + len(s). So the structure permits 6+31+31=68 to 6+33+33=72.
    assert 68 <= lo <= hi <= 72, (
        "the document states %d-%d, which the DER structure cannot produce "
        "(6+rlen+slen with rlen,slen in 31..33 gives 68..72)" % (lo, hi))
    assert min(lengths) >= lo and max(lengths) <= hi, (
        "this run measured %d-%d, outside the documented %d-%d, so the document "
        "understates the range a decoder must accept"
        % (min(lengths), max(lengths), lo, hi))


def test_the_documented_ecdsa_floor_is_not_a_guess():
    """The 68 floor is justified by the structure, not by whoever ran the sample.

    A decoder written against "the signature is at least 69 bytes" fails on the
    rare short case exactly as one written against 70 does. This arm pins that
    the document keeps the short case in view rather than rounding it to the
    common lengths.

    THE FLOOR WAS 69 UNTIL 2026-12-21 AND 69 WAS ITSELF A SAMPLE ARTEFACT, which
    this arm could not see because it only checked that SOME number was present.
    Both r and s minimally encode to 31 bytes with probability ~2^-16 each, so
    the joint case is ~2^-16 per signature: a 20,000-signature sample expects
    0.3 occurrences and regularly sees none. The sibling arm above caught it by
    measuring 68 on 3 of 40 runs -- a flaky pin is the symptom, and the cause was
    the document, not the sampler. `encode_dss_signature(2**240, 2**240)` is a
    well-formed 68-byte DER pair, so the floor is constructible rather than
    merely probable, and 6+31+31=68 is the structural bound.
    """
    low = _doc_text().lower()
    assert "68–72" in low or "68-72" in low, (
        "the document no longer states the 68-byte floor, so a decoder author "
        "would assume 69 or 70 and fail on the rare short signature")
    assert "2^-16" in low or "2**-16" in low, (
        "the document states the floor without naming why a sample misses it "
        "(both integers on 31 bytes is ~2^-16), which makes the floor look like "
        "a measurement rather than a bound a reader can re-derive")
    assert "31" in low, (
        "the document does not name the 31-byte minimal encoding the floor is "
        "built from, so 6+31+31=68 cannot be checked by a reader")


def test_the_stated_ratio_is_the_arithmetic_of_the_two_measured_lengths():
    """51.7x must be 3309/64, not a remembered figure."""
    text = _doc_text()
    m = re.search(r"([\d.]+)x\s*$\s*|([\d.]+)x\s+larger", text, re.M)
    assert m, "the document no longer states a size ratio"
    stated = float(m.group(1) or m.group(2))
    want = round(auth.SIGNATURE_SIZE / 64.0, 1)   # 64 = Ed25519 sig, measured above
    assert stated == want, (
        "the document states %.1fx; %d/%d computes %.1fx"
        % (stated, auth.SIGNATURE_SIZE, 64, want))


# ------------------------------------------------------------------- the claim

#: Words that assert a relation between the two families. A sentence carrying one
#: of these is a CLAIM unless it is negated.
CLAIM_WORDS = ("equivalent", "equivalence", "interchangeable", "substitutable",
               "convertible", "same security", "equally secure", "as strong as",
               "better than", "stronger than")

#: Negation markers. A sentence containing one of these is DENYING the relation,
#: which is what the document's whole first section does on purpose.
NEGATIONS = ("not", "no ", "no-", "never", "nothing", "none", "neither",
             "cannot", "without", "nor ", "unmeasured", "undecided")


def _assertive_sentences(text):
    """Sentences that assert an EC/PQ relation without denying it."""
    out = []
    for raw in re.split(r"(?<=[.!?])\s+", text):
        s = raw.strip()
        if not s:
            continue
        low = s.lower()
        if not any(w in low for w in CLAIM_WORDS):
            continue
        if any(n in low for n in NEGATIONS):
            continue
        out.append(s)
    return out


def test_the_document_asserts_no_ec_pq_equivalence():
    """The roadmap's second half, held by a census rather than by good intent."""
    offenders = _assertive_sentences(_doc_text())
    assert not offenders, (
        "the document asserts an EC/PQ relation without denying it: %r. "
        "docs/ROADMAP.md P4 asks for a comparison WITHOUT an equivalence claim, "
        "and no reduction between a lattice assumption and the discrete "
        "logarithm exists in either direction." % (offenders,))


def test_the_document_states_each_denial_it_needs():
    """A census that only forbids would pass on an empty file."""
    low = _doc_text().lower()
    for needed in ("no security equivalence", "no interchangeable encoding",
                   "no substitutability"):
        assert needed in low, (
            "the document no longer states %r, so the census above would pass "
            "by the section having been deleted rather than by the claim having "
            "been avoided" % needed)


def test_a_planted_assertion_is_caught():
    """CONTROL: the census can see a claim it should reject."""
    planted = ("An ML-DSA-65 key is equivalent to an Ed25519 key for this "
               "purpose.")
    assert _assertive_sentences(planted), (
        "the census did not flag a plainly positive equivalence claim, so the "
        "guard above is vacuous")


def test_a_planted_denial_is_not_caught():
    """CONTROL: the census must not force the honest sentences to be deleted."""
    denial = "There is no security equivalence between the two families."
    assert not _assertive_sentences(denial), (
        "the census flagged a denial, so the document's own first section would "
        "have to be removed to make the guard pass -- which is the expensive "
        "direction for a guard to fail in")


def test_the_census_reaches_the_whole_document():
    """CONTROL: a census that reads a truncated text cannot police it."""
    text = _doc_text()
    assert len(text) > 2000, "the document shrank to %d bytes" % len(text)
    # The final section must be inside what the census reads, or a claim could
    # be appended past the end of the walk and never inspected.
    last_heading = text.rstrip().splitlines()[-1]
    assert text.count("## 6. Open") == 1, (
        "the document's last section heading is missing or duplicated, so this "
        "reach check is measuring nothing")
    assert "Open" in last_heading or "claim" in text[-400:] or \
        "denial" in text[-400:], last_heading


# ------------------------------------------------ the numbers are not invented


def test_a_wrong_number_in_the_document_would_be_caught():
    """CONTROL on the size pins: they fail by VALUE, not by the row's absence."""
    text = _doc_text()
    broken = text.replace("| 1952 B |", "| 1953 B |", 1)
    assert broken != text, "the fixture did not change the document"

    cells = _row(broken, "ML-DSA-65")
    assert _ints_in(cells[1])[0] != auth.PUBLIC_KEY_SIZE, (
        "a deliberately wrong size still compared equal, so the pin cannot fail "
        "by value and bounds nothing")


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))


# ------------------------------------------- the floor pin has a failing control


PRE_FIX_DOC_BLOB = "ceb8228b7e8d4ff8f6733c687582c4c6710ad2f0"


def _pre_fix_doc():
    """The document as it shipped before the 68-byte correction.

    A pin that only ever reads the CURRENT file cannot show it would have caught
    the old wording -- it is green either way, which is this repo's standing
    "a guard with no failing control may be vacuous" class. So the control reads
    the pre-fix blob by VALUE from git and demands the arms fail against it.
    """
    import subprocess
    out = subprocess.run(["git", "cat-file", "blob", PRE_FIX_DOC_BLOB],
                         cwd=ROOT, capture_output=True)
    assert out.returncode == 0, (
        "cannot read the pinned pre-fix doc blob: %s"
        % out.stderr.decode("utf-8", "replace")[:200])
    text = out.stdout.decode("utf-8")
    assert text, "git returned no bytes for the pinned blob"
    return text


def test_control_the_floor_arms_fail_against_the_69_byte_document():
    """CONTROL: the three arms above must all bite on the pre-fix text."""
    old = _pre_fix_doc().lower()

    # Guard against the pin silently acquiring the fix.
    assert "68–72" not in old and "68-72" not in old, (
        "the pinned blob already states the 68 floor, so this control proves "
        "nothing about what it catches")
    assert "69-7" in old or "69–7" in old, (
        "the pinned blob does not carry the 69 floor this control exists to "
        "catch, so it is not the pre-fix document")

    # Arm 1 bites: the old document stated 69, not 68.
    assert not ("68–72" in old or "68-72" in old), "arm 1 would have passed"
    # Arm 2 bites: the old document justified 69 by the leading-zero story
    # rather than naming the ~2^-16 rate a sample misses.
    assert "2^-16" not in old and "2**-16" not in old, (
        "the old text already named 2^-16, so the rate arm was not new")
    # Arm 3 bites: the old document never named the 31-byte minimal encoding.
    assert "31" not in old, (
        "the old text already named the 31-byte encoding, so arm 3 was not "
        "what caught the floor")

    # And the value itself, read off the secp256k1 ROW rather than the whole
    # document: my first version asserted `"68" not in old`, which fails on
    # "ML-KEM-768" and measures the string, not the floor.
    row = [ln for ln in old.splitlines() if ln.strip().startswith("| secp256k1")]
    assert row, "the pinned document has no secp256k1 row"
    cells = row[0]
    assert "69" in cells, "the pre-fix row does not carry the 69 floor"
    assert "68" not in cells, "the pre-fix row already states 68, so it is not pre-fix"
