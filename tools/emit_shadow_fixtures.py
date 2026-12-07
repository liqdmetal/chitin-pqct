#!/usr/bin/env python
"""Emit shadow-mode fixtures for the Rust noumenon-pqct shadow annex.

Mirrors tools/emit_rust_vectors.py (same key/params/distribution/prover) but
binds the statement to a transfer context (sender || recipient || nonce) with
the node's canonical derivation, so the Rust shadow verifier can attach the
envelope to a real block annex and verify end-to-end:

    statement = sha3_256("noumenon-pqct-shadow-v1" || sender(20) || recipient(20) || nonce_le64)

Produced: JSON schema `pqct-shadow-fixtures-v1` consumed by
crates/noumenon-pqct/src/shadow_fixtures.rs (committed into the Noumenon
worktree at crates/noumenon-pqct/tests/golden/shadow_fixtures.json).

Run from the chitin-pqct repo root:
    python tools/emit_shadow_fixtures.py [output.json]
"""

import base64
import hashlib
import json
import sys
from decimal import Decimal
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.hmc import HMCKey
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol5 import (
    Protocol5Proof,
    Protocol5Parameters,
    protocol5_params_for_lambdas,
)
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.ring_commitment import RingElement, ToyParameters
from pqct.transaction_proof import (
    PublicTransactionProof,
    prove_transaction,
    verify_public_transaction,
)

SCHEMA_VERSION = "pqct-shadow-fixtures-v1"
DOMAIN = b"noumenon-pqct-shadow-v1"


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def ring_to_list(elem: RingElement) -> list:
    return list(elem.coeffs)


def vec_to_list(vec) -> list:
    return [ring_to_list(e) for e in vec]


def matrix_to_list(mat) -> list:
    return [vec_to_list(row) for row in mat]


def key_to_dict(key: HMCKey) -> dict:
    return {
        "gr": matrix_to_list(key.G_r),
        "gm": matrix_to_list(key.G_m),
    }


def p1_params_to_dict(p1: RingProtocol1Parameters) -> dict:
    return {
        "challenge_weight": p1.challenge_weight,
        "challenge_coefficient_bound": p1.challenge_coefficient_bound,
        "g_bound": str(p1.g_bound),
        "zg_bound": str(p1.zg_bound),
        "zb_bound": str(p1.zb_bound),
        "max_vectors": p1.max_vectors,
        "challenge_domain": b64(p1.challenge_domain),
    }


def p5_params_to_dict(p5: Protocol5Parameters) -> dict:
    return {
        "p": p5.p, "w": p5.w, "k": p5.k, "B": p5.B, "m": p5.m, "d": p5.d,
        "phi2": str(p5.phi2), "phi3": str(p5.phi3),
        "omega_l1": p5.omega_l1, "account_count": p5.account_count,
        "f_bound": str(p5.f_bound), "z_bound": str(p5.z_bound),
        "challenge_domain": b64(p5.challenge_domain),
    }


def p1_proof_to_dict(proof) -> dict:
    return {
        "commitment_e": vec_to_list(proof.commitment_e),
        "commitment_f": vec_to_list(proof.commitment_f),
        "commitment_g": vec_to_list(proof.commitment_g),
        "responses_g": [vec_to_list(row) for row in proof.responses_g],
        "response_zg": vec_to_list(proof.response_zg),
        "response_zb": vec_to_list(proof.response_zb),
    }


def p5_proof_to_dict(proof: Protocol5Proof) -> dict:
    return {
        "commitment_d": vec_to_list(proof.commitment_d),
        "response_tail": vec_to_list(proof.response_tail),
        "response_z": vec_to_list(proof.response_z),
    }


def make_public_proof(proof_result):
    return PublicTransactionProof(
        bit_width=proof_result.bit_width,
        bit_commitments=proof_result.bit_commitments,
        binary_proofs=tuple(r.proof for r in proof_result.binary_proofs),
        conservation=proof_result.conservation.proof,
        signs=tuple(a.sign for a in proof_result.amounts),
    )


def transfer_statement(sender: bytes, recipient: bytes, nonce: int) -> bytes:
    h = hashlib.sha3_256()
    h.update(DOMAIN)
    h.update(sender)
    h.update(recipient)
    h.update(nonce.to_bytes(8, "little"))
    return h.digest()


def main():
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("logs/shadow-fixtures.json")
    # Optional context overrides so the node-side fixture set can bind the
    # same proof shape to real node addresses (e.g. ALICE/BOB/nonce 0):
    #   python tools/emit_shadow_fixtures.py OUT [sender_hex] [recipient_hex] [nonce]
    sender_hex = sys.argv[2] if len(sys.argv) > 2 else "aa" * 20
    recipient_hex = sys.argv[3] if len(sys.argv) > 3 else "bb" * 20
    nonce = int(sys.argv[4]) if len(sys.argv) > 4 else 42
    # Optional annex outputs for the node shadow-mode tests (same envelope
    # shape, per-entry index-aligned with a block's transactions):
    #   python tools/emit_shadow_fixtures.py OUT [sender] [recipient] [nonce] \
    #       [annex_honest.json] [annex_tampered.json]
    annex_honest_path = sys.argv[5] if len(sys.argv) > 5 else None
    annex_tampered_path = sys.argv[6] if len(sys.argv) > 6 else None

    params = ToyParameters(n=8, q=12289, k=1)
    seed = b"rust-vector-key"
    bit_width, m = 5, 1
    key = generate_hmc_key(seed, params, m, bit_width)
    distribution = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
    p1_params = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=4, challenge_coefficient_bound=2,
        B=1, p=2, k=bit_width, m=m, d=params.n, phi1=2, phi2=8,
    )

    sender = bytes.fromhex(sender_hex)
    recipient = bytes.fromhex(recipient_hex)
    assert len(sender) == 20 and len(recipient) == 20, "sender/recipient must be 20 bytes"
    stmt = transfer_statement(sender, recipient, nonce)

    def make_proof(amounts, statement):
        signs = tuple(a.sign for a in amounts)
        p5 = protocol5_params_for_lambdas(
            signs, p=2, w=4, k=bit_width, B=1, m=m, d=params.n,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )
        result = prove_transaction(
            seed=b"rust-vector-prove", statement=statement, key=key,
            amounts=amounts, bit_width=bit_width, distribution=distribution,
            p1_params=p1_params, p5=p5,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )
        return result, p5

    def envelope(proof, p5, statement):
        pub = make_public_proof(proof)
        return {
            "bit_width": pub.bit_width,
            "signs": list(pub.signs),
            "bit_commitments": [vec_to_list(row) for row in pub.bit_commitments],
            "binary_proofs": [p1_proof_to_dict(p) for p in pub.binary_proofs],
            "conservation": p5_proof_to_dict(pub.conservation),
        }

    fixtures = []

    def add_fixture(name, pub, p5, statement, expected_accepted, note=""):
        # Cross-check: the Python verifier must agree with what we tell Rust
        # to expect for this exact statement.
        verdict = verify_public_transaction(
            statement=statement, key=key, proof=pub,
            p1_params=p1_params, p5=p5,
        )
        assert verdict.accepted == expected_accepted, (
            f"fixture {name}: Python verdict {verdict.accepted} != expected {expected_accepted}"
        )
        fixtures.append({
            "name": name,
            "sender": b64(sender),
            "recipient": b64(recipient),
            "nonce": nonce,
            "statement": b64(statement),
            "expected_accepted": expected_accepted,
            "note": note,
            "p5_params": p5_params_to_dict(p5),
            "bit_width": pub.bit_width,
            "signs": list(pub.signs),
            "bit_commitments": [vec_to_list(row) for row in pub.bit_commitments],
            "binary_proofs": [p1_proof_to_dict(p) for p in pub.binary_proofs],
            "conservation": p5_proof_to_dict(pub.conservation),
        })

    # 1. honest transfer, statement bound to the canonical context.
    amounts1 = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1))
    proof1, p5_1 = make_proof(amounts1, stmt)
    pub1 = make_public_proof(proof1)
    add_fixture("honest_3_amounts", pub1, p5_1, stmt, True,
                "conserved +10+6-16, statement = canonical transfer statement")

    # 2. detached statement: valid proof but bound to different bytes.
    add_fixture("detached_statement", pub1, p5_1, b"rust-vector-statement", False,
                "proof bound to another statement (attacker swaps context)")

    # 3. replayed nonce: envelope carries the nonce-42 statement but the chain
    #    context is nonce 43 (the node re-derives the statement from the tx).
    stmt_other = transfer_statement(sender, recipient, nonce + 1)
    add_fixture("wrong_nonce", pub1, p5_1, stmt_other, False,
                "statement bound to nonce 43 (env says 42)")

    # 4. tampered Protocol 1 proof: proof[1] := proof[0].
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width,
        bit_commitments=pub1.bit_commitments,
        binary_proofs=(pub1.binary_proofs[0], pub1.binary_proofs[0], pub1.binary_proofs[2]),
        conservation=pub1.conservation,
        signs=pub1.signs,
    )
    add_fixture("tampered_p1_proof", pub_mut, p5_1, stmt, False,
                "binary_proofs[1]:=proofs[0]")

    # 5. swapped public commitments.
    commits_swapped = list(pub1.bit_commitments)
    commits_swapped[0], commits_swapped[1] = commits_swapped[1], commits_swapped[0]
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width,
        bit_commitments=tuple(commits_swapped),
        binary_proofs=pub1.binary_proofs,
        conservation=pub1.conservation,
        signs=pub1.signs,
    )
    add_fixture("swapped_commitments", pub_mut, p5_1, stmt, False,
                "bit_commitments[0]<->[1]")

    # 6. sign mismatch: signs all +1, proof built for + + -.
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width,
        bit_commitments=pub1.bit_commitments,
        binary_proofs=pub1.binary_proofs,
        conservation=pub1.conservation,
        signs=(1, 1, 1),
    )
    add_fixture("sign_mismatch", pub_mut, p5_1, stmt, False,
                "signs=(1,1,1) vs proof lambdas (1,1,-1)")

    # 7. perturbed commitments: add unit ring element to each commitment element.
    unit = RingElement.from_coeffs((1,) + (0,) * (params.n - 1), params)
    perturbed = tuple(
        tuple(e.add(unit) for e in row) for row in pub1.bit_commitments
    )
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width,
        bit_commitments=perturbed,
        binary_proofs=pub1.binary_proofs,
        conservation=pub1.conservation,
        signs=pub1.signs,
    )
    add_fixture("perturbed_commitments", pub_mut, p5_1, stmt, False,
                "each commitment element +1")

    # 8. dropped proof (binary_proofs[:2]).
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width,
        bit_commitments=pub1.bit_commitments,
        binary_proofs=pub1.binary_proofs[:2],
        conservation=pub1.conservation,
        signs=pub1.signs,
    )
    add_fixture("dropped_proof", pub_mut, p5_1, stmt, False,
                "binary_proofs[:2]")

    # 9. wrong bit width.
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width - 1,
        bit_commitments=pub1.bit_commitments,
        binary_proofs=pub1.binary_proofs,
        conservation=pub1.conservation,
        signs=pub1.signs,
    )
    add_fixture("wrong_bit_width", pub_mut, p5_1, stmt, False,
                "bit_width=k-1")

    doc = {
        "schema": SCHEMA_VERSION,
        "toy_params": {"n": params.n, "q": params.q, "k": params.k},
        "key": key_to_dict(key),
        "p1_params": p1_params_to_dict(p1_params),
        "note": (
            "Shadow-mode fixtures: public proof envelopes bound to a transfer "
            "context via sha3_256('noumenon-pqct-shadow-v1' || sender || "
            "recipient || nonce_le64). The Rust node verifier must accept the "
            "honest case, reject detached/wrong-nonce/tampered cases, and "
            "never make the outcome consensus-binding."
        ),
        "fixtures": fixtures,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    # The sibling emitter writes its document; this one used to only mkdir the
    # parent and then silently drop the fixtures, so a caller saw exit 0 and no
    # file. Write it before the optional annex outputs.
    out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(fixtures)} fixtures to {out_path}")

    def annex_doc(names, note):
        return {
            "schema": "pqct-shadow-annex-v1",
            "toy_params": {"n": params.n, "q": params.q, "k": params.k},
            "key": key_to_dict(key),
            "p1_params": p1_params_to_dict(p1_params),
            "note": note,
            "fixtures": [f for f in fixtures if f["name"] in names],
        }

    if annex_honest_path:
        Path(annex_honest_path).write_text(
            json.dumps(annex_doc(["honest_3_amounts"],
                                 "Honest annex: one accepted transfer proof."), indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote honest annex to {annex_honest_path}")
    if annex_tampered_path:
        Path(annex_tampered_path).write_text(
            json.dumps(annex_doc(["wrong_nonce"],
                                 "Tampered annex: statement bound to a nonce the transaction does not have."), indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote tampered annex to {annex_tampered_path}")


if __name__ == "__main__":
    main()
