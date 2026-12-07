#!/usr/bin/env python
"""Emit golden vectors for the Rust noumenon-pqct verifier cross-check.

Produces JSON with the public data for verify_public_transaction plus the
expected verdict and the expected Fiat-Shamir challenges (zeta, x per
Protocol 1 proof; x for Protocol 5). The Rust verifier must match
Python's accept/reject on every vector and compute byte-identical
challenges.

Run from the chitin-pqct repo root:
    python tools/emit_rust_vectors.py [output.json]
"""

import base64
import json
import sys
from decimal import Decimal
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import (
    RingProtocol1Parameters,
    _derive_zeta,
    _derive_x,
)
from pqct.hmc import HMCKey
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol5 import (
    Protocol5Proof,
    Protocol5Parameters,
    derive_protocol5_challenge,
    protocol5_params_for_lambdas,
)
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.ring_commitment import RingElement, ToyParameters
from pqct.transaction_proof import (
    PublicTransactionProof,
    prove_transaction,
    verify_public_transaction,
)

SCHEMA_VERSION = "pqct-rust-vectors-v1"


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


def compute_expected_challenges(statement, key, proof, p1_params, p5):
    """Compute the Fiat-Shamir challenges the verifier derives for this vector.

    Returns a dict with p1 (list of {zeta, x}) and p5 ({x}), or None for
    challenge fields when dimensions fail (the verifier short-circuits).
    """
    result = {}
    params = key.params

    dimensions_ok = (
        bool(proof.bit_commitments)
        and len(proof.bit_commitments) == len(proof.binary_proofs)
        and len(proof.bit_commitments) == len(proof.signs)
        and all(len(row) == key.ring_rows for row in proof.bit_commitments)
        and proof.bit_width == key.message_width
        and proof.bit_width == p5.k
    )
    signs_consistent = all(
        type(v) is int and v in (-1, 1) for v in proof.signs
    )

    if dimensions_ok:
        p1_challenges = []
        for index, binary_proof in enumerate(proof.binary_proofs):
            stmt_i = statement + b"|amount|" + index.to_bytes(4, "big")
            zeta = _derive_zeta(
                stmt_i, key, key, key, key, (proof.bit_commitments[index],),
                p1_params,
            )
            x = _derive_x(
                stmt_i, key, key, key, key, (proof.bit_commitments[index],),
                (
                    binary_proof.commitment_e,
                    binary_proof.commitment_f,
                    binary_proof.commitment_g,
                ),
                zeta, p1_params,
            )
            p1_challenges.append({"zeta": ring_to_list(zeta), "x": ring_to_list(x)})
        result["p1"] = p1_challenges

        if signs_consistent:
            stmt_c = statement + b"|conservation"
            p5_x = derive_protocol5_challenge(
                stmt_c, params, p5, proof.bit_commitments,
                proof.conservation.commitment_d,
            )
            result["p5"] = {"x": ring_to_list(p5_x)}
    return result


def make_public_proof(proof_result):
    return PublicTransactionProof(
        bit_width=proof_result.bit_width,
        bit_commitments=proof_result.bit_commitments,
        binary_proofs=tuple(r.proof for r in proof_result.binary_proofs),
        conservation=proof_result.conservation.proof,
        signs=tuple(a.sign for a in proof_result.amounts),
    )


def main():
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("logs/rust-vectors.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    params = ToyParameters(n=8, q=12289, k=1)
    seed = b"rust-vector-key"
    bit_width, m = 5, 1
    key = generate_hmc_key(seed, params, m, bit_width)
    distribution = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
    p1_params = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=4, challenge_coefficient_bound=2,
        B=1, p=2, k=bit_width, m=m, d=params.n, phi1=2, phi2=8,
    )

    def make_proof(amounts, statement=b"rust-vector-statement"):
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

    vectors = []

    def add_vector(name, statement, key_, proof, p1, p5, note=""):
        verdict = verify_public_transaction(
            statement=statement, key=key_, proof=proof,
            p1_params=p1, p5=p5,
        )
        challenges = compute_expected_challenges(statement, key_, proof, p1, p5)
        vectors.append({
            "name": name,
            "statement": b64(statement),
            "bit_width": proof.bit_width,
            "signs": list(proof.signs),
            "bit_commitments": [vec_to_list(row) for row in proof.bit_commitments],
            "binary_proofs": [p1_proof_to_dict(p) for p in proof.binary_proofs],
            "conservation": p5_proof_to_dict(proof.conservation),
            "p5_params": p5_params_to_dict(p5),
            "expected": {
                "accepted": verdict.accepted,
                "dimensions_ok": verdict.dimensions_ok,
                "signs_consistent": verdict.signs_consistent,
                "binary_ok": verdict.binary_ok,
                "conservation_ok": verdict.conservation_ok,
                "conservation_gates": list(verdict.conservation_gates),
                "binary_failures": list(verdict.binary_failures),
                "challenges": challenges,
                "note": note,
            },
        })

    # --- valid transactions ---
    amounts1 = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1))
    proof1, p5_1 = make_proof(amounts1)
    pub1 = make_public_proof(proof1)
    add_vector("honest_3_amounts", b"rust-vector-statement", key, pub1,
               p1_params, p5_1, "conserved +10+6-16")

    amounts2 = (SignedAmount(5, 1), SignedAmount(5, -1))
    proof2, p5_2 = make_proof(amounts2)
    pub2 = make_public_proof(proof2)
    add_vector("honest_2_amounts", b"rust-vector-statement", key, pub2,
               p1_params, p5_2, "conserved +5-5")

    # --- mutation classes (from tests/test_transaction_proof_adversarial.py) ---
    # 1. tampered Protocol 1 proof: proof[1] := proof[0]
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width,
        bit_commitments=pub1.bit_commitments,
        binary_proofs=(pub1.binary_proofs[0], pub1.binary_proofs[0], pub1.binary_proofs[2]),
        conservation=pub1.conservation,
        signs=pub1.signs,
    )
    add_vector("tampered_p1_proof", b"rust-vector-statement", key, pub_mut,
               p1_params, p5_1, "binary_proofs[1]:=proofs[0]")

    # 2. swapped public commitments
    commits_swapped = list(pub1.bit_commitments)
    commits_swapped[0], commits_swapped[1] = commits_swapped[1], commits_swapped[0]
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width,
        bit_commitments=tuple(commits_swapped),
        binary_proofs=pub1.binary_proofs,
        conservation=pub1.conservation,
        signs=pub1.signs,
    )
    add_vector("swapped_commitments", b"rust-vector-statement", key, pub_mut,
               p1_params, p5_1, "bit_commitments[0]<->[1]")

    # 3. sign mismatch: signs all +1, proof built for + + -
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width,
        bit_commitments=pub1.bit_commitments,
        binary_proofs=pub1.binary_proofs,
        conservation=pub1.conservation,
        signs=(1, 1, 1),
    )
    add_vector("sign_mismatch", b"rust-vector-statement", key, pub_mut,
               p1_params, p5_1, "signs=(1,1,1) vs proof lambdas (1,1,-1)")

    # 4. perturbed commitments: add unit ring element to each commitment element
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
    add_vector("perturbed_commitments", b"rust-vector-statement", key, pub_mut,
               p1_params, p5_1, "each commitment element +1")

    # 5. dropped proof
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width,
        bit_commitments=pub1.bit_commitments,
        binary_proofs=pub1.binary_proofs[:2],
        conservation=pub1.conservation,
        signs=pub1.signs,
    )
    add_vector("dropped_proof", b"rust-vector-statement", key, pub_mut,
               p1_params, p5_1, "binary_proofs[:2]")

    # 6. wrong bit width
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width - 1,
        bit_commitments=pub1.bit_commitments,
        binary_proofs=pub1.binary_proofs,
        conservation=pub1.conservation,
        signs=pub1.signs,
    )
    add_vector("wrong_bit_width", b"rust-vector-statement", key, pub_mut,
               p1_params, p5_1, "bit_width=k-1")

    # 7. truncated commitment row
    commits_trunc = list(pub1.bit_commitments)
    commits_trunc[0] = commits_trunc[0][:-1] if len(commits_trunc[0]) > 1 else ()
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width,
        bit_commitments=tuple(commits_trunc),
        binary_proofs=pub1.binary_proofs,
        conservation=pub1.conservation,
        signs=pub1.signs,
    )
    add_vector("truncated_commitment_row", b"rust-vector-statement", key, pub_mut,
               p1_params, p5_1, "bit_commitments[0] last row dropped")

    # 8. empty inputs
    pub_mut = PublicTransactionProof(
        bit_width=pub1.bit_width,
        bit_commitments=(),
        binary_proofs=(),
        conservation=pub1.conservation,
        signs=(),
    )
    add_vector("empty", b"rust-vector-statement", key, pub_mut,
               p1_params, p5_1, note="all input sequences empty")

    # 9. wrong statement: transcript changes, challenges change, equations fail
    add_vector("wrong_statement", b"different-statement", key, pub1,
               p1_params, p5_1, "statement != proving statement")

    doc = {
        "schema": SCHEMA_VERSION,
        "toy_params": {"n": params.n, "q": params.q, "k": params.k},
        "key": key_to_dict(key),
        "p1_params": p1_params_to_dict(p1_params),
        "note": (
            "Golden vectors for verify_public_transaction cross-implementation. "
            "Each vector carries its own p5_params (derived from the proving lambdas). "
            "The Rust verifier must reproduce expected.accepted and every gate flag, "
            "and compute byte-identical Fiat-Shamir challenges (expected.challenges). "
            "Decimal bounds are exact Python Decimal strings; compare by squaring "
            "(l2^2 vs bound^2) to avoid sqrt rounding divergence."
        ),
        "vectors": vectors,
    }

    out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(vectors)} vectors to {out_path}")
    for v in vectors:
        exp = v["expected"]
        print(f"  {v['name']}: accepted={exp['accepted']} "
              f"(dim={exp['dimensions_ok']} sign={exp['signs_consistent']} "
              f"bin={exp['binary_ok']} cons={exp['conservation_ok']})")


if __name__ == "__main__":
    main()
