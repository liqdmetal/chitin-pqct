"""CLI demo: composed transaction proof (Protocol 1 + Protocol 5).

Synthetic research demo only. Runs three scenarios and prints verdicts:
  1. honest conserved transaction   -> accepted (q=12289, k=14)
  2. non-conserved transaction      -> rejected (prover-side fail-fast)
  3. mod-q cheat at the SAME modulus (q=12289, k=14; 8192+8192-4095 = q)
                                    -> rejected by the prover-side fail-fast

Scenario 3's rejection is the prover-side integer check, not the witness-free
verifier gate. Tests exercise the witness-free gate on a forged cheat
transcript at the same modulus: tests/test_protocol5.py and
tests/test_transaction_proof_adversarial.py. The old q=17 fixture is NOT
discrimination: at q=17 honest transactions are refused too because masked
responses wrap mod q (docs/PROTOCOL5.md).

No testnet, no real balances, no keys. Toy parameters.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from decimal import Decimal

from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.protocol5 import Protocol5Error, Protocol5Parameters
from pqct.ring_commitment import ToyParameters
from pqct.transaction_proof import TransactionProofError, prove_transaction


def _fixture(q: int, k: int, m: int, seed: bytes):
    params = ToyParameters(n=8, q=q, k=1)
    key = generate_hmc_key(seed + b"|key", params, m, k)
    distribution = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
    p1_params = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=4, challenge_coefficient_bound=2,
        B=1, p=2, k=k, m=m, d=8, phi1=2, phi2=8,
    )
    p5 = Protocol5Parameters.from_research_bounds(
        p=2, w=4, k=k, B=1, m=m, d=8,
        phi2=Decimal("4"), phi3=Decimal("4"), sign_max=2,
        omega_l1=3, account_count=3,
    )
    return key, distribution, p1_params, p5


def scenario_honest() -> dict:
    key, dist, p1, p5 = _fixture(12289, 14, 1, b"demo-honest")
    amounts = (SignedAmount(5, 1), SignedAmount(7, 1), SignedAmount(12, -1))
    try:
        proof = prove_transaction(
            seed=b"demo-honest", statement=b"demo-tx", key=key,
            amounts=amounts, bit_width=14, distribution=dist,
            p1_params=p1, p5=p5, phi2=Decimal("4"), phi3=Decimal("4"),
        )
    except (TransactionProofError, Protocol5Error) as error:
        return {"scenario": "honest", "verdict": "UNEXPECTED FAILURE", "error": str(error)}
    return {
        "scenario": "honest conserved (+5 +7 -12 = 0 over Z; q=12289, k=14)",
        "accepted": proof.accepted,
        "shared_commitments_ok": proof.shared_commitments_ok,
        "binary_ok": proof.binary_ok,
        "conservation_ok": proof.conservation_ok,
        "binary_proofs": len(proof.binary_proofs),
        "p5_attempts": proof.conservation.attempts,
        "verdict": "ACCEPTED" if proof.accepted else "REJECTED",
    }


def scenario_non_conserved() -> dict:
    key, dist, p1, p5 = _fixture(12289, 5, 1, b"demo-nonconserved")
    amounts = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(15, -1))
    try:
        prove_transaction(
            seed=b"demo-nonconserved", statement=b"demo-tx", key=key,
            amounts=amounts, bit_width=5, distribution=dist,
            p1_params=p1, p5=p5, phi2=Decimal("4"), phi3=Decimal("4"),
        )
        return {"scenario": "non-conserved", "verdict": "UNEXPECTED ACCEPT"}
    except TransactionProofError as error:
        return {
            "scenario": "non-conserved (+10 +6 -15 = 1 != 0)",
            "verdict": "REJECTED",
            "reason": str(error),
        }


def scenario_modq_cheat() -> dict:
    # Same modulus and bit width as the accepted honest scenario:
    # +8192 +8192 -4095 = 12289 = q, i.e. 0 mod q but q over Z.
    key, dist, p1, p5 = _fixture(12289, 14, 1, b"demo-cheat")
    amounts = (SignedAmount(8192, 1), SignedAmount(8192, 1), SignedAmount(4095, -1))
    try:
        prove_transaction(
            seed=b"demo-cheat", statement=b"demo-tx", key=key,
            amounts=amounts, bit_width=14, distribution=dist,
            p1_params=p1, p5=p5, phi2=Decimal("4"), phi3=Decimal("4"),
            p5_max_attempts=8,
        )
        return {"scenario": "mod-q cheat", "verdict": "UNEXPECTED ACCEPT"}
    except TransactionProofError as error:
        return {
            "scenario": (
                "mod-q cheat at the same modulus "
                "(+8192 +8192 -4095 = 12289 = q; 0 mod q, q over Z)"
            ),
            "verdict": "REJECTED",
            "reason": str(error),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Composed transaction proof demo")
    parser.add_argument("--json", action="store_true", help="emit raw JSON")
    args = parser.parse_args()
    results = [scenario_honest(), scenario_non_conserved(), scenario_modq_cheat()]
    if args.json:
        print(json.dumps({
            "warning": "synthetic research demo; toy parameters; not a testnet",
            "results": results,
        }, indent=2, default=str))
        return
    print("=" * 68)
    print(" PQ-CT TRANSACTION PROOF DEMO  (synthetic research, toy params)")
    print(" Protocol 1 binary proofs + Protocol 5 conservation, shared commits")
    print("=" * 68)
    for entry in results:
        print(f"\n[{entry['verdict']}] {entry['scenario']}")
        for key, value in entry.items():
            if key in ("scenario", "verdict"):
                continue
            print(f"    {key}: {value}")
    print("\n" + "=" * 68)
    print(" Boundary: research only. No testnet, mainnet, real balances,")
    print(" or security claim. See docs/TESTNET_SCOPE.md.")
    print("=" * 68)


if __name__ == "__main__":
    main()
