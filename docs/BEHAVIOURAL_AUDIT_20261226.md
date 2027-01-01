# Behavioural kill audit of all 71 mutation campaigns (2026-12-26)

All runs: 2026-12-26, 5090 rig, CPU only, `tools/audit_behavioural_kills.py <campaign> --workers 11`, one campaign at a time.

## The 34 campaigns touched on 2026-12-25

The first 34 ran on the master tree of commit 27521c1, with no local changes.

**Why.** A mutation campaign rewrites the module on disk. A test that reads the module source as text can fail on the edit itself and score a kill that no running code earned. `tools/audit_behavioural_kills.py` reruns the same mutants with the file left pristine: the mutated source is served only when Python imports the module, through a `sitecustomize` hook. The 34 campaigns below were closed on 2026-12-25 with survivor-killer files. Their ROADMAP entries did not all carry a behavioural-audit result, so each was run here.

**How.** Command: `python tools/audit_behavioural_kills.py <campaign> --workers 11`, one campaign at a time, over each campaign's own discovered slice. Each run starts with a control: the unmutated source served through the same hook must pass. If it fails, the tool stops before any mutant runs. Afterwards `git status --short` on the rig was empty, so no file was left changed.

**Result.** 34 of 34 campaigns audited, every control green. 1498 mutants: 1498 killed, 0 survived, 0 not measured, 0 not applicable. No non-behavioural kill was found, so no test was added or changed.

**Limit, as the tool states it.** A test that builds its own copy of the module by reading the file sees the pristine text, so a survivor would have been a question, not a verdict. No campaign produced a survivor, so this limit did not come into play here.

| # | Campaign | Control through the hook (unmutated) | Mutants | Killed | Survived |
|---|---|---|---|---|---|
| 1 | `binary_hmc` | 62 passed, 10 subtests passed | 45 | 45 | 0 |
| 2 | `binary_protocol1` | 773 passed, 585 subtests passed | 45 | 45 | 0 |
| 3 | `binary_relation` | 132 passed, 86 subtests passed | 45 | 45 | 0 |
| 4 | `cancellation_bound` | 90 passed, 18 subtests passed | 45 | 45 | 0 |
| 5 | `cycle_masking` | 79 passed, 10 subtests passed | 45 | 45 | 0 |
| 6 | `experimental_node` | 290 passed, 64 subtests passed | 45 | 45 | 0 |
| 7 | `goodness_of_fit` | 60 passed, 71 subtests passed | 45 | 45 | 0 |
| 8 | `hmc_binding_experiment` | 43 passed, 10 subtests passed | 45 | 45 | 0 |
| 9 | `hmc_binding_reduction` | 49 passed, 10 subtests passed | 45 | 45 | 0 |
| 10 | `hmc_transcript` | 43 passed, 10 subtests passed | 45 | 45 | 0 |
| 11 | `independent_oracle` | 123 passed, 29 subtests passed | 45 | 45 | 0 |
| 12 | `lattice_estimate` | 91 passed, 66 subtests passed | 45 | 45 | 0 |
| 13 | `linear_equation_transcript` | 59 passed, 10 subtests passed | 45 | 45 | 0 |
| 14 | `mixed_bound_msis` | 60 passed, 10 subtests passed | 45 | 45 | 0 |
| 15 | `mlwe_hardness` | 103 passed, 30 subtests passed | 45 | 45 | 0 |
| 16 | `nonadaptive_zeta` | 59 passed, 13 subtests passed | 45 | 45 | 0 |
| 17 | `paper_bounds` | 465 passed, 280 subtests passed | 45 | 45 | 0 |
| 18 | `parameter_validation` | 62 passed, 50 subtests passed | 45 | 45 | 0 |
| 19 | `parameterization` | 47 passed, 14 subtests passed | 45 | 45 | 0 |
| 20 | `protocol1_binary_relation` | 44 passed, 29 subtests passed | 45 | 45 | 0 |
| 21 | `protocol1_independent_oracle` | 75 passed, 10 subtests passed | 45 | 45 | 0 |
| 22 | `protocol1_integer_trace` | 52 passed, 19 subtests passed | 45 | 45 | 0 |
| 23 | `protocol1_rejection_audit` | 110 passed, 104 subtests passed | 45 | 45 | 0 |
| 24 | `protocol1_sampled` | 85 passed, 36 subtests passed | 45 | 45 | 0 |
| 25 | `protocol1_shvzk_compare` | 59 passed, 35 subtests passed | 45 | 45 | 0 |
| 26 | `protocol1_simulator` | 100 passed, 19 subtests passed | 45 | 45 | 0 |
| 27 | `protocol5_integer_trace` | 61 passed, 233 subtests passed | 45 | 45 | 0 |
| 28 | `quantum_rewinding` | 88 passed, 2 warnings, 16 subtests passed | 20 | 20 | 0 |
| 29 | `relaxation_binding` | 25 passed, 10 subtests passed | 38 | 38 | 0 |
| 30 | `shvzk_bound` | 94 passed, 25 subtests passed | 45 | 45 | 0 |
| 31 | `shvzk_empirical_stats` | 86 passed, 24 subtests passed | 45 | 45 | 0 |
| 32 | `simulator_rejection` | 146 passed, 35 subtests passed | 45 | 45 | 0 |
| 33 | `statistical_distance` | 97 passed, 108 subtests passed | 45 | 45 | 0 |
| 34 | `truncation_distance` | 128 passed, 67 subtests passed | 45 | 45 | 0 |
| | **Total** | | **1498** | **1498** | **0** |

## The remaining 37 campaigns

Run later on 2026-12-26, by the same method on the same rig, on the master tree of commit d323c89 with no local changes. These 37 are every other `tools/mutate_*.py` campaign. With the 34 above, all 71 campaigns have now been through the audit. Afterwards `git status --short` on the rig was empty.

**Result.** 37 of 37 campaigns audited, every control green. 968 mutants: 946 killed, 22 survived, 0 not measured, 0 not applicable. Thirty campaigns read every mutant killed; seven have survivors. Per the request for this pass, no survivor was fixed and no test or module was changed. The survivors are listed after the table.

| # | Campaign | Control through the hook (unmutated) | Mutants | Killed | Survived | Not measured | Killed by the shared pin file (not counted) |
|---|---|---|---|---|---|---|---|
| 1 | `authorization` | 365 passed, 32 subtests passed | 57 | 57 | 0 | 0 | 0 |
| 2 | `balance_composition` | 369 passed, 298 subtests passed | 12 | 12 | 0 | 0 | 0 |
| 3 | `balance_transcript` | 192 passed, 22 subtests passed | 12 | 7 | 5 | 0 | 0 |
| 4 | `binary_protocol1_ring` | 697 passed, 309 subtests passed | 28 | 28 | 0 | 0 | 0 |
| 5 | `challenge` | 1739 passed, 2 warnings, 941 subtests passed | 12 | 12 | 0 | 0 | 0 |
| 6 | `encoding` | 1579 passed, 2 warnings, 258 subtests passed | 16 | 16 | 0 | 0 | 0 |
| 7 | `fiat_shamir_framework` | 121 passed, 2 warnings, 23 subtests passed | 50 | 50 | 0 | 0 | 0 |
| 8 | `forking_bound` | 115 passed, 2 warnings, 16 subtests passed | 40 | 40 | 0 | 0 | 0 |
| 9 | `gaussian` | 691 passed, 251 subtests passed | 16 | 16 | 0 | 0 | 0 |
| 10 | `hmc` | 1258 passed, 745 subtests passed | 21 | 19 | 2 | 0 | 0 |
| 11 | `matrix_generation` | 734 passed, 624 subtests passed | 14 | 14 | 0 | 0 | 0 |
| 12 | `msis_hardness` | 194 passed, 71 subtests passed | 45 | 45 | 0 | 0 | 0 |
| 13 | `multiround_qrom` | 45 passed, 17 subtests passed | 35 | 35 | 0 | 0 | 0 |
| 14 | `parameters` | 988 passed, 519 subtests passed | 12 | 12 | 0 | 0 | 0 |
| 15 | `protocol1_extraction` | 47 passed, 42 subtests passed | 35 | 35 | 0 | 0 | 0 |
| 16 | `protocol1_family` | 75 passed, 55 subtests passed | 28 | 28 | 0 | 0 | 0 |
| 17 | `protocol1_sampling` | 757 passed, 221 subtests passed | 27 | 27 | 0 | 0 | 0 |
| 18 | `protocol5` | 407 passed, 320 subtests passed | 20 | 12 | 8 | 0 | 7 |
| 19 | `public_transaction` | 290 passed, 92 subtests passed | 14 | 10 | 4 | 0 | 4 |
| 20 | `qrom_bound` | 33 passed, 10 subtests passed | 35 | 35 | 0 | 0 | 0 |
| 21 | `range_policy` | 361 passed, 22 subtests passed | 10 | 9 | 1 | 0 | 0 |
| 22 | `recovery` | 275 passed, 16 subtests passed | 25 | 25 | 0 | 0 | 0 |
| 23 | `reduced_transcript` | 77 passed, 26 subtests passed | 40 | 40 | 0 | 0 | 0 |
| 24 | `rejection_sampling` | 20 passed, 10 subtests passed | 23 | 23 | 0 | 0 | 0 |
| 25 | `relations` | 281 passed, 48 subtests passed | 9 | 9 | 0 | 0 | 0 |
| 26 | `ring_challenge` | 189 passed, 13 subtests passed | 21 | 21 | 0 | 0 | 0 |
| 27 | `ring_commitment` | 1707 passed, 1007 subtests passed | 17 | 15 | 2 | 0 | 0 |
| 28 | `ring_units` | 44 passed, 98 subtests passed | 45 | 45 | 0 | 0 | 0 |
| 29 | `security_budget` | 119 passed, 2 warnings, 30 subtests passed | 33 | 33 | 0 | 0 | 0 |
| 30 | `special_soundness` | 105 passed, 36 subtests passed | 21 | 21 | 0 | 0 | 0 |
| 31 | `three_transcript_extraction` | 135 passed, 83 subtests passed | 40 | 40 | 0 | 0 | 0 |
| 32 | `transaction_proof` | 268 passed, 38 subtests passed | 12 | 12 | 0 | 0 | 0 |
| 33 | `two_transcript_extraction` | 45 passed, 51 subtests passed | 45 | 45 | 0 | 0 | 0 |
| 34 | `tx_envelope` | 392 passed, 52 subtests passed | 14 | 14 | 0 | 0 | 0 |
| 35 | `wire_codec` | 313 passed, 47 subtests passed | 11 | 11 | 0 | 0 | 0 |
| 36 | `zeta_cancellation` | 35 passed, 12 subtests passed | 45 | 45 | 0 | 0 | 0 |
| 37 | `zeta_grinding` | 162 passed, 10 subtests passed | 28 | 28 | 0 | 0 | 0 |
| | **Total** | | **968** | **946** | **22** | **0** | **11** |

### The 22 survivors

Every survivor matches the record in `docs/ROADMAP.md` as surviving, redundant or unreachable (for seven of the eight `protocol5` survivors the match is by count, as noted), so the audit agrees with the record and found no new hole. Where a test names a survivor, that test builds its own copy of the module from the file text and applies the mutant itself. That is the tool's stated limit: the hook serves the mutant at import, but such a test reads the pristine file. Those tests show the guard is redundant or unreachable. They do not catch the mutant in running code, so the audit correctly counts these as survivors.

| Campaign | Mutant | What it does | Status already recorded |
|---|---|---|---|
| `balance_transcript` | `opening_and_proof_share_one_domain` | the opening and the proof hash under one domain tag | ROADMAP: a domain-separation question; `tests/test_balance_transcript_domain_survivors.py` builds its own copy |
| `balance_transcript` | `proof_domain_drops_the_amount_index` | the proof domain no longer binds the amount index | ROADMAP: a domain-separation question; same test file |
| `balance_transcript` | `combination_check_not_compared` | eq.(11) is computed and its comparison ignored | ROADMAP and `tests/test_combination_check_is_provably_redundant.py`: provably redundant with the conservation check |
| `balance_transcript` | `proof_parameters_may_forbid_all_vectors` | parameters that admit no vector are accepted | ROADMAP: a boundary refusal; `tests/test_mutation_survivors_shape_guards.py` measures it as unable to change an answer |
| `balance_transcript` | `empty_amount_set_accepted` | the empty-set refusal is removed | the column builder refuses the same input with the same class and message (`tests/test_mutation_survivors_shape_guards.py`) |
| `hmc` | `commitment_row_count_not_checked` | `verify_opening` drops its row-count check | redundant: the whole-tuple comparison is already unequal (`tests/test_mutation_survivors_shape_guards.py`) |
| `hmc` | `commitment_params_not_checked` | `verify_opening` drops its ring-parameter check | redundant for the same reason (same test) |
| `protocol5` | `challenge_params_not_checked` | the derived challenge's ring is not checked | ROADMAP: a derived challenge is always in its ring; same test file |
| `protocol5` | `verifier_bounds_not_checked` | non-positive `f_bound` or `z_bound` is accepted | the ROADMAP gives the campaign as 12 killed / 8 survived, which matches this audit by count; it names only `challenge_params_not_checked` of the 8 |
| `protocol5` | `account_counts_not_checked` | non-positive `omega_l1` or `account_count` is accepted | same record |
| `protocol5` | `t3_dimensions_not_checked` | `compute_t3` accepts a non-positive p, w or k | same record |
| `protocol5` | `phi_bounds_not_checked` | non-positive `phi2` or `phi3` is accepted | same record |
| `protocol5` | `p5_dimensions_not_checked` | a `Protocol5Parameters` with a non-positive dimension is built | same record |
| `protocol5` | `message_width_not_matched` | the HMC message width need not equal k | same record |
| `protocol5` | `response_z_width_not_matched` | `response_z` is accepted at any width | same record |
| `public_transaction` | `profile_not_compared` | the verifier profile is not compared | ROADMAP (10 killed / 4 survived): the decoder's final round-trip is the backstop, shown by a double-mutant experiment |
| `public_transaction` | `note_id_length_not_checked` | the note-id length is not checked | same record |
| `public_transaction` | `responses_g_count_not_checked` | the G-response count is not checked | same record |
| `public_transaction` | `trailing_bytes_accepted` | trailing bytes after the body are accepted | same record |
| `range_policy` | `witness_equal_guard` | the witness-equality guard is removed | ROADMAP: provably unreachable (score 9 of 10) |
| `ring_commitment` | `matrix_vector_param_mismatch_accepted` | a matrix and vector over different rings are accepted | ROADMAP: one of the surviving parameter-agreement guards; `tests/test_mutation_survivors_ring_commitment_params.py` builds its own copy |
| `ring_commitment` | `from_rows_length_not_checked` | `from_rows` does not check row lengths | same record and test file |

**One record the audit contradicts in the favourable direction.** The ROADMAP's `transaction_proof` entry gives its campaign as 12 mutants, 2 killed, 10 survived. Today all 12 are killed behaviourally. The tests added since then evidently catch them, but the ROADMAP score was not updated. This pass records the audit figure beside it and leaves the older figure in place.

### The 22 survivors rerun with the shared pin file

`tests/test_mutation_survivors_shape_guards.py` pins survivors from several campaigns. The `protocol5`, `public_transaction` and `balance_composition` campaigns drop every `test_mutation_survivors_*` file except their own, because another module's pin is evidence about that module. That rule also drops this shared file, although it holds boundary arms for `protocol5` and `public_transaction`. So the 22 survivors were run again through the same import hook, with each campaign's slice plus `tests/test_mutation_survivors_shape_guards.py` and `tests/test_mutation_survivors_ring_commitment_params.py`. Every control was green.

| Campaign | Survived in the slice | Killed once the shared file is added | Still survive |
|---|---|---|---|
| `protocol5` | 8 | 7: `verifier_bounds_not_checked`, `account_counts_not_checked`, `t3_dimensions_not_checked`, `phi_bounds_not_checked`, `p5_dimensions_not_checked`, `message_width_not_matched`, `response_z_width_not_matched` | `challenge_params_not_checked` |
| `public_transaction` | 4 | 4: `note_id_length_not_checked`, `responses_g_count_not_checked`, `profile_not_compared`, `trailing_bytes_accepted` | none |
| `balance_transcript` | 5 | 0 | all 5 |
| `hmc` | 2 | 0 | both |
| `range_policy` | 1 | 0 | `witness_equal_guard` |
| `ring_commitment` | 2 | 0 | both |

So 11 of the 22 are killed behaviourally by tests that already exist. They count as survivors only because the slice rule leaves that file out. The other 11 survive under any slice tried, and they are the redundant, unreachable and domain-question mutants recorded above. The ROADMAP's `protocol5` entry still calls its other seven survivors untested, but the shared file does test them at the boundary. Whether shared pin files should count toward a campaign's own score is a change to the instrument, so it is not made in this pass.

**Scoring rule (Chef ruling, 2026-12-26).** A campaign's score is what its own slice kills: pins in the shared file, and every other module's `test_mutation_survivors_*` file, do not count toward it, and `discover_slice` keeps leaving them out. The kills they make are reported in their own column so nothing is hidden: the last column of the table for the remaining 37 above (11 in all, `protocol5` 7 and `public_transaction` 4), with the names in the table just above. Since the triage below, each of those 11 is also killed by a pin in its campaign's own file, so the own-slice scores in "Audit after the pins" need no shared file.

## Triage of the 22 survivors

Done later on 2026-12-26, on branch `test/audit-survivors-20261226`. Each survivor was judged EQUIVALENT (no input gives a different return value, exception class and message, or built object) or a REAL GAP. Each real gap was pinned in that campaign's own `tests/test_mutation_survivors_<module>.py`, which every campaign slice keeps. Each pin calls the real code; none reads the module source as text. Each arm was shown to pass on the pristine module and to fail with its mutant served at import. Every verdict was then checked by an adversarial reviewer, who agreed with all 22. No `pqct/` module and no existing assertion was changed.

| Verdict | Count | Mutants |
|---|---|---|
| Equivalent | 1 | `protocol5` `challenge_params_not_checked`: the derived challenge is built with the very `params` object the verifier holds (`pqct/protocol5.py:317`, `:350`, then `challenge.py:210` and `ring_commitment.py:53`), so `derived_x.params != params` is always False. A derivation failure raises at `protocol5.py:238`, before the guard. Shown the same on 128 input cases with and without the mutant. |
| Real gap, reached by ordinary inputs | 16 | `protocol5` (7): the five non-positive-field refusals in `Protocol5Parameters` and `compute_t3`, and the message-width and z-width refusals, where the verifier otherwise returns a rejecting verdict instead of naming the input. `public_transaction` (4): without each guard the encoder writes a wrong-length note id or drops a response row, or the decoder accepts a foreign profile or trailing bytes. `balance_transcript` (4): `combination_check_not_compared` (after the iterator fix, a float sign on a ring with q above 2**53; see below); `empty_amount_set_accepted` (an empty set with a width mismatch is named as empty only by this guard); `opening_and_proof_share_one_domain` and `proof_domain_drops_the_amount_index` (each opening and proof is pinned to its own domain-separated seed). `ring_commitment` (1): `from_rows_length_not_checked` (a wrong row count is reported before a malformed row is read). |
| Real gap, reached only by inputs that bypass validation | 5 | `balance_transcript` `proof_parameters_may_forbid_all_vectors` (needs a frozen parameter object edited with `object.__setattr__`, since the constructor refuses `max_vectors` below 1); `ring_commitment` `matrix_vector_param_mismatch_accepted` (needs a `Vector` subclass that skips its constructor checks); `range_policy` `witness_equal_guard` (needs an `int` subclass whose `__radd__` returns the other operand; for a built-in `int` the earlier proof that it is unreachable still holds); `hmc` `commitment_row_count_not_checked` and `commitment_params_not_checked` (need opening values that are not ring elements, so `commit` raises `AttributeError` where the guards return False). These guards are defence in depth, and the pins hold them in place. |

**Finding, recorded and not fixed (no module change in this pass).** The `combination_check_not_compared` pin passes the amounts as a one-shot iterator. `build_balance_transcript` consumes it, then builds a transcript with no amounts that reports `conservation_exact` True. Only the combination check returns False, so `all_ok` is False. The guard is load-bearing for that input. A caller passing a generator gets an empty transcript and no error.

**Audit after the pins**, with the full campaign rerun through the import hook and every control green:

| Campaign | Mutants | Killed | Survived |
|---|---|---|---|
| `protocol5` | 20 | 19 | 1 (`challenge_params_not_checked`, equivalent) |
| `public_transaction` | 14 | 14 | 0 |
| `balance_transcript` | 12 | 12 | 0 |
| `hmc` | 21 | 21 | 0 |
| `range_policy` | 10 | 10 | 0 |
| `ring_commitment` | 17 | 17 | 0 |

New pin files: `tests/test_mutation_survivors_protocol5.py`, `tests/test_mutation_survivors_public_transaction.py`, `tests/test_mutation_survivors_balance_transcript.py`, `tests/test_mutation_survivors_hmc.py` and `tests/test_mutation_survivors_ring_commitment.py`. New arms were also appended to `tests/test_mutation_survivors_range_policy.py`. The suite grew by 57 collected arms.

### The iterator defect, fixed, and `combination_check_not_compared` re-measured

The finding above (a one-shot iterator of amounts gave an empty transcript that reported `conservation_exact` True) is FIXED in `pqct/balance_transcript.py`: the amounts are now read once, as a tuple. It is pinned by `tests/test_balance_transcript_one_shot_amounts.py`, 3 of whose 5 arms fail on the unfixed module. That fix removed the counterexample the `combination_check_not_compared` arm had used. On the merged branch, before the arm was replaced, it failed. So the mutant was measured again against the fixed module:

- **Int-sign inputs:** 2000 tried, 0 with a different output with and without the mutant. They were tuples, lists, iterators and generators over three rings and widths 3 to 5: 57 conserving sets, 1368 non-conserving sets and 575 refused inputs. This agrees with the linearity proof in `tests/test_combination_check_is_provably_redundant.py`.
- **A hostile amount:** a `SignedAmount` subclass whose `sign` alternates on each read gives `combination_opening_ok` False and `all_ok` False on the fixed module, but True and True with the mutant. The columns and the combination read different signs.
- **A float sign, found by the adversarial review:** `SignedAmount` accepts a sign of `1.0`, and the column builder passes it because `1.0 == 1`. On a ring with q = 2**60 + 1, `RingElement.scalar_mul` multiplies coefficients near q by a float, which rounds above 2**53. So the combined commitment is wrong while the columns stay exact. For `(SignedAmount(5, 1.0), SignedAmount(5, -1.0))` the fixed module gives `combination_opening_ok` False, `conservation_exact` True, `all_ok` False; the mutant gives True, True, True. With int signs the same ring gives True for both. Reproduced on the rig.

Verdict: not equivalent, and live through an ordinary input, since every object is built by its own constructor. It stays in the ordinary-input row of the triage table. The arm was replaced by `test_an_amount_whose_sign_changes_between_reads_does_not_report_an_opening`, which keeps the old conserving-list assertions, asserts that an iterator gives the same transcript as the tuple, and pins the hostile case. A new arm, `test_a_float_sign_on_a_wide_ring_does_not_report_an_opening`, pins the float case. Each arm, run alone, fails with the mutant and passes without it. The campaign audits at 12 of 12 killed.

**Then recorded, since fixed (next section):** a float sign on a ring with q above 2**53 corrupted the combined commitment, and only the eq.(11) comparison caught it. Neither `SignedAmount` nor the column builder refused a non-int sign.

### The float-sign hole, fixed, and `combination_check_not_compared` measured a third time

The float sign is FIXED in `pqct/balance_composition.py`. `SignedAmount.__post_init__` refuses a sign that is not an int, with the error "amount sign must be an integer +1 or -1, got float 1.0"; bool, `Fraction`, `Decimal`, str and None are refused the same way. `build_balance_columns` repeats the type test on its own line before its unchanged +1/-1 check, so an amount whose frozen sign was edited afterwards is refused too, and the `balance_composition` campaign's `sign_guard_removed` anchor still applies once (that campaign audits at 12 of 12 killed). The +1/-1 range check stays the builder's: `SignedAmount(5, 0)` is still built and then refused there. It is pinned by `tests/test_signed_amount_refuses_float_sign.py`: on the unfixed module 13 of its 16 collected arms fail and the 3 controls pass; on the fixed module all 16 pass.

The float-sign arm in the survivor file now pins the refusal: `test_a_float_sign_on_a_wide_ring_is_refused_before_any_opening`. The mutant was then measured again against the fixed code, by four independent hunts (a randomized sweep, the key and parameter constructors, a reading of the arithmetic, and every other entry point), each followed by an adversarial verifier that tried to refute it:

- **Inputs tried:** 12,089 by the hunts and 1,675 more by the verifiers, each run on a pristine and a mutant copy and diffed.
- **Sign types:** every non-int sign tried (float including -0.0, inf and nan, bool, `Fraction`, `Decimal`, complex, str, bytes, None) is refused at construction. `dataclasses.replace` re-runs the check. No deserializer or tool builds a `SignedAmount` from anything but a literal int.
- **A float modulus, found by the parameter hunt and again by the sweep's verifier:** `ToyParameters(n=2, q=float(q), k=1)` is accepted and compares equal to the int-q parameters, so `HMCKey` and `RingElement` let a key mix the two. A key whose `G_r` (or `G_m`) elements carry the float-q parameters rounds inside `commit` once a product passes 2**53. With `key_e`, `key_f` and `key_g` the honest key, every amount proof verifies. For the conserving pair `(SignedAmount(1, 1), SignedAmount(1, -1))` with q = 2**31 - 3 or 2**53 - 3 the fixed module gives (False, True, False) and the mutant (True, True, True). With q = 12289 or 2**27 - 3 both give (True, True, True). Reproduced by the verifier, and again by the new arm.

Verdict: still live through an ordinary input. Not equivalent, and not killed by the float-sign fix: it is killed by the arms that pin the remaining routes. The survivor stays in the ordinary-input row of the triage table. The new arm `test_a_float_modulus_in_one_key_element_does_not_report_an_opening` and the hostile-amount arm each fail with the mutant and pass without it. The campaign audits at 12 of 12 killed.

**Then recorded, since fixed (next section):** `ToyParameters` accepted a float modulus, and a key could mix float-q and int-q elements because the two parameter objects compared equal. A float-q key built by `generate_hmc_key` alone fails in `encode`, so the route needs a hand-built `HMCKey`. The sweep also reported two older behaviours, not checked further here: with any `key_e`, `key_f` or `key_g` distinct from `base_key`, the sampled prover's self-check fails ("accepted transcript failed independent verification"); and q at or above 2**64 raises a bare `OverflowError` from `ring_challenge` instead of a `BalanceTranscriptError`.

### The float modulus, the coefficient container and the wide modulus, fixed; `combination_check_not_compared` measured a fourth time

Three fixes, each pinned in `tests/test_ring_parameters_refuse_float_and_wide_modulus.py` (on the module before the fixes 25 of its 30 collected arms fail and the 5 controls pass; after, all 30 pass):

- **Float modulus.** `ToyParameters` refuses an n, q or k that is not an int, bool included ("q must be an integer, got float 2147483645.0"), so neither the float ring nor a key mixing it with the int ring can be built.
- **Coefficient container.** The second re-measurement, on the float-modulus fix, found one more ordinary route: `RingElement` checked its coefficients with `len()` and comparisons only, so a dict got through. Its keys fed the range check and the arithmetic, its values fed `encode()`, so `RingElement({0: 5, 1.0: 7}, ring)` encoded as (5, 7) but multiplied by the float 1.0. In a key's `G_m` on q = 2**53 + 2**20 + 1 the transcript gave (False, True, False) and the mutant (True, True, True), on four seeds, reproduced on the rig. Coefficients must now be a tuple of ints, bool refused; a list is refused too, since it could be edited after the check. `from_coeffs` already builds a tuple of ints. A float coefficient made by reducing mod a q edited to a float after construction is refused the same way, so that bypass is named ("amount proof failed: coefficients must be integers") before eq.(11).
- **Wide modulus.** The ring challenge frames q in 8 bytes and n and k in 4. A ring past those widths used to escape as a bare `OverflowError` ("int too big to convert"); it is now a `RingChallengeError`, which `build_balance_transcript` reports as "amount proof failed: modulus q must be below 2**64, got 65 bits".

The survivor arm is now `test_a_float_modulus_is_refused_even_when_edited_in_after_construction`. It pins both refusals.

The mutant, measured again in two more adversarial rounds (each hunt followed by a verifier that tried to refute it):

| Round | Tree | Hunt inputs | Verifier inputs | Ordinary route found |
|---|---|---|---|---|
| Second | float sign and float modulus fixed | 58,414 | 3,696 | a dict as a key element's coefficients (now fixed) |
| Third | all three fixes above | 11,079 (6,703 reached eq.(11)) | 1,142 | none |

In the third round every input that reached the comparison gave `combination_opening_ok` True on the fixed module, so the mutant's `or True` changed nothing. Every object that reaches the arithmetic is now a `RingElement` holding a tuple of ints, over a ring of ints, so `commit` is linear over Z_q and the comparison is the identity the redundancy proof states. What still separates the mutant is a validation bypass: an amount whose `sign` changes between reads, either a `SignedAmount` subclass or a duck-typed object (the builders do not check the amount's type).

Verdict: live only through inputs that bypass validation. Not equivalent, and not killed by the fixes. It is killed by the hostile-amount arm, and the campaign audits at 12 of 12 killed. In the triage table above it now belongs in the bypass row, which makes the counts 15 ordinary and 6 bypass.

### Distinct proof keys: recorded, then changed (next section)

A recording test pinned the behaviour as it then stood; it has since been renamed to `tests/test_protocol1_key_contract_refused_up_front.py` and rewritten for the new contract. After an accepted rejection plan the sampled prover runs `verify_protocol1_ring`, which checks two equations: x·ΣζⁱBᵢ + G = key_g.commit(Σζⁱgᵢ, z_b), and x·E + F = key_e.commit(g∘(x−g), z_g). Each closes only by the linearity of ONE key, so it needs key_g = base_key and key_f = key_e, compared by value; key_e itself may be a separate key of the right shape. That pairing is the documented contract in `pqct/protocol1_independent_oracle.py`, `pqct/binary_hmc.py` and `pqct/binary_protocol1.py`, which refuse other keys up front, and `tests/test_mutation_survivors_protocol1_sampled.py` then pinned the late error for a distinct key_f. So the failure is intended by the protocol; three distinct keys cannot satisfy the equations. Two things were not intended, and both were left for a decision. First, the ring prover, the sampled wrapper and `build_balance_transcript` check key shapes only, so out-of-contract keys run the whole sampling loop and fail late with the generic "accepted transcript failed independent verification". Second, the G check depends on the witness: a key_g that differs from base_key only in `G_m` columns where every committed bit is 0 is accepted end to end (for amount 5, bits (1, 0, 1, 0, 0), columns 1, 3 and 4 pass and columns 0 and 2 fail), so whether the transcript builds reveals which bits are zero, for inputs outside the contract.

### The Protocol 1 key contract, refused up front

Both gaps above are closed. `binary_protocol1_ring._check_key_contract` refuses key_f != key_e as "F key must equal E key" and key_g != base_key as "G key must equal base key", by value, in four places: `build_protocol1_ring_transcript`, `verify_protocol1_ring` (which returns False), the sampled wrapper before any attempt is sampled ("Protocol 1 key contract refused: ..."), and `build_balance_transcript` before any amount is committed. key_e may still be a key of its own. On the old code the out-of-contract transcript with key_g off base_key on a zero-bit column was proved and then accepted by the verifier (measured: `verify_protocol1_ring` returned True); now no column reveals its bit.

Pinned by `tests/test_protocol1_key_contract_refused_up_front.py` (14 collected arms) and two arms in `tests/test_mutation_survivors_protocol1_sampled.py`. Before the change, run together, those two files gave 13 failed and 35 passed: 10 of the 14 new arms failed (the 4 controls passed), the changed sampled-wrapper pin failed, and both subtests of the new zero-bit-column test failed. After the change all 46 pass.

Pins changed because the contract moved, each said so in its commit:

- `test_mutation_survivors_protocol1_sampled`: the pin of the late "accepted transcript failed independent verification" for a distinct key_f now pins the up-front named refusal, with no attempt sampled. A test of an in-loop width refusal now passes key_f equal to its 3-wide key_e, so it still reaches the loop; its assertion is unchanged.
- `test_mutation_survivors_protocol1_shvzk_compare`: the distinct-key_f case is now refused by the builder rather than the verifier, and the reference classifies a contract refusal on its own.
- The recording test of the old behaviour was replaced by the new pin file.

**Mutation audits, before and after**, for all 21 campaigns on a module that uses the changed code (balance_composition, balance_transcript, binary_protocol1, binary_protocol1_ring, fiat_shamir_framework, multiround_qrom, the seven protocol1_* campaigns, protocol5, public_transaction, quantum_rewinding, relations, special_soundness, three_transcript_extraction, transaction_proof, two_transcript_extraction): 672 mutants, and every verdict is identical except one. `balance_transcript` and `balance_composition` stay at 12 of 12 killed; `protocol5` keeps its one equivalent survivor.

The one status change: `protocol1_shvzk_compare` `honest_verifier_verdict_ignored` went from killed to SURVIVED (44 of 45). Its only killer had been the distinct-key_f transcript that the verifier refused; the builder now refuses it first. Measured by two adversarial hunts, each with a verifier: it is NOT equivalent, it is live through an ordinary input. `RingProtocol1Parameters` accepts challenge parameters that the ring cannot derive (a weight above n, a coefficient bound with 2·bound ≥ q, or a ring with q ≥ 2**64). `compare_fixed_challenge` hands the builder zeta and x, so it builds the proof without deriving a challenge, while the verifier always derives zeta, is refused, and returns False; the mutant ignores that False. The sweep hunt counted 3,010 built-but-refused samples among 9,685 built. Pinned by `test_verifier_refusal_of_a_built_transcript_is_a_rejection` (challenge weight 9 on n = 8): the campaign is back to 45 of 45 killed.

**Then recorded, since fixed (next section):** `RingProtocol1Parameters` could not check its challenge weight or coefficient bound against a ring it does not know, so parameters no challenge can be derived for were accepted until a verifier derived one.

### Challenge settings the ring cannot draw from, refused by name

Done 2026-12-30. `RingProtocol1Parameters.check_against_ring(ring)` names each setting no challenge can be derived from, and runs at the first point that holds both the parameters and the ring: the equation prover, the sampled wrapper and `build_balance_transcript` before they sample, `compare_fixed_challenge` before its first sample, and `verify_protocol1_ring` (which returns False, as it did).

| Condition | Error |
|---|---|
| challenge weight above n | "challenge weight exceeds the ring degree" |
| 2 · coefficient bound ≥ q | "challenge coefficient bound must satisfy 2 * bound < q" |
| q ≥ 2**64 | "ring modulus must be below 2**64 to derive a challenge" |
| a ring the encoder refuses (rank k above 64, degree n above 4096) | "ring cannot be encoded to derive a challenge: ..." |

The fourth was not in the original list. With the first three refused, the mutant `honest_verifier_verdict_ignored` lost its killer again, and an adversarial re-measurement (two hunts, each with a verifier) found it still live through a ring rank k of 65 to 2**32 − 1: the derivation hashes encodings, the encoder refuses k above 64, and only the verifier derives. The check now runs the encoder's own ring check, so the two cannot drift. The same hunt found three wrong-typed inputs that only a derivation noticed, also closed: a float (or bool) challenge weight or bound and a str challenge domain are refused by `RingProtocol1Parameters`, and a str statement by `compare_fixed_challenge`. `from_paper_bounds` is deliberately left alone: its d is an input to the displayed formulas, and `tests/test_protocol1_ring.py` pins golden values for a formula-only fixture with weight 3 and d = 2.

Pinned by `tests/test_ring_protocol1_parameters_refused_against_ring.py`, 33 collected arms. On the modules before the change 27 fail and 6 pass; the 6 are the four verifier arms (the verifier already returned False) and the two controls. After the change all 33 pass.

Pins moved because the expected error moved:

- `tests/test_ring_parameters_refuse_float_and_wide_modulus.py`: a balance transcript on q ≥ 2**64 is now refused by the up-front ring check, not by the challenge hash inside the first proof.
- `tests/test_mutation_survivors_protocol1_shvzk_compare.py`: a challenge weight above the ring degree is now refused before sampling instead of counted as verifier rejections. With every such input refused, `honest_verifier_verdict_ignored` is killed by `test_a_verifier_refusal_is_a_rejection`, which supplies the verifier's refusal directly.

**Mutation audits, before and after**, same 21 campaigns as the previous section, 672 mutants: every verdict is identical. All campaigns kill all their mutants except `protocol5`, which keeps its one equivalent survivor (19 of 20). In between, on the first version of the change, `honest_verifier_verdict_ignored` survived (44 of 45); it is killed again at the final version.

**Status of `honest_verifier_verdict_ignored`:** its kill rests on a supplied verifier refusal. The hunt was repeated on the final version of the ring check (two hunts and one verifier; the second verifier did not run): in 9,914 hunt calls that built 19,750 honest proofs the verifier refused none, and the two trees answered identically. The verifier's 600 further calls found one route left, a `zeta` that is not a ring element but carries a matching `params`; with one committed vector the prover never touches it and the verifier failed on it. `compare_fixed_challenge` now refuses a `zeta` or challenge x that is not a `RingElement`. No input is known that separates the mutant after that; this is a measurement and a code reading, not a proof of equivalence, and the hunt was not repeated after this last refusal.

### Amount look-alikes, refused by the column builder

Done 2026-12-30. `build_balance_columns`, the gate every builder passes through, takes exactly a `SignedAmount`: a subclass, a duck-typed object or a tuple is refused as "amount must be a SignedAmount, got ...". Before this, an amount whose `sign` answered differently on each read was decomposed under one sign and committed under the other, and only the eq.(11) comparison noticed; that was the last known route on which `combination_check_not_compared` was live.

Pinned by `tests/test_balance_columns_refuse_amount_lookalikes.py`: its four refusal arms fail on the module before the change and its control passes. Pins moved because the expected behaviour moved: the hostile-amount arm in `tests/test_mutation_survivors_balance_transcript.py` now expects the refusal, and `combination_check_not_compared` is killed by a new arm there that supplies mismatched columns directly; a control in `tests/test_mutation_survivors_balance_composition.py` that handed the real `SignedAmount` to a separately loaded mutant module now uses that module's own type.

Mutation audits of the five campaigns that reach the column builder are unchanged: `balance_composition`, `balance_transcript` and `transaction_proof` kill all twelve of their mutants each, `public_transaction` all fourteen, and `protocol5` keeps its one equivalent survivor (19 of 20).

### Hostile-input hunt, 2026-12-31: challenge samplers and opening verifiers

Six hunters, each followed by an adversarial checker, attacked the code that takes outside input: the wire codec, the transaction and proof verifiers, Protocol 5, the envelope, authorization and recovery modules, the core commitment and challenge code, and the transcript verifiers. The checkers upheld 66 of 78 reported items. This section records the first batch fixed, all in the core area and each reproduced before the change:

| Defect | Now |
|---|---|
| A coefficient bound of 0.5 was accepted and gave the all-zero ring challenge while reporting its weight | `RingChallengeParameters` and `sample_sparse_challenge` refuse a non-integer weight or bound by name |
| Commitments passed as iterators were used up by a check and left out of the challenge hash, so different commitments got one challenge | `derive_ring_challenge` reads the commitments once and refuses a part that is not a ring element |
| `verify_relaxed_opening` accepted a zero relaxation with the zero opening for any commitment | it returns False for y = 0 |
| `SparseChallenge` accepted a coefficient of q, which is zero in the ring, and several spellings of one element | coefficients must be centred integers, 2·\|c\| < q |
| The opening verifiers in `hmc` and `ring_commitment` raised AttributeError or KeyError on a wrong-typed part, and `hmc.verify_opening` accepted a set of the right rows in any order | they return False, and the commitment must be a tuple or list |

Pinned by `tests/test_hostile_input_core_challenge_and_openings.py`. On the modules before the change its refusal arms fail and its two honest-path controls pass.

**Mutation audits after the change:** `challenge` 12 of 12, `ring_challenge` 21 of 21, `ring_commitment` 17 of 17, `hmc` 19 of 21. The two `hmc` survivors are `commitment_row_count_not_checked` and `commitment_params_not_checked`. Before this change they were killed only by an opening whose values are not ring elements, where the mutant let an AttributeError escape. The verifier now catches that error itself, so those inputs give False with or without either guard, and a wrong-length or foreign-ring commitment never equals the recomputed one. Both are recorded as **equivalent**, which is what the survivor table above first called them.

### Hostile-input hunt, 2026-12-31: the rest of the core area and the other five

The remaining findings, except those listed as left open below, were fixed in six batches: core, codec, envelope with authorization and recovery, transcripts, Protocol 5, and the transaction layer. Most were a wrong-typed argument that left as a raw Python error instead of the module's own refusal. The main ones that accepted something they should not have, or never returned:

| Defect | Now |
|---|---|
| `verify_linear_equation` with a falsy `enforce_fiat_shamir` other than False (None, 0, "") switched the challenge binding off, and with a zero `challenge_x` an all-zero proof verified | the flag must be a bool |
| Lambdas that are each a multiple of q made the aggregate commitment vanish, so a proof built from the mask alone verified for any commitments; lambdas that only add up to q did the same when one commitment was repeated | a lambda vector whose absolute sum passes q // 2 is refused by the verifier, both provers and the verifier profile |
| The integer trace truncated 2.9 to 2 and called the trace safe | exact integers only |
| `RingElement.from_coeffs` and the reduced prover truncated fractions in the same way, and the toy key's `commit` took a set, in whatever order it came | integers only, in a tuple or list |
| `encode_vector` wrote elements of two different rings as one vector, and an empty text as an empty vector | refused |
| Three transcript verifiers took a list of numbers in place of the statement, and in the two that have a norm bound a NaN or infinite bound switched the norm gate off | a statement must be bytes, and the settings must be integers |
| `verify_reduced_relation` never returned for a toy key with a modulus above 2**256 + 1 | the key refuses such a modulus |
| The provers took a `phi2` or `phi3` other than the parameter set's. A small difference gave a proof masked at another width than declared; a large one built a Gaussian table that did not finish | both provers refuse a slack that differs from the parameter set's |
| `Protocol5Parameters` took an infinite norm bound | bounds must be finite |
| A note built with a bytearray owner was minted and could never be spent, and a height of NaN never expired | fields must be bytes, and heights integers |
| `encode_transaction` wrote bytes its own decoder refuses, and wrote a coefficient altered to 1.9 as 1 | the envelope and every ring element are rebuilt through their constructors over the pinned ring, and every other part is checked by exact type, before anything is written |

Pinned by the files `tests/test_hostile_input_*.py`. One existing pin moved because the error it expects moved: `tests/test_mutation_survivors_hmc.py` expects HMCError from `commit` on an opening without ring elements.

**Changed for callers.** Protocol 5, the envelope, the authorization message, signing, notes and the codec reader take bytes and refuse a bytearray; the transaction prover and verifier still take one. Both provers refuse a slack that is not the parameter set's, Protocol 5 refuses k = 1, and `Vector` and `Matrix` take tuples only. Protocol 5 and its trace take exact ints as lambdas, signs, columns and settings, not subclasses; an amount's value may still be one. The transaction encoder takes exact types, with a tuple or list for the outer collections. One honest transaction compared before and after has the same profile id and the same bytes.

**Mutation audits after the change.** On the combined result: `protocol5` 19 of 20, where the survivor is `challenge_params_not_checked`, already recorded as **equivalent**; `protocol5_integer_trace` 45 of 45, `public_transaction` 14 of 14, `transaction_proof` 12 of 12, `authorization` 57 of 57, `recovery` 25 of 25. On their own batch: `binary_protocol1`, `hmc_transcript` and `linear_equation_transcript` 45 of 45 each, `reduced_transcript` 40 of 40, `ring_challenge` 21 of 21, `ring_commitment` 17 of 17, `encoding` 16 of 16, `matrix_generation` 14 of 14, `tx_envelope` 14 of 14, `challenge` 12 of 12, `wire_codec` 11 of 11, and `hmc` 19 of 21 with the two equivalents named above. Run the audits in a clone: in a git worktree the tool's copy cannot find the history that some pins read, its control fails, and every kill it then prints is void.

**Left open at the time, and closed in the next section. Each needs a key, setting or argument chosen by the caller or operator; the bytes of a transaction cannot set any of them.**

- The wrap bound is enough for a prime q. Modulo a composite q a smaller lambda can be a zero divisor: at q = 12321 a lambda of 3 still accepts a mask-only proof. Nothing refuses a composite modulus.
- The full bound `omega_l1 * (2^k - 1) < q` is not enforced: existing pins accept q = 12289 with k = 14.
- A Protocol 5 parameter set built with a very large phi still makes both provers build a Gaussian table that does not finish.
- A finite Decimal with an enormous exponent still leaves some Protocol 5 helpers, and `VerifierConfig.profile_id`, as `decimal.Overflow`.
- `RingProtocol1Parameters.max_vectors` is not type checked.
- `HMCKey.encode` still writes a header past the wire ceiling, which an existing pin keeps as its control.
- The type rules behind `check_and_record`, `authorize_spend` and `authorization_message` are pinned in their helper functions, but nothing pins that those three call the helpers. The `address_for` refusal, and the refusal of a height too wide to print in `check_and_record`, are not pinned at all. The reason is the call-site census, which counts every call of these four names in the test tree.

### Open items closed, 2027-01-01

The seven items left open above are now refused or pinned.

| Item | Now |
|---|---|
| Composite q. At q = 12321 = 111², the lambdas (3, −3) with one commitment whose coefficients are all 4107 and one zero commitment give C = 0, and a proof made only of zeros verified | the Protocol 5 verifier, both provers and the verifier profile refuse a ring modulus that is not prime. Primality is exact below about 3.3 × 10^24, the Miller–Rabin bound the parameter module already uses; a larger q is refused rather than guessed prime |
| The full bound `omega_l1 * (2^k - 1) < q` | not enforced, by decision. A weighted sum that is a nonzero multiple of q is refused by the f_0 range gate. That was pinned for W = q, and is now pinned for W = 2q as well, at q = 12289 with k = 14, where the full bound does not hold; the prover also gives up. Enforcing the bound would refuse the same-modulus fixture that shows the gate at work. No soundness theorem is claimed for such a profile beyond what the gate refuses |
| A very large phi built a Gaussian table that never finished | the sampler refuses a tail past 2^17, a table of 262,145 weights; the widest the suite builds has a tail of 36,000. Both provers work out the two masking widths first, and the transaction prover refuses before any table or binary proof is started. This also refuses the paper-size Section 8 profile: at phi = 15 its tails are 132,076 and 9,376,460, and even at phi = 4 the opening family needs a tail of 2,500,390, so this Decimal sampler could not build that family in practice before either |
| A finite Decimal with an enormous exponent left as `decimal.Overflow` | `Protocol5Parameters` and `from_research_bounds` refuse an integer field of 10^100 or more in size and a Decimal outside 10^−100 to 10^100. The verifier profile refuses any field of either parameter set outside that range, also one set past its own constructor, so `profile_id`, and `decode_transaction` through it, answer with a refusal |
| `RingProtocol1Parameters.max_vectors` not type checked: 1.5 passed the range check | must be an exact int |
| `HMCKey.encode` wrote a header past the wire ceiling | the encoder refuses any dimension above 64 and names it. The generated-key pin builds the old 163,874 bytes by hand for its control, and the decoder still refuses them |
| The four counted entry points were not pinned | `tests/test_hostile_input_envauth.py` now pins that `check_and_record`, `authorize_spend` and `authorization_message` return or raise their helpers' refusals, the `address_for` refusal, and the refusal of a height too wide to print. The census in `tests/test_no_production_caller_claims.py` records the thirteen new calls; no production call was added |

Pinned by `tests/test_hostile_input_p5.py`, `tests/test_hostile_input_tx.py`, `tests/test_hostile_input_core.py`, `tests/test_hostile_input_envauth.py` and `tests/test_protocol5.py`. Run against the previous master's `pqct/`, with the two new names `MAX_GAUSSIAN_TAIL` and `modulus_is_prime` stubbed into the test file so it can be collected, the 31 refusal arms first written for the first six items fail and their controls pass. On that master the composite proof made of zeros passed all four verifier gates. An adversarial review then found three more gaps, closed in the same branch: the profile id still overflowed on a phi set past its constructor, the transaction pin did not show the refusal comes before the binary proofs, and the error texts called a tail a count of points.

**Changed for callers.** A key over a composite modulus can still be built and used for commitments, but Protocol 5, the transaction prover and the verifier profile refuse it. `HMCKey.encode` raises HMCError for a key it used to write. A phi whose masking tail would pass 2^17 is refused up front. One honest transaction compared before and after has the same profile id and the same bytes.

**Mutation audits after the change**, run in a clone on the merged result: `authorization` 57 of 57, `binary_protocol1_ring` 28 of 28, `hmc` 21 of 21, `protocol1_sampling` 27 of 27, `protocol5` 19 of 20, `public_transaction` 14 of 14, `transaction_proof` 12 of 12 and `tx_envelope` 14 of 14. The `protocol5` survivor is `challenge_params_not_checked`, already recorded as **equivalent**. The two `hmc` mutants recorded as equivalent above now count as killed, but only two tests fail under each, and both only because the source is already mutated: the one that pins them as equivalent, which builds its own mutant from the source, and the check that every mutant still applies. Both were run by hand against the whole suite with that result, so they stay **equivalent**. `tools/stack_check.py` passed all seven steps.
