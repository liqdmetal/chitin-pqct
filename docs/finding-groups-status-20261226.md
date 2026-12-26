# Finding groups: status against master (measured 2026-12-25)

Requested by Chef. Local only: nothing was pushed, merged or deployed, and no GPU was used. The filename carries the date Chef asked for.

**Baseline.** master `39b835c` with the Chef CI gate green (`uv run --python 3.12 --with-requirements requirements-test.lock pytest -q`: 3982 passed, 1454 subtests, exit 0).

**Scope.** The 34 finding groups are the 34 `fix(...)` commits of the ROADMAP CODE FINDINGS sweep, `62a73d4`..`1fa03cd`, one commit per module group. They were followed by the doc commits `3076e1c` and `39b835c`.

## Method

Every run was made on the 5090 rig with the repo venv, using pytest `-q -p no:cacheprovider`. For each group, the test files changed by its fix commit were run in four configurations:

- **A, master:** master `39b835c` as it is. Must pass.
- **C, negative control on master:** master with only that commit's `pqct/` change undone. Must fail. The change was undone by reverse-applying the commit's `pqct/` diff. In 4 groups (`cbc67c0`, `574b016`, `8941c79`, `f42772e`) that diff conflicts with `39b835c`, so the production file was instead restored from the fix commit's parent. For those 4, `39b835c` changed only comments and docstrings in the file (checked with `git diff 1fa03cd 39b835c -- pqct/`), so the result differs from master only by the fix.
- **B0, the fix commit itself:** must pass.
- **B1, the fix commit with its `pqct/` files at the parent:** must fail. This isolates the fix from every later commit.

In all 34 groups A and B0 exit 0, and C and B1 exit 1. In the tables, pytest's "failed" count includes failing subtests. In every group the set of failing tests is identical in C and B1. Every failure is a test failure: no run reported a collection or import `ERROR`. Counting a test once even when several of its subtests fail, 313 distinct tests fail across the C controls.

## Counts

- Groups FIXED, each fix shown by a test that fails without it: **34 of 34**.
- Groups wholly OPEN: **0**.
- Groups that are FIXED but keep one finding OPEN by design: **6** (`456336a`, `78221e3`, `a95dd1f`, `574b016`, `8941c79`, `d42e31b`). The open line for each is listed under "Findings still OPEN" below.

## Table

| # | Fix commit | Module(s) | Status | Master (A) | Fix undone on master (C) | A test that fails without the fix |
|---|---|---|---|---|---|---|
| 1 | `62a73d4` | `binary_hmc` | FIXED | 41 passed | 33 failed, 8 passed | `tests/test_binary_hmc.py::BinaryHMCTranscriptTests::test_honest_transcript_verifies` |
| 2 | `23272f3` | `binary_relation` | FIXED | 39 passed, 16 subtests passed | 29 failed, 21 passed, 5 subtests passed | `tests/test_binary_relation.py::BinaryRelationTests::test_partial_amortized_opening_equation` |
| 3 | `456336a` | `experimental_node` | FIXED; 1 OPEN by design (see below) | 50 passed, 19 subtests passed | 12 failed, 43 passed, 14 subtests passed | `tests/test_mutation_survivors_experimental_node.py::Construction::test_genesis_refuses_a_commitment_minted_twice` |
| 4 | `556cda3` | `three_transcript_extraction`, `two_transcript_extraction` | FIXED | 23 passed, 34 subtests passed | 6 failed, 23 passed, 28 subtests passed | `tests/test_mutation_survivors_two_transcript_extraction.py::ZeroDivisorRelaxation::test_a_zero_divisor_challenge_difference_is_refused` |
| 5 | `b67d5a5` | `hmc_binding_experiment` | FIXED | 27 passed | 17 failed, 10 passed | `tests/test_hmc_binding_experiment.py::HMCBindingExperimentTests::test_result_publishes_both_bounds` |
| 6 | `15789ff` | `hmc_binding_reduction` | FIXED | 27 passed | 4 failed, 23 passed | `tests/test_mutation_survivors_hmc_binding_reduction.py::DeriveGateTests::test_same_openings_as_list_and_tuple_are_not_a_collision` |
| 7 | `78221e3` | `lattice_estimate` | FIXED; 1 OPEN by design (see below) | 35 passed | 8 failed, 27 passed | `tests/test_mutation_survivors_lattice_estimate.py::EstimateTests::test_non_integer_norm_bound_is_refused` |
| 8 | `0e5183f` | `cycle_masking` | FIXED | 27 passed | 5 failed, 22 passed | `tests/test_mutation_survivors_cycle_masking.py::Derivation::test_a_single_sample_is_refused_by_derive_itself` |
| 9 | `cbc67c0` | `goodness_of_fit` | FIXED | 25 passed, 61 subtests passed | 14 failed, 22 passed, 50 subtests passed | `tests/test_mutation_survivors_goodness_of_fit.py::GoodnessOfFitByHand::test_default_threshold_fractional_expectations_and_an_unobserved_tail` |
| 10 | `a95dd1f` | `protocol1_rejection_audit` | FIXED; 1 OPEN by design (see below) | 32 passed, 69 subtests passed | 5 failed, 30 passed, 66 subtests passed | `tests/test_protocol1_rejection_audit.py::RejectionAuditFindingsTests::test_bits_other_than_zero_or_one_are_refused` |
| 11 | `574b016` | `protocol5_integer_trace` | FIXED; 1 OPEN by design (see below) | 49 passed, 207 subtests passed | 19 failed, 32 passed, 205 subtests passed | `tests/test_mutation_survivors_protocol5_integer_trace.py::TraceProtocol5Tests::test_full_trace_observations` |
| 12 | `0d57d65` | `protocol1_integer_trace` | FIXED | 41 passed, 9 subtests passed | 5 failed, 39 passed, 6 subtests passed | `tests/test_mutation_survivors_protocol1_integer_trace.py::TranscriptGates::test_g_response_from_another_ring_is_refused_by_name` |
| 13 | `5451874` | `linear_equation_transcript` | FIXED | 35 passed | 10 failed, 25 passed | `tests/test_mutation_survivors_linear_equation_transcript.py::CanonicalRange::test_accepts_exactly_the_centered_image` |
| 14 | `30917cc` | `zeta_cancellation` | FIXED | 29 passed, 2 subtests passed | 7 failed, 22 passed, 2 subtests passed | `tests/test_mutation_survivors_zeta_cancellation.py::ResultLogic::test_a_found_cancellation_over_budget_is_not_exploitable` |
| 15 | `31ef2b4` | `cancellation_bound` | FIXED | 55 passed, 6 subtests passed | 11 failed, 44 passed, 6 subtests passed | `tests/test_cancellation_bound.py::DegeneracyTests::test_composite_modulus_zero_divisor_is_seen` |
| 16 | `9fba401` | `hmc_transcript` | FIXED | 27 passed | 3 failed, 24 passed | `tests/test_hmc_transcript.py::HMCTranscriptAuditFindingsTests::test_prover_gate_on_representability_cannot_fire_so_it_is_gone` |
| 17 | `63e2965` | `independent_oracle` | FIXED | 34 passed, 19 subtests passed | 18 failed, 29 passed, 6 subtests passed | `tests/test_independent_oracle_refuses_what_it_cannot_compute.py::ModulusSetsExactlyMValuesTests::test_even_modulus_by_hand` |
| 18 | `4958479` | `protocol1_simulator` | FIXED | 42 passed | 9 failed, 33 passed | `tests/test_mutation_survivors_protocol1_simulator.py::GateTests::test_key_g_with_more_rows_has_its_own_gate` |
| 19 | `8941c79` | `protocol1_shvzk_compare` | FIXED; 1 OPEN by design (see below) | 40 passed, 9 subtests passed | 19 failed, 30 passed | `tests/test_mutation_survivors_protocol1_shvzk_compare.py::ComparisonAgainstSecondImplementation::test_default_g_position_is_row_zero_column_zero` |
| 20 | `aa60dfa` | `msis_hardness` | FIXED | 32 passed, 41 subtests passed | 5 failed, 32 passed, 36 subtests passed | `tests/test_mutation_survivors_msis_hardness.py::InversionBelowThePeak::test_delta_just_below_the_peak_inverts_on_the_falling_branch` |
| 21 | `6e28adb` | `mlwe_hardness` | FIXED | 30 passed | 15 failed, 15 passed | `tests/test_mutation_survivors_mlwe_hardness.py::PaperProfile::test_the_notes_in_full` |
| 22 | `f42772e` | `mixed_bound_msis` | FIXED | 11 passed | 8 failed, 3 passed | `tests/test_mixed_bound_msis_findings.py::DocstringFormulaTests::test_docstring_states_the_minus_one` |
| 23 | `134898c` | `paper_bounds` | FIXED | 60 passed, 91 subtests passed | 28 failed, 53 passed, 70 subtests passed | `tests/test_mutation_survivors_paper_bounds.py::GammaBinReduced::test_refuses_s_above_two` |
| 24 | `d08ae33` | `parameter_validation` | FIXED | 28 passed, 40 subtests passed | 20 failed, 27 passed, 21 subtests passed | `tests/test_mutation_survivors_parameter_validation.py::CodeFindingsClosed::test_a_non_integer_modulus_is_a_validation_error` |
| 25 | `5561006` | `parameterization` | FIXED | 30 passed, 4 subtests passed | 11 failed, 23 passed | `tests/test_parameterization.py::ReviewFindingTests::test_a_candidate_cannot_be_labelled_secure` |
| 26 | `c605f88` | `nonadaptive_zeta` | FIXED | 32 passed, 3 subtests passed | 14 failed, 21 passed | `tests/test_mutation_survivors_nonadaptive_zeta.py::Residual::test_published_fields` |
| 27 | `d42e31b` | `simulator_rejection` | FIXED; 1 OPEN by design (see below) | 35 passed | 17 failed, 18 passed | `tests/test_mutation_survivors_simulator_rejection.py::Comparison::test_zero_attempts_are_refused` |
| 28 | `6141657` | `statistical_distance` | FIXED | 28 passed, 56 subtests passed | 25 failed, 26 passed, 33 subtests passed | `tests/test_mutation_survivors_statistical_distance.py::CodeFindingsFixed::test_a_large_sigma_gives_a_finite_omitted_mass` |
| 29 | `7c4918f` | `shvzk_empirical_stats` | FIXED | 30 passed, 5 subtests passed | 12 failed, 18 passed, 5 subtests passed | `tests/test_mutation_survivors_shvzk_empirical_stats.py::PrefixStats::test_every_field_at_a_one_byte_prefix` |
| 30 | `4c6105f` | `truncation_distance` | FIXED | 58 passed, 42 subtests passed | 12 failed, 48 passed, 40 subtests passed | `tests/test_mutation_survivors_truncation_distance.py::Profile::test_soundness_has_no_tolerance` |
| 31 | `4d62e96` | `shvzk_bound` | FIXED | 37 passed, 15 subtests passed | 23 failed, 29 passed | `tests/test_mutation_survivors_shvzk_bound.py::Assessment::test_the_report_at_the_shipped_tail` |
| 32 | `6728af4` | `ring_units` | FIXED | 6 passed | 3 failed, 3 passed | `tests/test_ring_units_docstring_claims.py::FieldShapedClaim::test_module_docstring_does_not_claim_irreducibility_from_q_mod_8` |
| 33 | `c14aeb6` | `protocol1_independent_oracle` | FIXED | 11 passed | 3 failed, 8 passed | `tests/test_protocol1_independent_oracle.py::ZeroWidthKeyAndDeadCode::test_every_assigned_local_is_read` |
| 34 | `1fa03cd` | `protocol1_sampled` | FIXED | 31 passed, 26 subtests passed | 2 failed, 29 passed, 26 subtests passed | `tests/test_mutation_survivors_protocol1_sampled.py::PublishedChallengesAreVerifiedTests::test_a_wrapper_x_that_differs_from_the_proof_is_refused` |

## Findings still OPEN (all by design)

- **`456336a`** fix(experimental-node): keep unspent commitments unique and drop dead gates: `pqct/experimental_node.py:121` -- the expiry gate in `_verify`, the admission routine that submit and validate share, cannot fire when `seal_block` (`:245`) re-validates, because `_drop_unincluded_expiries` (`:248`, loop at `:233`) has already dropped every entry expired at that height. Left as designed: at the seal it is a backstop behind the drop.
- **`78221e3`** fix(lattice-estimate): refuse non-integer inputs, fix refusal messages: `pqct/lattice_estimate.py:163` -- `beta_bound=1` makes `required_delta` exactly 1.0, so the `delta_from_beta(max_beta)` cap returns block size 200000 with `is_lower_bound=True` for every instance (probe on master: `estimate_sis_hardness(4, 64, 12289, 1)` gives `200000.0 True 1.0`). Left as designed: a norm bound of 1 admits only unit vectors, so a capped lower bound is a true statement. Pinned at `tests/test_mutation_survivors_lattice_estimate.py:219`.
- **`a95dd1f`** fix(protocol1-rejection-audit): refuse non-binary bits and drop dead code: `pqct/protocol1_rejection_audit.py:67` -- `t`, `r_f` and `r_t` are checked only for shape and ring parameters (`:72`-`:91`) and never enter either tuple. Left as designed: neither of the paper's rejection tuples contains them. Pinned by `test_t_r_f_r_t_are_shape_checked_only_and_the_docstring_says_so` (`tests/test_protocol1_rejection_audit.py:86`).
- **`574b016`** fix(protocol5-integer-trace): window f_0's expected value and refuse bad inputs: `pqct/protocol5_integer_trace.py:158` -- `overflowed` is defined as `not self.in_window` (`:161`), an alias rather than an independent check. Left as designed: it is the name the summary publishes. Pinned by `test_in_window_and_overflow_are_complementary` (`tests/test_protocol5_integer_trace.py:32`).
- **`8941c79`** fix(protocol1-shvzk-compare): close the ROADMAP code findings: `pqct/protocol1_shvzk_compare.py:334` -- `_conditioned_tv` is an exact-histogram distance. At these sizes the accepted honest and simulator encodings never coincide, so both conditioned distances are 1 (probe on master: disjoint supports give 1). Left as designed: this is a limit of the statistic at feasible sample counts, not a code defect. Pinned by `test_conditioned_tv` (`tests/test_mutation_survivors_protocol1_shvzk_compare.py:523`).
- **`d42e31b`** fix(simulator-rejection): name mu overflow and check comparison counts: `pqct/simulator_rejection.py:105` -- the gate `0 < probability <= 1` in `simulate_rejection` is unreachable for any real `RejectionPolicy`: for phi > 0, mu >= 1, and a phi small enough to overflow is now refused earlier, at `:96`. Left as designed: the gate guards against a subclassed policy whose mu is below 1 or infinite.

## Appendix: every test that fails with the fix undone on master (C)

### 1. `62a73d4` fix(binary-hmc): check each bit commitment with its own G equation

Files run: `tests/test_binary_hmc.py`, `tests/test_mutation_survivors_binary_hmc.py`. Fix commit B0: 41 passed; with the fix undone (B1): 33 failed, 8 passed. Master control method: reverse-apply.

- `tests/test_binary_hmc.py::BinaryHMCTranscriptTests::test_honest_transcript_verifies`
- `tests/test_binary_hmc.py::BinaryHMCTranscriptTests::test_statement_binding`
- `tests/test_mutation_survivors_binary_hmc.py::ProofMatchesSecondImplementation::test_one_vector`
- `tests/test_mutation_survivors_binary_hmc.py::ProofMatchesSecondImplementation::test_reference_transcripts_verify`
- `tests/test_mutation_survivors_binary_hmc.py::ProofMatchesSecondImplementation::test_two_vectors`
- `tests/test_mutation_survivors_binary_hmc.py::ChallengeMatchesSecondImplementation::test_challenge_of_the_honest_transcript`
- `tests/test_mutation_survivors_binary_hmc.py::ChallengeMatchesSecondImplementation::test_large_q_with_distinct_keys`
- `tests/test_mutation_survivors_binary_hmc.py::ChallengeMatchesSecondImplementation::test_small_q_clips_the_range`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_bit_two`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_commitment_must_open_to_the_bits`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_commitment_row_count`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_extra_commitments_and_masks`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_extra_openings`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_keys`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_mask_opening_width`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_mask_shape`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_one_vector_needs_one_vector_wide_e`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_opening_bound`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_opening_shape`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_response_bound`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_type_error_becomes_transcript_error`
- `tests/test_mutation_survivors_binary_hmc.py::Gates::test_vector_count`
- `tests/test_mutation_survivors_binary_hmc.py::VerifierRefusals::test_e_and_f_opened_under_key_e`
- `tests/test_mutation_survivors_binary_hmc.py::VerifierRefusals::test_response_bound`
- `tests/test_mutation_survivors_binary_hmc.py::VerifierRefusals::test_type_error_is_a_rejection`
- `tests/test_mutation_survivors_binary_hmc.py::VerifierRefusals::test_wrong_e_refused`
- `tests/test_mutation_survivors_binary_hmc.py::VerifierRefusals::test_wrong_g_refused`
- `tests/test_mutation_survivors_binary_hmc.py::EveryBitCommitmentIsChecked::test_a_single_commitment_to_five_seven_is_refused`
- `tests/test_mutation_survivors_binary_hmc.py::EveryBitCommitmentIsChecked::test_b0_of_two_committing_two_two_is_refused`
- `tests/test_mutation_survivors_binary_hmc.py::EveryBitCommitmentIsChecked::test_every_other_vector_is_refused_at_every_position`
- `tests/test_mutation_survivors_binary_hmc.py::EveryBitCommitmentIsChecked::test_the_witness_vectors_still_verify`
- `tests/test_mutation_survivors_binary_hmc.py::VerifierRefusesKeysTheProverRefuses::test_f_key_other_than_e_key_is_refused`
- `tests/test_mutation_survivors_binary_hmc.py::VerifierRefusesKeysTheProverRefuses::test_g_key_other_than_base_key_is_refused`

### 2. `23272f3` fix(binary-relation): take public mask commitments, gate challenge and weights

Files run: `tests/test_binary_relation.py`, `tests/test_mutation_survivors_binary_relation.py`. Fix commit B0: 39 passed, 16 subtests passed; with the fix undone (B1): 29 failed, 21 passed, 5 subtests passed. Master control method: reverse-apply.

- `tests/test_binary_relation.py::BinaryRelationTests::test_partial_amortized_opening_equation`
- `tests/test_binary_relation.py::BinaryRelationTests::test_tampered_opening_fails`
- `tests/test_binary_relation.py::FindingsClosed::test_a_challenge_zero_modulo_q_is_refused`
- `tests/test_binary_relation.py::FindingsClosed::test_a_weight_zero_modulo_q_is_refused`
- `tests/test_binary_relation.py::FindingsClosed::test_mask_commitments_are_gated_like_bit_commitments`
- `tests/test_binary_relation.py::FindingsClosed::test_masks_that_do_not_open_the_public_mask_commitments_are_refused`
- `tests/test_binary_relation.py::FindingsClosed::test_non_integer_weights_are_refused`
- `tests/test_binary_relation.py::FindingsClosed::test_the_constructor_refuses_true_and_float_bits`
- `tests/test_mutation_survivors_binary_relation.py::BatchedOpening::test_a_q_minus_one_bit_commitment_is_canonical`
- `tests/test_mutation_survivors_binary_relation.py::BatchedOpening::test_a_tampered_commitment_or_opening_is_refused`
- `tests/test_mutation_survivors_binary_relation.py::BatchedOpening::test_a_zero_bit_commitment_is_canonical`
- `tests/test_mutation_survivors_binary_relation.py::BatchedOpening::test_honest_batch_is_accepted`
- `tests/test_mutation_survivors_binary_relation.py::BatchedOpening::test_unit_weights_and_unit_challenge_still_accept`
- `tests/test_mutation_survivors_binary_relation.py::BatchGates::test_an_empty_batch_is_refused`
- `tests/test_mutation_survivors_binary_relation.py::BatchGates::test_each_list_length_is_checked`
- `tests/test_mutation_survivors_binary_relation.py::BatchGates::test_non_canonical_commitments_are_refused`
- `tests/test_mutation_survivors_binary_relation.py::BatchGates::test_non_integer_challenge_is_refused`
- `tests/test_mutation_survivors_binary_relation.py::BatchGates::test_the_challenge_gate_runs_before_any_identity_is_built`
- `tests/test_mutation_survivors_binary_relation.py::BatchGates::test_wrong_widths_are_refused_by_the_batch_gate`

### 3. `456336a` fix(experimental-node): keep unspent commitments unique and drop dead gates

Files run: `tests/test_mutation_survivors_experimental_node.py`, `tests/test_node_rejection_coverage.py`, `tests/test_verifier_check_order.py`. Fix commit B0: 50 passed, 19 subtests passed; with the fix undone (B1): 12 failed, 43 passed, 14 subtests passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_experimental_node.py::Construction::test_genesis_refuses_a_commitment_minted_twice`
- `tests/test_mutation_survivors_experimental_node.py::Construction::test_genesis_with_trailing_bytes_is_refused_as_noncanonical`
- `tests/test_mutation_survivors_experimental_node.py::Construction::test_two_outputs_can_never_share_a_note_id_or_a_commitment`
- `tests/test_mutation_survivors_experimental_node.py::Transfers::test_output_repeating_a_held_commitment_is_refused`
- `tests/test_verifier_check_order.py::RefusalOrderCensusTests::test_every_documented_step_is_implemented`
- `tests/test_verifier_check_order.py::RefusalOrderCensusTests::test_every_refusal_reason_is_documented`
- `tests/test_verifier_check_order.py::RefusalOrderCensusTests::test_refusals_are_raised_in_step_order`
- `tests/test_verifier_check_order.py::RefusalOrderCensusTests::test_the_order_reader_sees_every_step`
- `tests/test_verifier_check_order.py::ControlTests::test_control_the_order_reader_catches_a_swapped_pair`

### 4. `556cda3` fix(two-transcript-extraction): refuse zero-divisor y and negative positions

Files run: `tests/test_mutation_survivors_two_transcript_extraction.py`. Fix commit B0: 23 passed, 34 subtests passed; with the fix undone (B1): 6 failed, 23 passed, 28 subtests passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_two_transcript_extraction.py::ZeroDivisorRelaxation::test_a_zero_divisor_challenge_difference_is_refused`
- `tests/test_mutation_survivors_two_transcript_extraction.py::NegativePositionsAreOutsideTheGrid::test_negative_row_or_column_is_refused`

### 5. `b67d5a5` fix(hmc-binding-experiment): skip zero-message differences, publish both bounds

Files run: `tests/test_hmc_binding_experiment.py`, `tests/test_mutation_survivors_hmc_binding_experiment.py`. Fix commit B0: 27 passed; with the fix undone (B1): 17 failed, 10 passed. Master control method: reverse-apply.

- `tests/test_hmc_binding_experiment.py::HMCBindingExperimentTests::test_result_publishes_both_bounds`
- `tests/test_hmc_binding_experiment.py::HMCBindingExperimentTests::test_zero_message_difference_is_not_a_collision`
- `tests/test_hmc_binding_experiment.py::HMCBindingExperimentTests::test_zero_relaxation_is_refused`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::SecondImplementation::test_box_with_larger_message_bound`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::SecondImplementation::test_capped_search_is_the_prefix`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::SecondImplementation::test_capped_search_with_larger_message_bound`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::SecondImplementation::test_full_search_matches_whole`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::SecondImplementation::test_swapped_bounds_are_told_apart`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::SecondImplementation::test_unit_relaxation_on_unit_key_finds_m_plus_r_zero`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::HandWorked::test_binding_holds_property`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::HandWorked::test_default_cap_is_32`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::HandWorked::test_one_point_box_checks_nothing`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::HandWorked::test_opening_box_empty`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::HandWorked::test_records_are_frozen`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::HandWorked::test_zero_message_box_checks_nothing`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::Gates::test_cap_one_accepted`
- `tests/test_mutation_survivors_hmc_binding_experiment.py::Gates::test_zero_relaxation`

### 6. `15789ff` fix(hmc-binding-reduction): refuse non-finite delta, non-integer inputs and list-vs-tuple collisions

Files run: `tests/test_mutation_survivors_hmc_binding_reduction.py`. Fix commit B0: 27 passed; with the fix undone (B1): 4 failed, 23 passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_hmc_binding_reduction.py::DeriveGateTests::test_same_openings_as_list_and_tuple_are_not_a_collision`
- `tests/test_mutation_survivors_hmc_binding_reduction.py::ReviewFindingsTests::test_docstring_does_not_claim_an_external_bound_is_checked`
- `tests/test_mutation_survivors_hmc_binding_reduction.py::ReviewFindingsTests::test_non_finite_delta_is_refused`
- `tests/test_mutation_survivors_hmc_binding_reduction.py::ReviewFindingsTests::test_non_integer_dimensions_and_beta_are_refused`

### 7. `78221e3` fix(lattice-estimate): refuse non-integer inputs, fix refusal messages

Files run: `tests/test_mutation_survivors_lattice_estimate.py`. Fix commit B0: 35 passed; with the fix undone (B1): 8 failed, 27 passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_lattice_estimate.py::EstimateTests::test_non_integer_norm_bound_is_refused`
- `tests/test_mutation_survivors_lattice_estimate.py::ReviewFindingsTests::test_blocksize_between_fifty_and_lo_names_lo`
- `tests/test_mutation_survivors_lattice_estimate.py::ReviewFindingsTests::test_delta_below_ceiling_factor_is_called_too_small`
- `tests/test_mutation_survivors_lattice_estimate.py::ReviewFindingsTests::test_fractional_and_bool_inputs_are_refused`
- `tests/test_mutation_survivors_lattice_estimate.py::ReviewFindingsTests::test_integer_ranks_cannot_reach_a_non_positive_denominator`
- `tests/test_mutation_survivors_lattice_estimate.py::ReviewFindingsTests::test_nan_delta_is_refused_by_the_solver`
- `tests/test_mutation_survivors_lattice_estimate.py::ReviewFindingsTests::test_nan_norm_bound_is_refused`
- `tests/test_mutation_survivors_lattice_estimate.py::ReviewFindingsTests::test_nan_rank_is_refused_not_estimated`

### 8. `0e5183f` fix(cycle-masking): refuse non-integer responses and underived masks

Files run: `tests/test_mutation_survivors_cycle_masking.py`. Fix commit B0: 27 passed; with the fix undone (B1): 5 failed, 22 passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_cycle_masking.py::Derivation::test_a_single_sample_is_refused_by_derive_itself`
- `tests/test_mutation_survivors_cycle_masking.py::Findings20261225::test_a_mask_built_from_lists_is_hashable_and_not_mutable`
- `tests/test_mutation_survivors_cycle_masking.py::Findings20261225::test_a_non_integer_response_is_refused_not_called_zero`
- `tests/test_mutation_survivors_cycle_masking.py::Findings20261225::test_two_samples_are_refused_by_derive_itself`
- `tests/test_mutation_survivors_cycle_masking.py::Findings20261225::test_values_must_be_derived_from_sampled_values`

### 9. `cbc67c0` fix(goodness-of-fit): reject forbidden observations and count merges once

Files run: `tests/test_mutation_survivors_goodness_of_fit.py`. Fix commit B0: 25 passed, 61 subtests passed; with the fix undone (B1): 14 failed, 22 passed, 50 subtests passed. Master control method: file-from-parent.

- `tests/test_mutation_survivors_goodness_of_fit.py::GoodnessOfFitByHand::test_default_threshold_fractional_expectations_and_an_unobserved_tail`
- `tests/test_mutation_survivors_goodness_of_fit.py::GoodnessOfFitByHand::test_trailing_low_bins_merge_into_the_last_bin_by_default`
- `tests/test_mutation_survivors_goodness_of_fit.py::FindingsClosed::test_a_tiny_shape_below_the_seam_keeps_full_precision`
- `tests/test_mutation_survivors_goodness_of_fit.py::FindingsClosed::test_an_observation_the_law_forbids_rejects_wherever_it_sits`
- `tests/test_mutation_survivors_goodness_of_fit.py::FindingsClosed::test_docstrings_name_only_oracles_that_exist`
- `tests/test_mutation_survivors_goodness_of_fit.py::FindingsClosed::test_merged_bin_count_is_support_minus_bins_used_at_either_end`
- `tests/test_mutation_survivors_goodness_of_fit.py::FindingsClosed::test_small_shapes_agree_with_the_other_routes`

### 10. `a95dd1f` fix(protocol1-rejection-audit): refuse non-binary bits and drop dead code

Files run: `tests/test_mutation_survivors_protocol1_rejection_audit.py`, `tests/test_protocol1_rejection_audit.py`. Fix commit B0: 32 passed, 69 subtests passed; with the fix undone (B1): 5 failed, 30 passed, 66 subtests passed. Master control method: reverse-apply.

- `tests/test_protocol1_rejection_audit.py::RejectionAuditFindingsTests::test_bits_other_than_zero_or_one_are_refused`
- `tests/test_protocol1_rejection_audit.py::RejectionAuditFindingsTests::test_dead_code_is_gone`
- `tests/test_protocol1_rejection_audit.py::RejectionAuditFindingsTests::test_t_r_f_r_t_are_shape_checked_only_and_the_docstring_says_so`

### 11. `574b016` fix(protocol5-integer-trace): window f_0's expected value and refuse bad inputs

Files run: `tests/test_mutation_survivors_protocol5_integer_trace.py`, `tests/test_protocol5_integer_trace.py`. Fix commit B0: 49 passed, 207 subtests passed; with the fix undone (B1): 19 failed, 32 passed, 205 subtests passed. Master control method: file-from-parent.

- `tests/test_mutation_survivors_protocol5_integer_trace.py::TraceProtocol5Tests::test_full_trace_observations`
- `tests/test_mutation_survivors_protocol5_integer_trace.py::TraceProtocol5Tests::test_full_trace_summary`
- `tests/test_mutation_survivors_protocol5_integer_trace.py::TraceProtocol5Tests::test_mask_shorter_than_tail_stops_the_responses`
- `tests/test_mutation_survivors_protocol5_integer_trace.py::TraceProtocol5Tests::test_no_columns`
- `tests/test_mutation_survivors_protocol5_integer_trace.py::TraceProtocol5Tests::test_z_needs_both_mask_randomness_and_response`
- `tests/test_protocol5_integer_trace.py::F0ExpectedValueIsWindowedTests::test_challenge_8_column_5_tail_minus_1`
- `tests/test_protocol5_integer_trace.py::F0ExpectedValueIsWindowedTests::test_in_window_expected_value_is_not_flagged`
- `tests/test_protocol5_integer_trace.py::EvenModulusWindowTests::test_even_q_matches_the_ring_centering`
- `tests/test_protocol5_integer_trace.py::EvenModulusWindowTests::test_minus_half_q_beside_half_q_is_not_safe`
- `tests/test_protocol5_integer_trace.py::EvenModulusWindowTests::test_window_is_exactly_q_residues`
- `tests/test_protocol5_integer_trace.py::ModulusMismatchTests::test_cycle_mask_refuses_a_foreign_modulus`
- `tests/test_protocol5_integer_trace.py::ModulusMismatchTests::test_one_foreign_opening_is_refused`
- `tests/test_protocol5_integer_trace.py::ModulusMismatchTests::test_q_17_over_elements_on_q_97_is_refused`
- `tests/test_protocol5_integer_trace.py::OpeningShapeTests::test_lambdas_longer_than_openings_refused`
- `tests/test_protocol5_integer_trace.py::OpeningShapeTests::test_lambdas_shorter_than_openings_refused`
- `tests/test_protocol5_integer_trace.py::OpeningShapeTests::test_ragged_openings_refused_by_name`
- `tests/test_protocol5_integer_trace.py::CorrectedDocstringClaimTests::test_module_docstring_states_both`
- `tests/test_protocol5_integer_trace.py::CorrectedDocstringClaimTests::test_r_c_enters_only_through_z`

### 12. `0d57d65` fix(protocol1-integer-trace): name the g-response and zero-width gates

Files run: `tests/test_mutation_survivors_protocol1_integer_trace.py`. Fix commit B0: 41 passed, 9 subtests passed; with the fix undone (B1): 5 failed, 39 passed, 6 subtests passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_protocol1_integer_trace.py::TranscriptGates::test_g_response_from_another_ring_is_refused_by_name`
- `tests/test_mutation_survivors_protocol1_integer_trace.py::TranscriptGates::test_zero_opening_coordinates_are_refused_by_the_shape_gate`
- `tests/test_mutation_survivors_protocol1_integer_trace.py::AgreementScope::test_docstring_names_the_records_whose_agreement_cannot_fail`

### 13. `5451874` fix(linear-equation-transcript): full centered range, composed verifier

Files run: `tests/test_mutation_survivors_linear_equation_transcript.py`. Fix commit B0: 35 passed; with the fix undone (B1): 10 failed, 25 passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_linear_equation_transcript.py::CanonicalRange::test_accepts_exactly_the_centered_image`
- `tests/test_mutation_survivors_linear_equation_transcript.py::CanonicalRange::test_edges_at_17`
- `tests/test_mutation_survivors_linear_equation_transcript.py::CanonicalRange::test_empty_f0_refused`
- `tests/test_mutation_survivors_linear_equation_transcript.py::CanonicalRange::test_every_coefficient_must_fit`
- `tests/test_mutation_survivors_linear_equation_transcript.py::CanonicalRange::test_modulus_floor`
- `tests/test_mutation_survivors_linear_equation_transcript.py::ComposedVerifier::test_honest_transcript_accepted`
- `tests/test_mutation_survivors_linear_equation_transcript.py::ComposedVerifier::test_honest_transcript_at_the_lower_range_edge_accepted`
- `tests/test_mutation_survivors_linear_equation_transcript.py::ComposedVerifier::test_malformed_tail_returns_false`
- `tests/test_mutation_survivors_linear_equation_transcript.py::ComposedVerifier::test_overflowing_columns_refused_though_the_equation_holds`
- `tests/test_mutation_survivors_linear_equation_transcript.py::ComposedVerifier::test_wrong_opening_refused`

### 14. `30917cc` fix(zeta-cancellation): refuse a zero zeta, call the cancellation a construction

Files run: `tests/test_mutation_survivors_zeta_cancellation.py`, `tests/test_zeta_cancellation.py`. Fix commit B0: 29 passed, 2 subtests passed; with the fix undone (B1): 7 failed, 22 passed, 2 subtests passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_zeta_cancellation.py::ResultLogic::test_a_found_cancellation_over_budget_is_not_exploitable`
- `tests/test_mutation_survivors_zeta_cancellation.py::ResultLogic::test_the_budget_boundary_is_inclusive_and_nothing_found_is_not_exploitable`
- `tests/test_mutation_survivors_zeta_cancellation.py::Assessment::test_default_budget_is_one`
- `tests/test_mutation_survivors_zeta_cancellation.py::Assessment::test_tight_budget_is_outside`
- `tests/test_zeta_cancellation.py::ReviewFindingsTests::test_inflation_is_zetas_peak_because_the_unit_is_the_identity`
- `tests/test_zeta_cancellation.py::ReviewFindingsTests::test_the_cancellation_is_described_as_a_construction_not_a_search`
- `tests/test_zeta_cancellation.py::ReviewFindingsTests::test_zero_zeta_is_refused_not_assessed_exploitable`

### 15. `31ef2b4` fix(cancellation-bound): decide zero divisors exactly, fix docstrings

Files run: `tests/test_cancellation_bound.py`, `tests/test_mutation_survivors_cancellation_bound.py`. Fix commit B0: 55 passed, 6 subtests passed; with the fix undone (B1): 11 failed, 44 passed, 6 subtests passed. Master control method: reverse-apply.

- `tests/test_cancellation_bound.py::DegeneracyTests::test_composite_modulus_zero_divisor_is_seen`
- `tests/test_cancellation_bound.py::DegeneracyTests::test_detects_an_actual_annihilator`
- `tests/test_cancellation_bound.py::DegeneracyTests::test_docstrings_state_the_monomial_limit`
- `tests/test_cancellation_bound.py::DegeneracyTests::test_exact_test_agrees_with_brute_force_at_tiny_size`
- `tests/test_cancellation_bound.py::DegeneracyTests::test_unit_is_not_a_zero_divisor`
- `tests/test_cancellation_bound.py::DegeneracyTests::test_zero_element_is_a_zero_divisor`
- `tests/test_cancellation_bound.py::DocumentedClaimTests::test_brute_force_note_calls_its_result_the_box_minimum`
- `tests/test_cancellation_bound.py::DocumentedClaimTests::test_every_import_is_used`
- `tests/test_cancellation_bound.py::DocumentedClaimTests::test_heuristic_shrinks_as_accounts_grow`
- `tests/test_cancellation_bound.py::DocumentedClaimTests::test_refuted_cannot_be_overridden`
- `tests/test_mutation_survivors_cancellation_bound.py::Degeneracy::test_zero_divisor_without_monomial_annihilator_not_flagged`

### 16. `9fba401` fix(hmc-transcript): drop the unreachable and redundant boundary checks

Files run: `tests/test_hmc_transcript.py`, `tests/test_mutation_survivors_hmc_transcript.py`. Fix commit B0: 27 passed; with the fix undone (B1): 3 failed, 24 passed. Master control method: reverse-apply.

- `tests/test_hmc_transcript.py::HMCTranscriptAuditFindingsTests::test_prover_gate_on_representability_cannot_fire_so_it_is_gone`
- `tests/test_hmc_transcript.py::HMCTranscriptAuditFindingsTests::test_uncalled_helpers_are_removed`
- `tests/test_hmc_transcript.py::HMCTranscriptAuditFindingsTests::test_verifier_has_one_integer_boundary_check`

### 17. `63e2965` fix(independent-oracle): give the enumeration m residues and refuse bad input

Files run: `tests/test_independent_oracle_refuses_what_it_cannot_compute.py`, `tests/test_mutation_survivors_independent_oracle.py`. Fix commit B0: 34 passed, 19 subtests passed; with the fix undone (B1): 18 failed, 29 passed, 6 subtests passed. Master control method: reverse-apply.

- `tests/test_independent_oracle_refuses_what_it_cannot_compute.py::ModulusSetsExactlyMValuesTests::test_even_modulus_by_hand`
- `tests/test_independent_oracle_refuses_what_it_cannot_compute.py::ModulusSetsExactlyMValuesTests::test_matches_brute_force_over_centred_residues`
- `tests/test_independent_oracle_refuses_what_it_cannot_compute.py::ModulusSetsExactlyMValuesTests::test_moduli_four_and_five_differ`
- `tests/test_independent_oracle_refuses_what_it_cannot_compute.py::EmptyRandomnessTests::test_empty_randomness_with_zero_length_rows_refused`
- `tests/test_independent_oracle_refuses_what_it_cannot_compute.py::AddEmptyVectorTests::test_two_empty_vectors_refused`
- `tests/test_independent_oracle_refuses_what_it_cannot_compute.py::ModulusQCheckedTests::test_add_refuses_q_below_two`
- `tests/test_independent_oracle_refuses_what_it_cannot_compute.py::ModulusQCheckedTests::test_commit_refuses_q_below_two`
- `tests/test_independent_oracle_refuses_what_it_cannot_compute.py::ModulusQCheckedTests::test_mul_refuses_q_below_two`
- `tests/test_mutation_survivors_independent_oracle.py::ExhaustiveRelationTests::test_width_two`

### 18. `4958479` fix(protocol1-simulator): check inputs before the abort draw, apply bounds

Files run: `tests/test_mutation_survivors_protocol1_simulator.py`. Fix commit B0: 42 passed; with the fix undone (B1): 9 failed, 33 passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_protocol1_simulator.py::GateTests::test_key_g_with_more_rows_has_its_own_gate`
- `tests/test_mutation_survivors_protocol1_simulator.py::FindingTests::test_aborted_draw_still_refuses_invalid_input`
- `tests/test_mutation_survivors_protocol1_simulator.py::FindingTests::test_all_exports_the_abort_wrapper`
- `tests/test_mutation_survivors_protocol1_simulator.py::FindingTests::test_bound_reads_centred_coefficients`
- `tests/test_mutation_survivors_protocol1_simulator.py::FindingTests::test_ef_ring_rows_have_their_own_gate`
- `tests/test_mutation_survivors_protocol1_simulator.py::FindingTests::test_g_response_over_bound_is_refused`
- `tests/test_mutation_survivors_protocol1_simulator.py::FindingTests::test_zb_over_bound_is_refused`
- `tests/test_mutation_survivors_protocol1_simulator.py::FindingTests::test_zg_over_bound_is_refused`
- `tests/test_mutation_survivors_protocol1_simulator.py::FindingTests::test_zg_width_checked_against_key_f`

### 19. `8941c79` fix(protocol1-shvzk-compare): close the ROADMAP code findings

Files run: `tests/test_mutation_survivors_protocol1_shvzk_compare.py`. Fix commit B0: 40 passed, 9 subtests passed; with the fix undone (B1): 19 failed, 30 passed. Master control method: file-from-parent.

- `tests/test_mutation_survivors_protocol1_shvzk_compare.py::ComparisonAgainstSecondImplementation::test_default_g_position_is_row_zero_column_zero`
- `tests/test_mutation_survivors_protocol1_shvzk_compare.py::ComparisonAgainstSecondImplementation::test_no_honest_accept_leaves_the_marginals_empty`
- `tests/test_mutation_survivors_protocol1_shvzk_compare.py::ComparisonAgainstSecondImplementation::test_tight_bounds_mix_every_outcome`
- `tests/test_mutation_survivors_protocol1_shvzk_compare.py::ComparisonAgainstSecondImplementation::test_two_rows_by_three_columns`
- `tests/test_mutation_survivors_protocol1_shvzk_compare.py::ComparisonAgainstSecondImplementation::test_wide_bounds`
- `tests/test_mutation_survivors_protocol1_shvzk_compare.py::ComparisonAgainstSecondImplementation::test_witness_bearing_g_position`
- `tests/test_mutation_survivors_protocol1_shvzk_compare.py::FindingsClosed::test_exact_distance_of_one_is_published_as_one`
- `tests/test_mutation_survivors_protocol1_shvzk_compare.py::FindingsClosed::test_malformed_witness_is_refused_not_counted_as_rejection`
- `tests/test_mutation_survivors_protocol1_shvzk_compare.py::FindingsClosed::test_no_dead_simulator_log_list`
- `tests/test_mutation_survivors_protocol1_shvzk_compare.py::FindingsClosed::test_published_collision_statistics_are_not_one_bin`
- `tests/test_mutation_survivors_protocol1_shvzk_compare.py::FindingsClosed::test_rejection_audit_refusal_is_raised_not_counted`
- `tests/test_mutation_survivors_protocol1_shvzk_compare.py::FindingsClosed::test_results_do_not_inherit_the_callers_decimal_context`

### 20. `aa60dfa` fix(msis-hardness): bisect on the falling branch, refuse non-finite beta

Files run: `tests/test_mutation_survivors_msis_hardness.py`. Fix commit B0: 32 passed, 41 subtests passed; with the fix undone (B1): 5 failed, 32 passed, 36 subtests passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_msis_hardness.py::InversionBelowThePeak::test_delta_just_below_the_peak_inverts_on_the_falling_branch`
- `tests/test_mutation_survivors_msis_hardness.py::NonFiniteBeta::test_nan_and_infinite_beta_are_refused`

### 21. `6e28adb` fix(mlwe-hardness): publish the sample-limited costs, tell note lengths apart

Files run: `tests/test_mutation_survivors_mlwe_hardness.py`. Fix commit B0: 30 passed; with the fix undone (B1): 15 failed, 15 passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_mlwe_hardness.py::PaperProfile::test_the_notes_in_full`
- `tests/test_mutation_survivors_mlwe_hardness.py::PaperProfile::test_the_paper_delta_note_tells_its_two_lengths_apart`
- `tests/test_mutation_survivors_mlwe_hardness.py::PaperProfile::test_the_sample_limited_costs_are_published`
- `tests/test_mutation_survivors_mlwe_hardness.py::PaperProfile::test_the_summary_is_the_closed_form_analysis`
- `tests/test_mutation_survivors_mlwe_hardness.py::CriterionHoldsOnlyThroughTheSampleCap::test_no_delta_reaches_beta_at_the_capped_samples`
- `tests/test_mutation_survivors_mlwe_hardness.py::CriterionHoldsOnlyThroughTheSampleCap::test_the_notes_in_full`
- `tests/test_mutation_survivors_mlwe_hardness.py::CriterionHoldsOnlyThroughTheSampleCap::test_the_summary_is_the_closed_form_analysis`
- `tests/test_mutation_survivors_mlwe_hardness.py::WideInstance::test_not_limited_but_the_criterion_holds`
- `tests/test_mutation_survivors_mlwe_hardness.py::WideInstance::test_unlimited_means_the_sample_limited_figures_are_the_same`
- `tests/test_mutation_survivors_mlwe_hardness.py::MiddleInstance::test_only_the_sample_limited_note_appears`
- `tests/test_mutation_survivors_mlwe_hardness.py::MiddleInstance::test_the_column_count_lies_between_the_two_optima`
- `tests/test_mutation_survivors_mlwe_hardness.py::CappedBlockSizeUnresolved::test_the_capped_delta_is_published_without_costs`
- `tests/test_mutation_survivors_mlwe_hardness.py::SampleLimitedRootHermite::test_the_gate_and_the_closed_form`
- `tests/test_mutation_survivors_mlwe_hardness.py::BlockSizeJustAboveFifty::test_no_regime_note_and_the_costs_follow_the_block_size`
- `tests/test_mutation_survivors_mlwe_hardness.py::UnresolvedBlockSize::test_an_unresolved_report_has_no_costs_and_says_why`

### 22. `f42772e` fix(mixed-bound-msis): guard both extremes alike and refuse non-finite bounds

Files run: `tests/test_mixed_bound_msis_findings.py`. Fix commit B0: 11 passed; with the fix undone (B1): 8 failed, 3 passed. Master control method: file-from-parent.

- `tests/test_mixed_bound_msis_findings.py::DocstringFormulaTests::test_docstring_states_the_minus_one`
- `tests/test_mixed_bound_msis_findings.py::RelaxedDegenerateTests::test_point_interval_at_one_is_not_an_estimator_error`
- `tests/test_mixed_bound_msis_findings.py::TightAgainstQTests::test_tight_bound_at_or_above_q_is_flagged_like_the_relaxed`
- `tests/test_mixed_bound_msis_findings.py::TightAgainstQTests::test_tight_bound_equal_to_q_is_flagged`
- `tests/test_mixed_bound_msis_findings.py::NonFiniteBoundTests::test_infinite_block_bound_is_refused_by_name`
- `tests/test_mixed_bound_msis_findings.py::NonFiniteBoundTests::test_infinite_relaxed_bound_is_refused_by_name`
- `tests/test_mixed_bound_msis_findings.py::NonFiniteBoundTests::test_nan_block_bound_is_refused_by_name`
- `tests/test_mixed_bound_msis_findings.py::NonFiniteBoundTests::test_nan_relaxed_bound_is_refused_by_name`

### 23. `134898c` fix(paper-bounds): pin precision, admit omega 0, coerce delta, gate S at two

Files run: `tests/test_mutation_survivors_paper_bounds.py`, `tests/test_paper_bounds.py`. Fix commit B0: 60 passed, 91 subtests passed; with the fix undone (B1): 28 failed, 53 passed, 70 subtests passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_paper_bounds.py::GammaBinReduced::test_refuses_s_above_two`
- `tests/test_mutation_survivors_paper_bounds.py::Eq2::test_delta_is_not_rounded_through_a_float`
- `tests/test_mutation_survivors_paper_bounds.py::Eq2::test_non_numeric_delta_is_refused_by_message`
- `tests/test_mutation_survivors_paper_bounds.py::Eq2::test_numeric_string_delta_is_coerced_like_phi`
- `tests/test_mutation_survivors_paper_bounds.py::GammaLE::test_omega_zero_is_defined`
- `tests/test_mutation_survivors_paper_bounds.py::GammaLE::test_refuses_each_nonpositive`
- `tests/test_mutation_survivors_paper_bounds.py::GammaLE::test_refuses_negative_omega`
- `tests/test_mutation_survivors_paper_bounds.py::CallerContext::test_mu_three_at_precision_28_is_the_80_digit_figure`
- `tests/test_mutation_survivors_paper_bounds.py::CallerContext::test_same_figures_at_any_caller_precision`
- `tests/test_mutation_survivors_paper_bounds.py::CallerContext::test_same_figures_in_a_worker_thread`
- `tests/test_paper_bounds.py::GammaLeTests::test_accepts_zero_omega_and_rejects_negative`

### 24. `d08ae33` fix(parameter-validation): refuse non-integer inputs at the gate

Files run: `tests/test_mutation_survivors_parameter_validation.py`. Fix commit B0: 28 passed, 40 subtests passed; with the fix undone (B1): 20 failed, 27 passed, 21 subtests passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_parameter_validation.py::CodeFindingsClosed::test_a_non_integer_modulus_is_a_validation_error`
- `tests/test_mutation_survivors_parameter_validation.py::CodeFindingsClosed::test_a_non_integer_width_is_a_validation_error`
- `tests/test_mutation_survivors_parameter_validation.py::CodeFindingsClosed::test_an_underflowing_float_dimension_is_refused_as_a_dimension`
- `tests/test_mutation_survivors_parameter_validation.py::CodeFindingsClosed::test_each_protocol1_float_dimension_is_refused_as_a_dimension`
- `tests/test_mutation_survivors_parameter_validation.py::CodeFindingsClosed::test_each_protocol5_non_integer_dimension_is_refused_by_the_gate`

### 25. `5561006` fix(parameterization): refuse labels, composite q, over-budget and non-finite candidates

Files run: `tests/test_mutation_survivors_parameterization.py`, `tests/test_parameterization.py`. Fix commit B0: 30 passed, 4 subtests passed; with the fix undone (B1): 11 failed, 23 passed. Master control method: reverse-apply.

- `tests/test_parameterization.py::ReviewFindingTests::test_a_candidate_cannot_be_labelled_secure`
- `tests/test_parameterization.py::ReviewFindingTests::test_a_composite_modulus_is_refused`
- `tests/test_parameterization.py::ReviewFindingTests::test_a_large_prime_modulus_is_accepted`
- `tests/test_parameterization.py::ReviewFindingTests::test_an_empty_candidate_tuple_reports_no_candidates`
- `tests/test_parameterization.py::ReviewFindingTests::test_budget_above_the_response_bound_is_refused`
- `tests/test_parameterization.py::ReviewFindingTests::test_message_columns_says_why_it_equals_amount_bits`
- `tests/test_parameterization.py::ReviewFindingTests::test_non_finite_sampling_widths_are_refused`
- `tests/test_parameterization.py::ReviewFindingTests::test_rough_response_budget_is_annotated_float`

### 26. `c605f88` fix(nonadaptive-zeta): close the three adversarial-review code findings

Files run: `tests/test_mutation_survivors_nonadaptive_zeta.py`. Fix commit B0: 32 passed, 3 subtests passed; with the fix undone (B1): 14 failed, 21 passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_nonadaptive_zeta.py::Residual::test_published_fields`
- `tests/test_mutation_survivors_nonadaptive_zeta.py::ReviewFindingsFixed::test_a_report_of_no_attempts_refused`
- `tests/test_mutation_survivors_nonadaptive_zeta.py::ReviewFindingsFixed::test_an_attempt_reaches_at_least_one_zeta`
- `tests/test_mutation_survivors_nonadaptive_zeta.py::ReviewFindingsFixed::test_counts_must_be_integers`
- `tests/test_mutation_survivors_nonadaptive_zeta.py::ReviewFindingsFixed::test_empty_statement_refused_under_the_adaptive_probe`
- `tests/test_mutation_survivors_nonadaptive_zeta.py::ReviewFindingsFixed::test_empty_statement_refused_under_the_statement_bound_probe`
- `tests/test_mutation_survivors_nonadaptive_zeta.py::ReviewFindingsFixed::test_more_variants_than_attempts_refused`
- `tests/test_mutation_survivors_nonadaptive_zeta.py::ReviewFindingsFixed::test_more_zetas_than_attempts_refused`
- `tests/test_mutation_survivors_nonadaptive_zeta.py::ReviewFindingsFixed::test_negative_variant_count_refused`
- `tests/test_mutation_survivors_nonadaptive_zeta.py::ReviewFindingsFixed::test_residual_value_default_is_the_2_64_saving`
- `tests/test_mutation_survivors_nonadaptive_zeta.py::ReviewFindingsFixed::test_residual_value_follows_the_query_budget`
- `tests/test_mutation_survivors_nonadaptive_zeta.py::ReviewFindingsFixed::test_statement_fixed_and_steerable_together_refused`

### 27. `d42e31b` fix(simulator-rejection): name mu overflow and check comparison counts

Files run: `tests/test_mutation_survivors_simulator_rejection.py`, `tests/test_simulator_rejection_findings.py`. Fix commit B0: 35 passed; with the fix undone (B1): 17 failed, 18 passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_simulator_rejection.py::Comparison::test_zero_attempts_are_refused`
- `tests/test_simulator_rejection_findings.py::OverflowIsNamed::test_tiny_phi_decision_raises_simulator_rejection_error`
- `tests/test_simulator_rejection_findings.py::OverflowIsNamed::test_tiny_phi_raises_simulator_rejection_error`
- `tests/test_simulator_rejection_findings.py::PrecisionIsDeclared::test_probability_in_worker_thread_has_80_digits`
- `tests/test_simulator_rejection_findings.py::PrecisionIsDeclared::test_probability_under_low_caller_precision_has_80_digits`
- `tests/test_simulator_rejection_findings.py::PrecisionIsDeclared::test_target_rate_in_worker_thread_has_80_digits`
- `tests/test_simulator_rejection_findings.py::PrecisionIsDeclared::test_target_rate_under_low_caller_precision_has_80_digits`
- `tests/test_simulator_rejection_findings.py::PrecisionIsDeclared::test_worker_thread_decision_matches_main_thread`
- `tests/test_simulator_rejection_findings.py::WithinDocstringIsAccurate::test_docstring_names_the_caller_supplied_target`
- `tests/test_simulator_rejection_findings.py::CountsAreChecked::test_accepts_above_attempts_refused`
- `tests/test_simulator_rejection_findings.py::CountsAreChecked::test_accepts_with_zero_attempts_refused`
- `tests/test_simulator_rejection_findings.py::CountsAreChecked::test_empty_comparison_refused`
- `tests/test_simulator_rejection_findings.py::CountsAreChecked::test_negative_accepts_refused`
- `tests/test_simulator_rejection_findings.py::CountsAreChecked::test_negative_attempts_refused`
- `tests/test_simulator_rejection_findings.py::CountsAreChecked::test_non_integer_counts_refused`
- `tests/test_simulator_rejection_findings.py::CountsAreChecked::test_zero_honest_attempts_refused`
- `tests/test_simulator_rejection_findings.py::CountsAreChecked::test_zero_simulator_attempts_refused`

### 28. `6141657` fix(statistical-distance): close the five recorded code findings

Files run: `tests/test_mutation_survivors_statistical_distance.py`. Fix commit B0: 28 passed, 56 subtests passed; with the fix undone (B1): 25 failed, 26 passed, 33 subtests passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_statistical_distance.py::CodeFindingsFixed::test_a_large_sigma_gives_a_finite_omitted_mass`
- `tests/test_mutation_survivors_statistical_distance.py::CodeFindingsFixed::test_non_finite_inputs_are_refused_by_name`
- `tests/test_mutation_survivors_statistical_distance.py::CodeFindingsFixed::test_the_result_does_not_depend_on_the_callers_precision`
- `tests/test_mutation_survivors_statistical_distance.py::CodeFindingsFixed::test_the_truncation_tv_is_the_bare_ratio_and_never_above_one`
- `tests/test_mutation_survivors_statistical_distance.py::CodeFindingsFixed::test_zero_coordinates_still_refuse_a_bad_profile`

### 29. `7c4918f` fix(shvzk-empirical-stats): close the campaign code findings

Files run: `tests/test_mutation_survivors_shvzk_empirical_stats.py`, `tests/test_shvzk_empirical_stats.py`. Fix commit B0: 30 passed, 5 subtests passed; with the fix undone (B1): 12 failed, 18 passed, 5 subtests passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_shvzk_empirical_stats.py::PrefixStats::test_every_field_at_a_one_byte_prefix`
- `tests/test_mutation_survivors_shvzk_empirical_stats.py::PrefixStats::test_generators_are_accepted`
- `tests/test_mutation_survivors_shvzk_empirical_stats.py::DigestStats::test_every_field_at_a_one_byte_digest`
- `tests/test_mutation_survivors_shvzk_empirical_stats.py::DigestStats::test_generators_are_accepted`
- `tests/test_shvzk_empirical_stats.py::CodeFindingsClosed::test_min_entropy_fields_are_documented_as_plug_in_estimates`
- `tests/test_shvzk_empirical_stats.py::CodeFindingsClosed::test_results_do_not_depend_on_the_callers_decimal_context`
- `tests/test_shvzk_empirical_stats.py::CodeFindingsClosed::test_sample_sets_are_typed_as_iterables`
- `tests/test_shvzk_empirical_stats.py::CodeFindingsClosed::test_the_chi_square_divisor_carries_no_dead_guard`
- `tests/test_shvzk_empirical_stats.py::CodeFindingsClosed::test_the_module_docstring_says_the_exact_tv_is_unbinned`
- `tests/test_shvzk_empirical_stats.py::CodeFindingsClosed::test_there_is_no_pooled_distinct_field_duplicating_bins`
- `tests/test_shvzk_empirical_stats.py::CodeFindingsClosed::test_unreachable_empty_branches_are_gone`
- `tests/test_shvzk_empirical_stats.py::CodeFindingsClosed::test_values_are_computed_at_80_digits`

### 30. `4c6105f` fix(truncation-distance): close the five recorded code findings

Files run: `tests/test_mutation_survivors_truncation_distance.py`, `tests/test_truncation_distance.py`, `tests/test_truncation_distance_review_findings.py`. Fix commit B0: 58 passed, 42 subtests passed; with the fix undone (B1): 12 failed, 48 passed, 40 subtests passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_truncation_distance.py::Profile::test_soundness_has_no_tolerance`
- `tests/test_mutation_survivors_truncation_distance.py::RequiredTail::test_search_range_edge`
- `tests/test_truncation_distance_review_findings.py::DocstringRuleOfThumb::test_eleven_and_a_half_is_named_as_short`
- `tests/test_truncation_distance_review_findings.py::DocstringRuleOfThumb::test_the_stated_sigma_count_buys_two_to_the_minus_100`
- `tests/test_truncation_distance_review_findings.py::SearchRangeGateReadsTheAnswer::test_answer_past_the_limit_is_refused`
- `tests/test_truncation_distance_review_findings.py::SearchRangeGateReadsTheAnswer::test_answer_under_the_limit_is_returned`
- `tests/test_truncation_distance_review_findings.py::ReferenceSumReach::test_profile_distance_default_reach_is_exact_for_wide_sigma`
- `tests/test_truncation_distance_review_findings.py::ReferenceSumReach::test_profile_distance_passes_extra_terms`
- `tests/test_truncation_distance_review_findings.py::ReferenceSumReach::test_wide_sigma_default_reach_is_exact`
- `tests/test_truncation_distance_review_findings.py::NonFiniteSigmaRefused::test_every_entry_point_refuses_nan_and_infinite_sigma`
- `tests/test_truncation_distance_review_findings.py::SoundnessHasNoSlack::test_a_bound_below_the_exact_value_is_unsound`

### 31. `4d62e96` fix(shvzk-bound): correct tail figures, raise SHVZKError, drop dead field

Files run: `tests/test_mutation_survivors_shvzk_bound.py`, `tests/test_shvzk_bound.py`. Fix commit B0: 37 passed, 15 subtests passed; with the fix undone (B1): 23 failed, 29 passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_shvzk_bound.py::Assessment::test_the_report_at_the_shipped_tail`
- `tests/test_mutation_survivors_shvzk_bound.py::Assessment::test_the_report_follows_a_different_sampler_tail`
- `tests/test_mutation_survivors_shvzk_bound.py::CodeFindingsFixed::test_a_bad_tail_multiplier_is_refused`
- `tests/test_mutation_survivors_shvzk_bound.py::CodeFindingsFixed::test_a_tail_of_zero_is_refused`
- `tests/test_mutation_survivors_shvzk_bound.py::CodeFindingsFixed::test_an_empty_bound_is_refused`
- `tests/test_mutation_survivors_shvzk_bound.py::CodeFindingsFixed::test_bad_family_fields_are_refused`
- `tests/test_mutation_survivors_shvzk_bound.py::CodeFindingsFixed::test_the_docstring_states_those_tails`
- `tests/test_mutation_survivors_shvzk_bound.py::CodeFindingsFixed::test_the_finding_quotes_the_truncation_solver_not_12_25`
- `tests/test_mutation_survivors_shvzk_bound.py::CodeFindingsFixed::test_the_finding_says_when_the_shipped_tail_falls_short`
- `tests/test_mutation_survivors_shvzk_bound.py::CodeFindingsFixed::test_the_unread_commitment_field_is_gone`

### 32. `6728af4` fix(ring-units): correct three docstring claims measured false

Files run: `tests/test_ring_units_docstring_claims.py`. Fix commit B0: 6 passed; with the fix undone (B1): 3 failed, 3 passed. Master control method: reverse-apply.

- `tests/test_ring_units_docstring_claims.py::FieldShapedClaim::test_module_docstring_does_not_claim_irreducibility_from_q_mod_8`
- `tests/test_ring_units_docstring_claims.py::PrimalityGateClaims::test_is_unit_docstring_names_the_raise`
- `tests/test_ring_units_docstring_claims.py::PrimalityGateClaims::test_module_docstring_does_not_say_q_is_assumed_prime`

### 33. `c14aeb6` fix(protocol1-independent-oracle): refuse zero-width keys and drop dead code

Files run: `tests/test_protocol1_independent_oracle.py`. Fix commit B0: 11 passed; with the fix undone (B1): 3 failed, 8 passed. Master control method: reverse-apply.

- `tests/test_protocol1_independent_oracle.py::ZeroWidthKeyAndDeadCode::test_every_assigned_local_is_read`
- `tests/test_protocol1_independent_oracle.py::ZeroWidthKeyAndDeadCode::test_module_has_no_dead_flatten_helper`
- `tests/test_protocol1_independent_oracle.py::ZeroWidthKeyAndDeadCode::test_zero_width_key_polynomials_refused_with_module_error`

### 34. `1fa03cd` fix(protocol1-sampled): hand the published zeta and x to the verifier

Files run: `tests/test_mutation_survivors_protocol1_sampled.py`. Fix commit B0: 31 passed, 26 subtests passed; with the fix undone (B1): 2 failed, 29 passed, 26 subtests passed. Master control method: reverse-apply.

- `tests/test_mutation_survivors_protocol1_sampled.py::PublishedChallengesAreVerifiedTests::test_a_wrapper_x_that_differs_from_the_proof_is_refused`
- `tests/test_mutation_survivors_protocol1_sampled.py::PublishedChallengesAreVerifiedTests::test_verifier_is_handed_the_published_zeta_and_x`

## Verification

**Full gate at master `406ce0e`** (2026-12-25, 5090 rig, CPU only). This is the commit that adds the limit pins in `tests/test_by_design_limit_pins.py`.

- Command: `uv run --python 3.12 --with-requirements requirements-test.lock pytest -q`, using uv 0.14.0.
- Result: 3988 passed, 1470 subtests passed, 0 failed, 2 warnings, exit 0.
- Wall time: 4 min 06 s (246.03 s).
- Compared with the `39b835c` baseline (3982 passed, 1454 subtests), the totals rose by exactly the pins file's 6 passed and 16 subtests, so the pins ran inside the whole suite.

**Per-group control totals** (the A/C/B0/B1 runs described under Method):

| Run | Expected | Groups as expected |
|---|---|---|
| A, master | exit 0 | 34 of 34 |
| C, fix undone on master | exit 1 | 34 of 34 |
| B0, fix commit | exit 0 | 34 of 34 |
| B1, fix commit with its `pqct/` files at the parent | exit 1 | 34 of 34 |

In C and B1 the failing sets are identical in every group. Across C, 313 distinct failing tests were recorded (a test counts once however many of its subtests fail), and no collection or import errors occurred.
