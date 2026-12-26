# Behavioural kill audit of the 34 campaigns touched on 2026-12-25

Run on 2026-12-26 on the 5090 rig (CPU only), on the master tree of commit 27521c1, with no local changes.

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
