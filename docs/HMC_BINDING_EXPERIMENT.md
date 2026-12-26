# Bounded HMC binding experiment

`pqct.hmc_binding_experiment` exhaustively searches tiny centered difference boxes for
relaxed collisions

```text
y · (G_m Δm + G_r Δr) = 0 in R_q^n.
```

It records actual collision witnesses and the number of checked tuples. This is a
falsification tool only:

- no Module-SIS reduction;
- no hardness estimate;
- no extrapolation from an empty toy box;
- no statement about the generated matrix family at real dimensions;
- no production or 128-bit security claim.

A zero relaxation is refused (`BindingExperimentError`, "relaxation must be
nonzero"). In its place, a test uses a zero-divisor relaxation (y = x - 4 against
G_m = G_r = x + 4 in Z_17[x]/(x^2+1)) that sends every difference to zero, and so
intentionally finds a collision. A test can show that one small box has no
collision for one explicit toy key, but cannot establish binding.
