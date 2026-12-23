# Third-party notices

This repository is BSD-3-Clause (see [LICENSE](LICENSE)). It ships no code
copied from another project. The entries below are the external dependencies and
any third-party material that is referenced rather than redistributed.

## Runtime dependencies

| Dependency | Where it is used | Licence | Notes |
|---|---|---|---|
| `pqcrypto>=1.0.0` | `pqct/authorization.py`, `tests/test_authorization.py` | Apache-2.0 | The only entry in `requirements.txt`. Used for ML-DSA-65 (FIPS 204) signatures in the authorization path. Not vendored; installed from PyPI. |

Nothing else outside the Python standard library is imported by the shipped
package (`pqct/`). `pyproject.toml` declares `dependencies = []` because the
authorization module is the only consumer and its dependency is pinned in
`requirements.txt`.

## Development and tooling dependencies

These are used to run tests or to reproduce research figures. None is imported
by `pqct/`, and none is vendored.

| Dependency | Where it is used | Licence | Notes |
|---|---|---|---|
| `pytest` | test runner for `tests/` | MIT | Test-only. The suite also runs under `python -m unittest`, which needs nothing extra. |
| `fpylll` | `tools/reduce_cancellation_lattice.py` | GPL-2.0-or-later | **Copyleft.** Tool-only, never imported by `pqct/` or `tests/`. See the flag below. |
| SageMath | `tools/sage_sis_estimate.py` | GPL-3.0 | **Copyleft.** Tool-only, run explicitly as `sage -python tools/sage_sis_estimate.py`. See the flag below. |
| `numpy` | not imported by this repository | BSD-3-Clause | Listed because the differential-vector generator in `tools/` expects it in the reference environment; it is not a dependency of the package. |

## Third-party material that is referenced, not redistributed

| Material | Reference | Status |
|---|---|---|
| Gao et al., *Threshold Ring Signatures with Advanced Delegation, and Application to Cryptocurrency Independent of Pairings*, IACR ePrint 2021/1674 | <https://eprint.iacr.org/2021/1674> | Paper and figures are the authors' copyright. Cited by link and by equation number; not included in this tree. |
| GoldSaintEagle/RingCT_Implementation | <https://github.com/GoldSaintEagle/RingCT_Implementation> | **No licence.** All rights reserved by default. Read upstream for comparison; not included in this tree and not a dependency. |

## Flags

### `fpylll` and SageMath are copyleft

Both are **GPL**, and both are reachable only through files under `tools/`, which
are research scripts rather than part of the package. Verified: `grep -rln
"fpylll\|sage.all" pqct/` returns nothing, and neither tool is imported by
`tests/`. Installing them to run a research script does not affect the licence of
`pqct/`, but **do not** import either from `pqct/` without a licensing decision
first — doing so would pull GPL obligations into the shipped package.

`tools/sage_sis_estimate.py` also cannot run on a plain CPython: it needs
`from sage.all import RR`, so it requires a Sage environment.

### The Gao paper and the RingCT_Implementation checkout were removed

Both used to sit in `vendor/` as redistributed material — a PDF, a text
extraction and about 25 rendered PNG page crops of the ePrint paper, and a full
copy of a Go repository carrying no licence at all. Neither grants redistribution
rights, so neither can ship inside a BSD-3-Clause repository. Both are now
referenced by URL and by equation number instead.

The upstream RingCT_Implementation files remain in this repository's **public git
history** from before the removal. Removing files from the working tree does not
unpublish them: `git log --diff-filter=D` and a clone of any prior commit still
contain them. Undoing that would require a history rewrite (force-push) or
permission from the upstream author. That is an open decision for the repository
owner, recorded here rather than acted on.

## How this file was produced

Every row was checked against the tree rather than recalled:

- imports enumerated with `grep -rhoE "^(import|from) [a-zA-Z_][a-zA-Z0-9_.]*"`
  over `pqct/`, `tests/` and `tools/`, then filtered to non-stdlib names;
- licences read from installed package metadata
  (`importlib.metadata.metadata(...).get("License-Expression")`), not from
  memory;
- `pyproject.toml` and `requirements.txt` read directly.

`fpylll` and SageMath are not installed on the machine this file was written on,
so their licence identifiers come from their published terms rather than from
local metadata. That is the one row in this file not verified by a command here.
