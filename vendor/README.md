# This directory is intentionally empty

It used to hold material this repository has no right to redistribute:

- a copy of `github.com/GoldSaintEagle/RingCT_Implementation`, which carries
  **no licence at all** — all rights reserved by default;
- the Gao et al. IACR ePrint 2021/1674 paper as a PDF, a text extraction and
  about 25 rendered page crops, which are the authors' copyright.

Both were removed in `7894e1a` so that the BSD-3-Clause grant over this tree can
be valid. Read them at their own sources instead:

- <https://eprint.iacr.org/2021/1674> — cite by link and by equation number;
- <https://github.com/GoldSaintEagle/RingCT_Implementation> — read upstream.
  No licence, so not redistributed here and not a dependency.

`THIRD_PARTY.md` carries the full third-party position, and
`docs/REFERENCE_AUDIT.md` records what that upstream checkout was used to
establish.

The removed files remain in this repository's **public history**. Removing them
from the tree does not unpublish them: `git log --diff-filter=D` and a clone of
any prior commit still contain them. Undoing that would need a history rewrite
or the upstream author's permission, and it is the owner's decision, recorded in
`THIRD_PARTY.md` rather than acted on here.
