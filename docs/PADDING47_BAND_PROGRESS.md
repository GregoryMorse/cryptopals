# R47-C1: finite progress through empty quotient bands

The single-interval source branch scans quotient windows before it can issue
an oracle query. Empty windows consume computation but no query budget.
`PaddingBandProgress` now supplies the missing geometric progress bound for
this part of the controller, independently of oracle responses.

Let the current nonempty interval be `[a,b]`, wholly contained in
`[2B,3B-1]`, with `B>0`, modulus `n>0` and first quotient `r0>=0`. Define only
from these public interval parameters:

```
k = floor(r0/a) + 1
r = a*k
s = n*k + 1.
```

Lean proves:

1. `r0 <= r <= r0+a` and `s>0`.
2. `a*s-r*n = a`, so the exact inclusive Step 2c multiplier band at quotient
   `r` contains `s`. No secret plaintext or accepted oracle response is used.
3. Since `a<=3B-1`, among the **3B** quotient values
   `r0, ..., r0+3B-1`, at least one band is nonempty.
4. The generated inclusive quotient list has exactly `3B` entries; all its
   bands cannot be empty. This works for every later nonnegative start too.

The milestone proves geometric nonemptiness, **not** oracle acceptance. It
does not establish recovery, interval convergence or a `2^-128` exhaustion
bound. Those R47-C obligations remain open. The actual source controller must
still compose this result with its scans and counts; no standalone whole-run
computation bound is claimed before that composition is checked.

Eight exact theorem names are freshly queried with standard axioms. Both
source/query modules pass at 2048 MiB internal and Windows Job caps. Exact
failed-source snapshots and diagnostics are retained.

```
python -X utf8 outputs/research/mathematics/checkpoint_padding_band_progress.py verify
```

This is an accepted pure mathematical dependency for R47-C1. It neither
accepts challenge 47/48 nor changes the accepted paper-scope conclusions.
