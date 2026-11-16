# Checked search primitives for the padding controller

This is a partial dependency checkpoint for F07 / R47-C1. It does not
complete the controller, convergence, challenges 47-48, or F07.

`PaddingSourceScan` defines a consecutive Boolean-callback scan from public
endpoints and a remaining query budget. Its eight theorems establish the
first accepted multiplier, every earlier rejection, and the exact number of
calls. An unsuccessful scan records only the prefix actually queried. A
query cutoff therefore cannot masquerade as rejection of an entire band.
An in-range scan with a positive budget consumes at least one query.

`PaddingSourceSeek` defines the exact single-interval quotient windows and
skips only windows whose integer multiplier range is empty. Its nine
theorems establish ordered window history, quotient displacement, zero
oracle calls for empty windows, and composition with the existing
`SingleShape` execution semantics. Under positive modulus and B, a
nonnegative starting quotient and an interval inside [2B, 3B-1], a search
of 3B consecutive quotient windows reaches a nonempty band. This uses the
previously checked public-parameter milestone; it does not promise a true
oracle response in that band.

Both algorithms receive public parameters and a Boolean callback. Neither
receives a secret message, a supplied successful multiplier or a successful
execution trace. The caller still has to compose successive nonempty scans,
all interval branches and the complete interval-update controller.

Acceptance requires fresh checks of both sources and a fresh exact-name
standard-axiom query of all 17 theorem declarations, using Lean
4.35.0-rc3. Internal and Windows Job limits are 2048 MiB. The receipt retains
source/import hashes, terminal records, measured memory, failed development
checks and their exact source snapshots. No native protocol code is changed
or executed. The six delegated source hashes remain unchanged.

Remaining R47-C work, in order:

1. Compose single-interval scans, then all branches and the public-input
   outer controller; derive its trace, returned-result soundness and full
   query accounting, including unsuccessful final work (R47-C1).
2. Establish actual convergence and the entire wrong-or-none/exhaustion
   bound for the admitted byte-width domain and selected cap (R47-C2).
   Neither nonempty bands nor a successful recorded run establish this.
3. Compose the original RSA input, blinding and byte readout, and accept
   challenge 47 followed by 48 only after the whole failure gate (R47-C3).

Evidence: `docs/benchmarks/padding-search-primitives-math-proofs.json`.

```text
python -X utf8 outputs/research/mathematics/checkpoint_padding_search_primitives.py verify
```
