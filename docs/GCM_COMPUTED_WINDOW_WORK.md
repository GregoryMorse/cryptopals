# Actual computed kernel to selected binary window

This is the checked first packet **R39-R1.1** of the required
[controller completion](GCM_COMPUTED_CONTROLLER_WORK.md). It does not close
R39-R1.2/.3, the P37-P39 paper scope or a whole challenge recovery claim.

`GCM64ComputedWindow` removes the kernel/certificate premises from the
older selected-window consumer. The packed forced rows are the actual
source rows; their complete elimination, free-column scan and integer
basis extraction produce the exact vectors passed to the paired selector.

| Exact endpoint | Result |
| --- | --- |
| `computed_vectors_bounded` | Every extracted tweak fits the 2,176-bit source width. |
| `computed_vectors_annihilate` | The actual manual packed dot is zero on every forced row. |
| `computed_free_identity` | The extracted vectors have the computed free-coordinate identity minor. |
| `computed_rank_nullity` | Computed original rank plus the actual free count is exactly 2,176. |
| `computed_vector_list` | The indexed vectors are precisely the complete source free-vector list. |
| `computed_window_has_seventeen` | The actual returned paired window has exactly seventeen entries. |
| `computed_selected_window_coverage` | The same returned window's running integer accumulator reaches a positive bounded tweak satisfying the XOR-linear constraint with nonzero public signature within 131,071 positive indices. |

The only candidate-space premises are an independent finite family of
field words of dimension at least two. The observation constraint is an
explicit XOR-linear map from 2,176 bits to sixteen bits. No successful
elimination, supplied kernel basis, rank/nullity certificate, identity
minor, sufficient returned-window length or successful scan is assumed.

The source and all seven exact names pass Lean 4.35.0-rc3 with `-M2048`.
They use standard foundational axioms only. Measured OS commitment reaches
about 4.10 GiB in the 6144 MiB envelope after retained exact lower-cap
failures at 2048 and 3072 MiB. Both the compiler and controller caps/results
are retained separately. Final source diagnostics are empty.

The [receipt](benchmarks/gcm-computed-window-proofs.json) pins the source,
its actual import closure, query, failed probes and public-primary review.
The older elimination and selected-window sources are reused by exact hash.
The primary PDFs/text/renders were removed after the review; URLs, hashes,
reviewed pages and findings remain self-contained in its retained JSON.
No native protocol/oracle runner or protected delegated draft was used.

The next packet must prove the **first accepted** result and its new
independent equation, followed by the full finite controller and terminal
readout. Existence of an informative accepted index is not that completed
control-flow proof. No population success law is introduced here.

```text
python -X utf8 outputs/research/mathematics/checkpoint_gcm_computed_window.py verify
```
