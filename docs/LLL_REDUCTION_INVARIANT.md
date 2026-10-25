# Global LLL state and processed-prefix preservation

Current status (2026-10-24): **M06's stated mathematical scope is closed**.
The complete published execution and the finite-domain readout theorem
pass the [bounded certificate gate](LLL_BOUNDED_CERTIFICATE.md). The combined
audit passes 1,499 exact endpoints over 718 local modules at 2 GiB.
The detailed remaining-work lists below retain the earlier checkpoint's
ordering; those M06 mathematical steps are now discharged. Mixed parent
challenge and cryptographic sampling claims remain separate.

This is the next mathematical part of M06 after
[complete guarded Gram–Schmidt initialization](LLL_GRAM_SCHMIDT.md).
It proves the full source update/iteration invariants for arbitrary finite
rectangular bases. The following [total-reduction checkpoint](LLL_TERMINATION.md)
also closes termination and input-height swap/outer-iteration bounds.
Whole-program bit work and quantitative basis quality are now proved.
The exact published branch certificate and justified exposure scope remain open.

Eleven source/audit pairs add 93 theorem endpoints. Every body compiles on
Lean 4.35.0-rc3 with `-M 2048` and no diagnostics. The expanded combined
gate passes **1,499 exact endpoints**, Lake freshness across **718 local
dependency modules**, and all **725 pinned input hashes**. Only `propext`,
`Quot.sound` and `Classical.choice` occur. Focused source/audit targets and
its relevant dependency-family query use the 2 GiB cap; retained dependency caps are unchanged.
See the [completed receipt](benchmarks/mathematics-first-proofs.json).

| Module | Endpoints | Scope |
|---|---:|---|
| `LllReductionState62` | 12 | A global unit-triangular reconstruction invariant connects integer basis rows, rational orthogonal witnesses, used coefficients and positive norms. It derives every used dot-product quotient and linear independence of both row families. |
| `LllSizeReduction62` | 13 | The literal integer-row and coefficient update preserves the entire invariant, lattice and independence. Zero reduction is a no-op. The manual nearest-integer rule gives the exact pivot half-size bound. |
| `LllDescendingReduction62` | 7 | The complete finite descending loop preserves the invariant/lattice and every unrelated row, leaves geometry unchanged, preserves completed columns and reduces all previous coefficients to magnitude at most `1/2`. |
| `LllFinitePrefixSums62` | 4 | Used-prefix list tables are identified with finite triangular sums, with exact lengths and no lost zip terms. |
| `LllStateInitialization62` | 10 | The global state copies the actual proved initialization tables. General independent integer input supplies the global invariant and successful initialization guard; no new orthogonal values or successful-result premise is supplied. |
| `LllSwapReconstruction62` | 4 | The two-vector change of coordinates and complete finite reconstruction are proved. The actual adjacent-swap source coefficient update equals that coordinate change, including earlier columns and both later-row updates. |
| `LllAdjacentSwap62` | 13 | The complete adjacent swap preserves reconstruction, mutual orthogonality, positive norms, correct norm values, independence and the integer lattice. It preserves the selected norm product. |
| `LllStateReplay62` | 7 | Every finite admissible instruction replay preserves the global invariant, independence and integer lattice. Its basis projection is exactly the earlier integer-row replay. Admissibility concerns index order, not rounding/branch selection. |
| `LllIteration62` | 6 | One complete source outer iteration performs descending size reduction, the `delta=99/100` Lovasz test and the exact source index update. Both branches preserve the global invariant/lattice/independence and keep the next index in `[1,m]`. A failed test gives the local combined-norm ratio decrease. |
| `LllReducedPrefix62` | 7 | The processed prefix initially holds at index one, extends after a passed test and survives the source swap retreat `max(index-1,1)`. Every outer iteration preserves it. Reaching the end index gives all size and Lovasz inequalities. |
| `ConcreteLll62ReductionState` | 10 | The actual published integer basis instantiates initialization, full size reduction, finite replay, outer-iteration preservation and the initial/first processed prefixes. Its copied source data are proved equal to the already-certified concrete Gram–Schmidt data. |

## Meaning of the invariant

For `m` rows with `n` coordinates, the state carries an integer basis,
rational orthogonal witnesses, a total coefficient table and a norm table.
The reconstruction matrix has entries `mu[i,j]` for `j<i`, one on its
diagonal and zero above. The last two values are mathematical entries of
the change-of-basis matrix, not claims about unused C# array cells.

The invariant states reconstruction of every integer row, orthogonality
of distinct witnesses, correct squared norm values and strict positivity.
Ordinary linear independence is derived from those properties, rather
than supplied anew after each update. The source basis and stored tables
are the algorithm's data; orthogonal witnesses are auxiliary mathematics.
The hosts need not store them during incremental reduction.

The update proofs cover actual source formulas and signs. In particular,
the later-row swap updates are `oldLeft - oldMu*oldRight` and
`oldRight + newMu*updatedRight`; the preceding-column exchange and both
norm assignments are included. Integer row operations preserve the
integer lattice, while the orthogonal witnesses describe rational spans.

Every below-diagonal cell read in these proofs has a valid finite index.
The initialization bridge copies its used table prefixes. It totalizes
unused cells harmlessly; no result assumes that the hosts' unused default
structs contain valid normalized rationals.

## Controller result and its boundary

The size-reduction loop runs in source order and uses the proved manual
rounding rule. A zero selected multiple may be skipped because its full
update is proved to be the identity. Previously completed columns stay
within the half-size bound.

A passed Lovasz test extends the processed prefix. On a swap, all earlier
metadata needed by the retained prefix are unchanged. The boundary case
at index one is included. The next source index is bounded above by the
number of rows, so a terminating run's end index is exactly `m`.

The end-index theorem establishes the size and Lovasz inequalities for
the globally valid state. The next 58 endpoints prove that the complete
loop reaches an end index: a positive integer Gram-determinant potential
supplies a natural measure for both source branches. The resulting total
reducer returns a valid reduced state of the same lattice. The fixed
instruction replay theorem still does not establish that rounding and
Lovasz selected a supplied instruction sequence.

No Python/C# implementation changed. Both existing runtime receipts still
match every pinned source and the tested assembly. The full four-route
comparison of all 15,417 published instructions is reused as runtime
evidence; it is not promoted to a kernel proof of every branch decision.

## Remaining M06 mathematics

The integer potential, total termination/reducedness and polynomial
input-height swap/outer-iteration bounds are now proved. See
[the precise 58-endpoint map and formulas](LLL_TERMINATION.md).
The next 74 endpoints also prove uniform norms and polynomial binary
exponents for every reached descending frontier's integer rows, selected
multipliers and raw coordinate arithmetic. See
[the all-execution magnitude map](LLL_MAGNITUDE_BOUNDS.md).
Another 89 endpoints prove actual normalized rational representations,
decomposition uniqueness and fresh guarded source-checker acceptance.
See [the representation/checker map](LLL_RATIONAL_REPRESENTATION.md).

The following 63-endpoint [polynomial-work checkpoint](LLL_POLYNOMIAL_WORK.md)
now closes M06.1c.3 for the default untraced algorithm in the stated
elementary model. Complete initialization, constructors/guards,
descending/outer loops, integer rows, administrative charges and
fresh checking compose into an explicit degree-eleven bit-work
polynomial.

The following [101-endpoint quality checkpoint](LLL_QUALITY.md) closes
M06.2: all-row and first-vector approximation, attained squared
successive minima over real radii, and product/Hermite bounds against
the original input Gram determinant. It also proves both signs under
a meaningful direction gap and audits the stronger all-vector gap
as impossible from dimension six. The following
[87-endpoint decision checkpoint](LLL_DECISION_TRACE.md) proves complete
checked traces, exact source/array replay and general receipt composition.
Its full published numerical certificate is now closed by the
[bounded construction](LLL_BOUNDED_CERTIFICATE.md). It also disproves
the meaningful first-vector direction gap for the fixed target; preserve
its certified row-one correspondence instead.

Original remaining work (now completed for the stated M06 mathematics):

1. **Published execution.** Fresh used-table/reducedness correspondence
   and the guarded finite source checker are now proved. Certify all reached
   rounding/Lovasz decisions against the published row receipt, including
   zero/skipped reductions and forward index transitions. The exact integer
   replay, extractor and fixed witness certificates already exist.

An arbitrary-data assertion that LLL exposes a specified hidden vector
still needs its own justified exposure/success domain. Reducedness and
lattice membership do not establish it. M06 and parent rows 25–26 stay open
until their remaining requirements are actually discharged.
