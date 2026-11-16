# GCM construction, candidates and complete linear recovery

This is **R10.4d.1**, the selected mathematics for P37, P38 and P39.
The [result-level receipt](benchmarks/paper-scope-p37-p39.json) maps
**21 result bundles and 801 distinct checked declarations**, with an exact
127-source mathematical closure. The eight component receipts are reused
by exact hashes. A fresh 155-name legacy query and five previously
unregistered source checks close the missing candidate/forgery evidence.
This is a scoped acceptance, not R11's fresh combined source publication;
the published combined baseline remains 8,691.

| Paper | Required subset and accepted result | Exact boundary |
| --- | --- | --- |
| P37, McGrew–Viega | Manual field, block/byte conventions, concrete AES-128 transformations/roundtrip and polynomial GHASH identities used by challenges 63–65; S10 supplies final-standard conventions. | No ideal-cipher security reduction, performance reproduction, AES pseudorandomness, arbitrary block width, general-IV implementation or optional library AES-192/256 proof is claimed. |
| P38, Joux | Reused-mask cancellation, authentic polynomial root, complete factor/root candidates, sound filtering, deterministic chosen-pair disambiguation and a fresh word-block forgery. | Authentic tags and same-mask meaning remain explicit. Arbitrary passive transcripts can remain ambiguous. Authentication-word/mask recovery is not AES-key recovery; historical variable-IV attacks are outside this used subset. |
| P39, Ferguson | Actual packed linear maps/elimination/kernel extraction, complete fixed/optimized windows, informative first-accepted search, equation accumulation and terminal readout. Challenge 65 has its separately proved affine-length/completion extension. | The source completion proof is independent of the memo's average success/information estimates. Correct Boolean observation meaning is explicit; no successful trace, rank certificate or population law is supplied. |

## Source and convention evidence

The manual multiplier uses polynomial bit `i` for the coefficient of
`X^i`, with reduction `X^128+X^7+X^2+X+1`. Its early-stop loop refines the
complete finite loop. The modulus is proved irreducible; words biject with
the field of size `2^128`, and manual power, inverse and square root refine
field operations. Zero multiplication and the nonzero inverse guard are
separate and exact.

`GF128Bytes` proves the numeric sixteen-byte reversal loop equals complete
128-bit reversal for every block. `GCM65ByteEncoding` separately identifies
the literal Python and C# reverse-byte folds for every byte list. The first
transmitted bit is the constant polynomial coefficient. These arithmetic
statements do not verify a language serializer's implementation. GHASH is
the actual `(state XOR block)*H` loop and its polynomial interpretation,
with equal-length guards retained for zipped differences.

`AES` defines the concrete AES-128 transformations and key schedule. Its
general inverse-transformation and roundtrip theorems hold for every key
and state. Its FIPS known-answer theorem is fixed evidence, clearly
separate from those general results and from any security claim. Native
nonce/counter construction, serializers and packet interpretation remain
the explicit language/runtime handoff.

The exact half-block extension proof retains the actual chunk/padding
loops, official old/new bit lengths, their `0x1FFFFC0` XOR difference and
both byte encoders. This is the required length specialization; it is not
an assertion that every possible GCM IV/length branch was formalized.

## Candidate completeness and failure

The repeated-mask polynomial contains the authentic word as a root. For a
nonzero polynomial the complete factorization and normalized linear-leaf
extraction retain every field root, including zero and repeated roots.
P40/P40a separately map the actual manual factorization and irreducibility
source loops; the required candidate mathematics here uses the checked
complete factorization theorem, not a host-supplied lucky factor list.

The arbitrary three-transcript selector is sound. Its total result still
needs uniqueness; it may return `none` if passive observations do not
distinguish candidates. This limitation is not hidden in a probability
claim. A distinct chosen one-block pair instead proves the polynomial
nonzero and the consistent candidate unique. Its square-difference formula
and manual inverse/square root return the authentic word deterministically.

The inverse premise in the rich-polynomial chosen-pair theorem is discharged
by `GF128Power.inverseWord_correct (left XOR right)`: distinct words imply
their XOR is nonzero. The proof's required product is exactly the product
in that theorem. The complete factor/certificate/forgery result therefore
needs neither a supplied successful inverse nor stochastic root separation.
New-block inequality is retained as the exact mathematical freshness guard.
The completed chosen-pair route has no wrong-or-none outcome on this domain.

## Packed/rank and affine completion

The accepted 371-name elimination package covers the literal manual
parity/row construction, pivot search and sweeps, rank/RREF/provenance,
free columns, OR-packed complete kernel, certificate generation and
highest-pivot labelled selection. Full/empty kernels, masking, zero width,
dependent rows and source operation/visit bounds remain covered. The
34-name packed-window package and 148-name complete controller derive
actual windows and first accepted informative edits from those computed
states. No input rank trace or kernel certificate is assumed.

For every actual word, including zero, a correct linear observation
function gives exact recovery in at most 127 active rounds and
**16,646,018 observations**, including the final zero-versus-candidate
probe. Optimized profiles, suffix-only equations and canonicalization
preserve that result. The complete wrong-or-none set is empty.

The separate 115-name affine solver covers rejection iff unsatisfiable,
the exact particular/kernel solution set and finite work. Its 17-by-128
instance computes a unique 2,176-bit edit with the actual byte-length
target. The 29-name R39-R2 composition extends its basis equations to all
field words: seventeen residual coordinates vanish. It does not assume
the remaining fifteen vanish or that the affine query succeeds. The
computed homogeneous kernel is zero, so it supplies no nonzero retry
directions.

The source-shaped complete challenge-65 composition retains the actual
nonzero accepted fallback edit, preserves the earlier recovery counts,
and includes the affine query and final fallback check in both branches.
It returns the correct word and mathematically fresh accepted result in
at most **16,646,020 observations**. Its whole wrong-or-none/invalid-result
set is empty under the explicit `Correct` and `AffineCorrect` meanings.
Thus the mathematical failure probability is zero for every distribution
supported on that domain; no random-key law or calibration is introduced.

## Verification and next unit

The fresh legacy source checks cover `GF128WordRoot`,
`GF128OneBlockUnique`, `GCM63Forgery`, `GCM64QueryTrace` and
`GCM65QueryBudget`: zero diagnostics and 64.508 compiler seconds. The
155-name query takes 19.649 seconds with standard axioms only. The old
conditional query-trace theorem remains an alternative; the complete
controller/affine composition supplies the default finite bound.

Lean 4.35.0-rc3 uses `-M2048`. The justified 6144 MiB OS envelope retains
the field import evidence; the new query peaks at 4233.254 MiB. Source
checks and exact-name query evidence distinguish fresh checks from reused
component checks. Protected delegated files were neither read nor changed,
and no native protocol code was executed.

The pinned primary review identifies the exact paper/standard versions,
sections, PDF hashes and visually checked pages. Its temporary downloaded
and rendered evidence was removed previously; self-contained findings and
hashes remain. No new paper erratum is confirmed. Root-count/uniqueness,
average-progress/source-completion and affine-acceptance distinctions are
scope corrections, not unsupported accusations of paper errors.

Continue **R10.4d.2**, P40/P40a factorization/irreducibility and P41 fault
arithmetic. The six-paper acceptance round, A6e.2 and the full goal remain
open.

```text
python -X utf8 outputs/research/mathematics/checkpoint_gcm_paper_scope.py verify
```
