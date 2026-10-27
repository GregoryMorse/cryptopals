# Complete historical point-doubling mathematics

A3b.2 contains **95 theorem endpoints in 15 new modules**. All directly
compile with Lean 4.35.0-rc3, no diagnostics and a 2,048 MiB cap. The
combined freshness/axiom audit passes **5,896 exact endpoints** across
**2,281 local source/audit modules**, with all **2,288 main pins** current.
Only `propext`, `Quot.sound` and `Classical.choice` occur; every family
query uses `-M 2048`. **A3b.2 is closed for its explicit raw/range domains.**
See [the focused receipt](benchmarks/p256-point-double-proofs.json).
Parent row 37 retains its separately delegated obligations.

## Source program and refinement

The unchanged Go 1.8.1 listing has SHA-256
`98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba`.
`generate_p256_point_double.py` transcribes the whole arithmetic body into
`point-double.json` and `P256DoubleProgram.lean`. It checks actual stack-slot
offsets, all four MOVs in every load/store/copy macro, all explicit output
stores, the twenty halving instructions and exhaustive source-line coverage.
Only the four pointer-administration instructions lie outside the arithmetic
schedule; their text and exclusion reason remain in the JSON inventory.

There are **48 scheduled operations**, including **19 arithmetic calls**.
Expanding the already proved literal callees gives **1,310 arithmetic
instructions and 116 word transfers**. These are counts in the mathematical
value program, not native timing or an ABI instruction count.

`P256PointSchedule` starts both word banks as unknown. Every call kills the
bank not supplied by its output contract. A subsequent use of that bank
fails until the source explicitly reloads or copies it. The complete
schedule is proved to succeed for arbitrary operations and input values;
no successful trace is a premise.

The same ordered program is instantiated with:

- The complete literal word routines already proved in A3a/A3b.1.
- Their exact raw integer operations, preserving all noncanonical values.
- Field operations after Montgomery decoding.

`P256RawPointOps` proves equality and bounds for all nineteen reached word/
integer values. `P256DoubleCorrect` composes that result with the complete
source schedule. **Every bounded raw input returns the exact computed raw
coordinates**, with no safety or curve-membership premise.

`P256PointScheduleBounds` proves that every source prefix succeeds and
preserves all known banks, frame slots and stored outputs. The source proof
derives prefix success from its complete execution. `P256PointCalls`
connects every call to the full literal program on arbitrary bounded
physical registers and proves every instruction-prefix bound.
`P256PointTransfers` proves literal four-word MOV loads/copies, unchanged
opposite banks and carry, bounded prefixes and disjoint four-word slot
addresses. Native stack/pointer/compiler behavior is outside this arithmetic
model and remains separately delegated.

## Exact raw trace

Write `R = 2^256`, let `p` be the P-256 prime, and let `M`, `S`, `A`, `D`
and `H` denote the already proved raw multiply, square, add, subtract and
halve operations. Source inline doubling is `A(a,a)`.

```
z2 = S(z)
mplus = A(z2,x)
zy = M(z,y)
zout = A(zy,zy)
mminus = D(x,z2)
m0 = M(mminus,mplus)
m2 = A(m0,m0)
m = A(m0,m2)
y2 = A(y,y)
s0 = S(y2)
yfour = S(s0)
yhalf = H(yfour)
s = M(x,s0)
s2 = A(s,s)
msq = S(m)
xout = D(msq,s2)
delta = D(s,xout)
ytmp = M(delta,m)
yout = D(ytmp,yhalf)
```

The final frame retains the original `x,z`, replaces `y` with `yhalf`,
and stores the reached `s,m,z2,s2` in their actual slots. The output order
is `zout`, then `xout`, then `yout`; the returned tuple is `(xout,yout,zout)`.

## Group interpretation and its explicit domain

`P256DoubleField.Safe` states the following ten inequalities on that exact
raw trace:

| Step | Required range |
| --- | --- |
| `mplus` | `z2+x < R+p` |
| `zout` | `2*zy < R+p` |
| `mminus` | `z2 ≤ x+p` |
| `m2` | `2*m0 < R+p` |
| `m` | `m0+m2 < R+p` |
| `y2` | `2*y < R+p` |
| `s2` | `2*s < R+p` |
| `xout` | `s2 ≤ msq+p` |
| `delta` | `xout ≤ s+p` |
| `yout` | `yhalf ≤ ytmp+p` |

These are the exact per-operation residue-validity conditions from the
primitive proofs. Their conjunction is sufficient for the whole field
trace; it is not claimed necessary for the final point to agree after
possible cancellations. Canonical-looking output alone is insufficient.
`safeCheck` is a computed diagnostic predicate equivalent to this conjunction.
**The historical routine does not execute this check or reject unsafe input.**

For a field of characteristic `p`, decode `v` as `v/R`. The proof derives
nonzero `R` and `2`, all multiplication input bounds and the complete
decoded trace. Its output equals the existing Jacobian double with `a=-3`.
Affine decoding handles infinity and vertical tangents even though the
historical body contains no repair branches. Given representation by an
actual point, the result represents `P+P` in the Mathlib curve group.

`P256FieldPrime` additionally proves the **actual 256-bit modulus prime**
using a cached, complete, nine-node recursive Lucas certificate. The kernel
checks every factor product, smaller-factor primality and modular-power
test. The certificate generator independently checks leaves by trial
division and powers by manual square-and-multiply, alongside an efficient
reference route. Discovery used SymPy/ECM; neither is an assumption or
dependency of the certificate checker or Lean proof. `P256DoubleConcrete`
instantiates the group theorem in `ZMod p` with that proved primality.

This does not establish a distribution of safe/unsafe intermediates or a
failure probability. Those claims remain separately delegated.

## Proof and validation map

| Modules | Endpoints |
| --- | ---: |
| `P256PointAlgebra`, `P256RawPointOps` | 12 |
| `P256FieldPrimitives`, `P256DoubleField` | 13 |
| `P256PointSchedule`, `P256PointScheduleBounds` | 16 |
| `P256DoubleProgram`, `P256DoubleSource` | 3 |
| `P256DoubleGeometry`, `P256DoubleCorrect` | 14 |
| `P256PointCalls`, `P256PointTransfers`, `P256DoublePrefixes` | 24 |
| `P256FieldPrime`, `P256DoubleConcrete` | 13 |
| **Total** | **95** |

The independent checker passes **952 complete doubles** and compares all
nineteen intermediates, final frame contents, output order and bounds.
It executes **1,247,120 literal arithmetic instructions and 110,432 word
transfers**. All **867** cases satisfying the ten gates agree with an
independent field-coordinate formula. The other **85** exercise bounded
raw inputs outside the field theorem's stated domain; their raw results
still agree exactly. These finite fixtures supply no probability claim.

Run `python scripts/check_p256_point_double.py`. It also regenerates the
source inventory and checks the complete cached primality tree without
requiring the discovery software. The combined proof command is
`python scripts/check_mathematical_proofs.py --refresh`.

**A3b.3 full addition is also closed with 59 endpoints**; see
[the full-addition map](P256_POINT_ADDITION.md).
Mixed addition is also closed with
85 endpoints in A3b.4; see [its map](P256_MIXED_ADDITION.md).
A3c.1a also closes the complete computed table in 88 endpoints; see
[the table map](P256_WINDOW_TABLE.md).
A3c.1b adds 86 audited endpoints for literal lookup and word windows; see
[the selection map](P256_WINDOW_SELECTION.md).
A3c.2a adds 115 audited endpoints for standalone controls and the complete
raw scalar caller; see [the raw scalar map](P256_RAW_SCALAR.md). A3c.2b
now closes the computed-domain scalar group result; see
[its map](P256_SCALAR_GROUP.md). The 26 mixed parent rows and
the separate repository-wide release gate retain their existing status.
