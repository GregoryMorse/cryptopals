# Complete historical full-addition mathematics

A3b.3 contains **59 theorem endpoints in 10 new modules**. All directly
compile with Lean 4.35.0-rc3, no diagnostics and a 2,048 MiB cap. The
combined freshness/axiom audit passes **5,630 exact endpoints** across
**2,205 local source/audit modules**, with all **2,212 main pins** current.
Only `propext`, `Quot.sound` and `Classical.choice` occur; every family
query uses `-M 2048`. **A3b.3 is closed for its explicit raw/range/geometric
domains.** See [the focused receipt](benchmarks/p256-point-add-proofs.json).
Parent row 37 retains its separately delegated obligations.

## Complete source arithmetic and output

The unchanged Go 1.8.1 listing has SHA-256
`98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba`.
`generate_p256_point_add.py` checks the actual frame offsets, word macros,
explicit copies, every arithmetic call and every output MOVOU. It accounts
for every source line in the arithmetic body and retains the two excluded
pointer-administration instructions in its inventory.

The body contains **66 arithmetic/dataflow steps**, with **23 arithmetic
calls**: four squares, twelve multiplies, six subtracts and one inline
double. The output tail has **twelve 128-bit MOVOU operations**. Expansion
gives **2,481 arithmetic instructions and 196 word transfers**, including
the 24 word transfers in those vector moves: **2,677 value instructions**.
These counts exclude pointer-only administration and native CALL/RET
mechanics; they are not a native timing claim.

Both scalar banks begin unknown. Every callee kills the bank not guaranteed
by its output contract, and every subsequent read is supplied by the source.
The source schedule is proved to succeed for arbitrary arithmetic operations.
No successful execution trace is supplied as a theorem premise.

`P256VectorCopy` models each vector as a bounded 128-bit integer. Its two
64-bit words are packed and recovered by proved remainder/quotient laws.
It proves every vector load/store prefix bounded and the complete output
tuple identical to the three stored coordinate word tuples. This covers
the actual lower and upper halves, rather than assuming an opaque copy.

The complete word route is related to the exact raw integer route at all
23 nodes. **Every bounded input pair returns exact raw coordinates and
bounded words**, independently of curve membership or the field-range
conditions. Frame writes and every dataflow prefix remain bounded. Existing
literal callee and four-word transfer theorems supply the microinstruction
bounds. Input coordinate snapshots and native stack/pointer/compiler
behavior remain outside this mathematical ABI boundary.

## Ordered raw computation

Let `M,S,D,B` denote the proved raw Montgomery multiply, square, subtract
and inline double; no normalization is inserted after a subtraction.

```
z2sqr = S(z2)                z2cub = M(z2sqr,z2)
s1 = M(z2cub,y1)
z1sqr = S(z1)                z1cub = M(z1sqr,z1)
s2 = M(z1cub,y2)             r = D(s2,s1)
u1 = M(z2sqr,x1)             u2 = M(z1sqr,x2)
h = D(u2,u1)                rsqr = S(r)
hsqr = S(h)                 hcub = M(hsqr,h)
s1hcub = M(hcub,s1)
z12 = M(z1,z2)              zout = M(z12,h)
v = M(hsqr,u1)              v2 = B(v)
xpartial = D(rsqr,v2)       xout = D(xpartial,hcub)
delta = D(v,xout)           rtmp = M(delta,r)
yout = D(rtmp,s1hcub)
```

The original `u2` slot is overwritten with `v`; the `s2` slot is overwritten
with `s1hcub`. Both overwrites and every later use are retained. The vector
tail reads `xout,yout,zout` from slots 6–8 and writes both halves of each.

## Arithmetic range conditions

Write `R=2^256` and let `p` be the proved P-256 prime. The seven diagnostic
conditions in `P256AddField.Safe` are:

| Operation | Exact per-step residue condition |
| --- | --- |
| `r` | `s1 ≤ s2+p` |
| `h` | `u1 ≤ u2+p` |
| `v2` | `2*v < R+p` |
| `xpartial` | `v2 ≤ rsqr+p` |
| `xout` | `hcub ≤ xpartial+p` |
| `delta` | `xout ≤ v+p` |
| `yout` | `s1hcub ≤ rtmp+p` |

Their conjunction is equivalent to the computed `safeCheck` and suffices
for the entire decoded field trace. Multiplication/square input bounds are
derived at every call. These are diagnostic mathematical hypotheses:
**the historical source has no added range check, normalization or retry**.
The conjunction is not claimed necessary for a final result to agree after
cancellations, and no distribution of safe/unsafe inputs is asserted.

## Exact geometric domain and exceptions

After Montgomery decoding, the full trace equals the existing unbranched
Jacobian `addDistinct` formula. Write `H` and `T` for its cross-coordinate
differences. In characteristic other than two, agreement with the complete
geometric adder is proved **iff**:

```
(Z1 = 0 and Z2 = 0)
or
(Z1 != 0 and Z2 != 0 and (H != 0 or T != 0 or Y1 = 0)).
```

This includes distinct finite points, opposite finite points, coincident
vertical tangents and both infinite inputs. The source has no equality or
infinity repair branch. The proof establishes its failures explicitly:

- Exactly one infinite input produces decoded infinity instead of the
  other finite input.
- Coincident finite inputs with nonzero ordinate produce the zero tuple
  instead of their finite double, including different projective scales.
- `H=T=0` gives the exact field tuple `(0,0,0)`. The host affine decoder
  treats its zero Z as infinity; it is not claimed to be a valid nonzero
  homogeneous projective representative.

The group theorem composes the exact geometric domain, the seven reached
range conditions, both input representations by actual curve points, and
the literal word/vector output. It returns `P+Q` in the Mathlib group.
`P256AddGroup.concrete_domain_group` uses the actual `ZMod p` field and the
previously proved nine-node P-256 Lucas primality certificate.

## Proof and validation map

| Modules | Endpoints |
| --- | ---: |
| `P256AddAlgebra`, `P256AddRaw` | 5 |
| `P256AddField` | 3 |
| `P256VectorCopy` | 10 |
| `P256AddProgram`, `P256AddSource` | 6 |
| `P256AddGeometry` | 16 |
| `P256AddCorrect`, `P256AddGroup` | 18 |
| `P256AddWork` | 1 |
| **Total** | **59** |

The independent checker passes **1,092 complete additions**, executing
**2,709,252 literal arithmetic instructions and 214,032 word transfers**.
It compares every raw node, both vector halves, output ordering and bounds.
All **1,085** cases satisfying the range conditions agree with an independent
field-coordinate formula and exercise the exact geometric-domain iff.
There are **320** independent on-curve group checks, **16** opposite cases,
**32** coincident-failure controls and **32** single-infinity-failure controls.
The remaining **7** raw fixtures fail a range condition; their raw word and
integer routes still agree. No empirical frequency is a probability theorem.

Run `python scripts/check_p256_point_add.py`. It also regenerates all three
generated Lean/data artifacts and checks the source-to-DAG correspondence.
The combined proof command is
`python scripts/check_mathematical_proofs.py --refresh`.

A3b.4 mixed addition is closed with 85 endpoints; see
[its map](P256_MIXED_ADDITION.md).
A3c.1a also closes the complete computed table in 88 endpoints; see
[the table map](P256_WINDOW_TABLE.md).
A3c.1b adds 86 audited endpoints for literal lookup and word windows; see
[the selection map](P256_WINDOW_SELECTION.md).
A3c.2a adds 115 audited endpoints for standalone controls and the complete
raw scalar caller; see [the raw scalar map](P256_RAW_SCALAR.md).
A3c.2b now closes the computed-domain scalar group result; see
[its map](P256_SCALAR_GROUP.md). No mixed parent row or repository-wide release gate
closes solely from this mathematics receipt.
