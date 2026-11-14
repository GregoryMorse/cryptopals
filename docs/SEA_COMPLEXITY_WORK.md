# Complete original-entry SEA complexity

R10.3 source-closed, 2026-11-14: **24 exact names in three modules**,
2,725 unchanged prerequisites and a fresh full standard-axiom query.
See the [acceptance receipt](benchmarks/sea-complexity-source-checkpoint.json).
All source checks have zero diagnostics: three endpoints at 2048 MiB,
21 at 3072 MiB. The fresh query passes at 3072 MiB in 24.286 seconds.
The failed parser-development check is retained separately.

## Same actual report: cardinality and complete cost

This package joins the [R9 original-input price](CURVE_COUNTER_PARAMETERS_WORK.md)
and [R10.1 arithmetic model](CURVE_ARITHMETIC_MODEL_WORK.md) to the actual
`SEAOriginalGeneratedEntry.compute` report. Its price includes admission,
the generated auxiliary selector, relation construction, every attempted
observation and sign, matching tables and scans, abandoned fast work,
refinement, exact completion and retained state. No successful fast return,
useful point, positive matching allowance or favorable prime-type frequency
is a premise of the work theorem.

The theorem quantifies over the entire original `Input`: both native
policies, integer/field relation layouts, series/polynomial kernel routes
and both observation-verification policies. The existing complete finite
price pays each branch; the new package does not introduce a callback fee
or restrict execution to a successful transcript.

The paired correctness/asymptotic results refer to that same actual
report. They assert an actual `.ok value` whose first component equals
`Nat.card` of the short curve's point type. They retain:

- A prime modulus supplied as a mathematical premise.
- The actual sampler table-word shape for every round/index.
- The original `CurveCounterEntryDomains.Supported` domain. For C# this
  includes field width at most 33,550,335, default-limit field width at
  most 46,340, and a supplied limit at most 2,147,483,647. Negative limits
  are rejected by the actual entry, not silently admitted as zero.
- Actual admission acceptance for cardinality. Work bounds cover every
  outcome, including rejection and sampler exhaustion.

On the admitted mathematical domain, exact fallback returns the actual
cardinality, so mathematical recovery failure is impossible there. This
does not discharge the separately delegated
probability of reaching admission, primality-sampling law or host/runtime
interpretation. These are arithmetic-model charges, not wall-clock or
physical-allocator limits.

## Explicit size, constants and asymptotics

Let `n=p.size`, `H=max(n,a.natAbs.size,b.natAbs.size)+4`, and define

```text
mu = raw.getD(n*n) converted to its nonnegative part
w  = raw's signed integer bit width, or zero for no supplied limit
R  = n+H+verification+mu+w+rounds+cap+1
C  = 1205497093882504204696525781119239814204445320695442175574082688038817289215930730703634350854512785615336417257109782940183082184945194440721344642515122321583231972
```

The closed R10.1 expression witnesses fix this coefficient and degree 29.
The complete work satisfies `C*(R+1)^29`, hence `C*2^29*R^29` because
`R>=1` for every input. The family theorems export formal real `IsBigO`
in `R^29`, with no assumption that the family index equals its input size.
An explicit original-radius growth bound `R(k)<=A*(k+1)^d` gives coefficient
`C*(A+1)^29` and exponent `29*d`.

For coefficient widths at most `n` and the **default** matching limit,

```text
R = n^2+2*n+verification+rounds+cap+5
R <= (v+r+c+5)*(n+1)^2
```

when verification, rounds and cap are bounded by fixed `v,r,c`. The
pointwise work coefficient is `C*(v+r+c+6)^29`, and the formal field-bit
asymptotic is **`O(n^58)`**. Its unshifted witness multiplies that coefficient
by `2^58`; primality gives the everywhere-valid threshold `n>=1`.
The original radius's degree 29 is not a degree-29 field-bit theorem.

For a **supplied** matching value `z`, canonical coefficient widths give

```text
R = 2*n+verification+z.toNat+z.natAbs.size+rounds+cap+5.
```

If `d>=1`, `B=(n+1)^d`, `z.toNat<=m*B`, `z.natAbs.size<=w*B`, and
`verification+rounds+cap<=s*B`, then `R<=(m+w+s+7)*B`. The work coefficient
is `C*(m+w+s+8)^29`, with formal **`O(n^(29*d))`** and unshifted constant
multiplied by `2^(29*d)`. The raw-width premise remains necessary for huge
negative rejected limits. The effective numeric limit is not its bit width:
arbitrary enormous supplied allowances cannot disappear inside a field-bit
polynomial claim. All these are original-input/configuration restrictions,
not measured running-time hypotheses.

## Faster primary-paper claims: separate contracts

The [seven-row comparison manifest](../outputs/research/mathematics/sea-faster-claims.json)
records source/version/section, cost model, additional premises, checked or
unproved implementation status, and the consequence for both observation
policies. Primary sections were read on 2026-11-14.

Schoof 1995's Section 5 uses a different classical accounting from the
1985 ninth-power analysis. Section 7's faster eigenvalue calculation
assumes the required kernel; it is not a complete bound for constructing
every kernel or gathering enough useful primes.
[Schoof 1995, Sections 5-8](https://www.mat.uniroma2.it/~schoof/ctg.pdf#page=17)

Elkies's fast trace discussion separates useful-prime supply, fast arithmetic
and equation precomputation; fresh modular-equation generation changes its
accounting. His random-point discussion also does not prove that our
deterministic bounded scan succeeds.
[Elkies 1997, Sections 1 and 3](https://people.math.harvard.edu/~elkies/modular.pdf#page=7)

| Comparison ID | Exact implementation boundary |
| --- | --- |
| `S95-classical` | Reuse R10.2; its complete majorant is conservative. No tight paper exponent is advertised. |
| `S95-eigenvalue` | Local kernel/target/sign correctness and guards are checked. A sharper local source-cost theorem is not supplied by that correctness proof. |
| `E97-expected-fast` | No uniform useful-prime supply or corresponding tight whole-source bound is proved for either policy. |
| `E97-modular-equations` | R9/R10.1 pay actual generated heights and both layouts. No tighter fast-convolution exponent is inferred. |
| `E97-recompute` | Fresh construction is paid explicitly. Amortized precomputation cannot be treated as free. |
| `atkin-candidate-completion` | R4-R7 preserve all signs/collisions and cap complete table/matching attempts. Excess candidates lead to exact refinement/completion. |
| `point-and-root-availability` | R5/R7 charge every bounded attempt and empty-scan deferral; no useful-point/nonresidue premise enters deterministic completion. |

The deterministic degree-29/58 bounds above remain valid when all fast
attempts defer. Their size is a consequence of the deliberately coarse
uniform arithmetic envelope and the fully charged source schedule. They
neither establish tight literature exponents nor show these large degrees
are necessary. The difference is not a paper erratum. Any subsequent
claim of a smaller complete exponent needs its own implementation-matched
proof and exact premise list.

## Source and evidence

| Module | Contract |
| --- | --- |
| `SEAComplexityInputSizes` | Default/supplied canonical radius formulas and explicit input-growth bounds. |
| `SEAOriginalComplexity` | Degree witness, complete actual report work/cardinality and canonical price/work specializations. |
| `SEAComplexityFamilies` | Original execution families and full-radius/default/supplied cardinality/asymptotic pairs. |

The checkpoint helper is
`outputs/research/mathematics/checkpoint_sea_complexity.py`. It pins sources,
configuration, prerequisites, the comparison manifest, native-evidence
boundary and all six delegated hashes. It checks literal theorem names and
only allowed standard axioms. Thin closures start at 2048 MiB; full-curve
roots start at 3072 MiB by the pinned unchanged import baseline, not an
exact-target 2048 MiB attempt. Any larger exact-source retry must retain its
memory failure. Raw diagnostic evidence remains verbatim.

Prerequisites/native evidence are reused by exact hash; no native source
changed or ran. R11 owns the fresh combined source rebuild and reproducible
checkout-byte check. A6e.2, all-paper acceptance and the whole goal remain
open. Next after the complete R10.3 gate: R10.4a's P1-P15 result audit.
