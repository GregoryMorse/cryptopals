# Sharper auxiliary bound: checked progress within R9.2b

Checkpoint: 2026-11-14. **24 endpoints in four modules pass**, including a
fresh full exact-name standard-axiom query. See the
[source receipt](benchmarks/curve-auxiliary-sharp-source-checkpoint.json).
This is a completed component of R9.2b, now closed in the complete R9
receipt. R10.1-R10.3 are also closed. The [current execution plan](PURE_MATH_ROUNDS.md)
has 12 acceptance rounds; R10.4a2 is next. The component evidence below
retains its original scope.

The earlier padded cutoff `65536+16*p.size` is a valid arithmetic envelope
but cannot certify the generator's 32-bit allocation. This component proves
a smaller envelope for the **same existing computed stopping prefixes**.
It changes neither the runtime selector nor the native implementations.

## Result and domain

For `B=16384+16*p.size`, the unconditional Chebyshev estimate
`theta(x)>=x/8` for `x>=16384` implies that the product of available
auxiliary primes through `B`, excluding two and the field characteristic,
exceeds `8*p` for `p>=3`. The existing classical and odd selectors therefore
complete at this bound. Their original host search-room premise remains
explicit. The typed SEA join retains its accepted curve/field domain.

The actual selected auxiliaries are at most `B`; the classical program's
last unused search result is at most `2*B`. The complete generator price
from R9.2a can consequently be evaluated at `B`. No assumption about the
distribution or availability of Elkies primes enters these results.

For the original generator allocation criterion, define
`A=4*B*(B+verification+2)`. The checked sufficient domain

`p.size<=384`, `verification<=512`

gives `A<=2147483647`. The actual selected generator input then satisfies
`SEAEtaEntryDomains.NativeDomain 2147483647`. This is a source-level
allocation/temporary bound, not a timing measurement or a claim that every
other controller allocation has already been proved safe. The general
mathematical statements retain their own explicit domains; larger native
settings are not claimed to fit.

## Producer-to-consumer map

| Module | Endpoints | Checked result |
| --- | ---: | --- |
| `CurveAuxiliarySharpAnalytic` | 4 | Logarithm/square-root estimates and unconditional Chebyshev lower bound. |
| `CurveAuxiliarySharpProduct` | 9 | Smaller cutoff, excluded-prime product width, target width, original search-room comparison and sufficient allocation domain. |
| `CurveAuxiliarySharpSelectors` | 4 | Same actual odd/classical selectors and typed prefix, with their complete earlier work/domain contracts. |
| `CurveAuxiliarySharpGenerated` | 7 | Actual SEA/classical selected-list bounds, last unused search, complete generator price and actual selected generator native domain. |
| **Total** | **24** | Completed sharper-bound component; remaining R9.2b work is not certified here. |

## Evidence and next work

Lean 4.35.0-rc3 checks are zero-diagnostic: 13 endpoints at 2048 MiB and
11 at 3072 MiB. Each larger-cap source check retains an exact-source
2048 MiB memory failure. The fresh 24-name query passed at 3072 MiB in
29.650 seconds after its retained 25.528-second 2048 MiB memory failure.
The receipt pins 2,641 prerequisite sources reused by hash, separately
from these fresh checks. Development failures are retained separately.

Verify with:

```text
python -X utf8 outputs/research/mathematics/checkpoint_sharp_auxiliaries.py verify
```

Continue R9.2b with the actual generated-specialization, regular-attempt,
Atkin-parent and classical-residue prices. Remaining obligations are
root/kernel/ODE, quotient/Frobenius/sign and retry operands and their full
per-auxiliary prices. R9.3 owns global retained state; R9.4–5 must wire
every leaf into both original-input finite budgets. No round, A6e gate,
whole SEA/challenge, native execution or combined publication is closed
by this component. The published combined baseline remains 8,691.
