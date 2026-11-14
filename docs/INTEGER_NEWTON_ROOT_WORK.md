# Shared integer-Newton roots and exact cube constructions

The [source receipt](benchmarks/integer-newton-source-checkpoint.json)
checks **19 names in three modules** and a fresh full standard-axiom query.
All source diagnostics are zero. Source compilation totals 28.169 seconds;
the query takes 9.061 seconds. Lean is pinned to 4.35.0-rc3. Its internal
2048 MiB flag is retained; successful runs use a 3072 MiB OS-enforced Job
budget after recorded 2048 MiB failures. Source peaks are at most
2275.449 MiB; the query peaks at 2283.105 MiB.

## Exact missing correspondence

Python's `integer_root` and C#'s `IntegerRoot` use integer Newton iteration.
The older `IntegerRoots` module proves a binary-search cube root. Both
algorithms require correctness and equality of the returned floor, and
the concrete P11 certificate must identify the actual constructed ceiling
root rather than only verify a supplied numerical witness.

The new program model defines the shared update explicitly:

```text
updated = ((degree - 1) * estimate + value / estimate^(degree - 1)) / degree
```

It uses the source small-value/degree-one exits, bit-length exit, shifted
initialization, strict-decrease loop and stopping test. The proof covers
**every nonnegative input and positive degree**, including zero, one,
exact powers and adjacent inputs. The checked integer entry rejects
negative inputs and nonpositive degrees.

| Module | Names | Proved result |
| --- | ---: | --- |
| `IntegerNewtonRoot` | 14 | Every update preserves the strict upper root bound; stopping supplies the lower bound; the loop terminates and returns the exact floor. All entry branches, initial bit bound, cube-route equality, complete ceiling bounds/uniqueness and rejection domain are covered. |
| `IntegerNewtonBroadcast` | 1 | The actual Newton floor root completes exponent-three broadcast recovery under the existing general coprimality/message bounds. |
| `SignatureCubeConstruction` | 4 | The computed Newton ceiling equals the certified P11 candidate, lies below the modulus, satisfies the exact prefix window and fails the strict block equality. |

The program executes its explicit integer recurrence. Pinned Mathlib
Bernoulli/root inequalities supply the mathematical update argument;
the exact imported source hashes and standard axiom dependencies are
retained. No floating-point root or native root library is used in the
mathematical program model. No native source was modified or executed.

`iterate_rounds` gives a coarse finite cap of `estimate + 1`. This receipt
proves correctness and termination; it does not establish an optimal
general Newton rate or practical wall-clock bound. The previously checked
degree-two curve-counter cost proof remains unchanged.

## Remaining-work position

This completes the bounded P10/P11 arithmetic correspondence inside the
existing **R10.4a.2** paper work unit. It adds no remaining round or
unfinished repair. The full paper/manual-route/domain audit is still open.
R10.4a2 remains the active acceptance round. Its fixed suffix sweep paused
at a completed boundary after depth 35 for these independent checks and
resumed at depth 36, with its frozen sources unchanged.

All six delegated hashes match. The full goal, A6e.2 and final publication
remain open. The published combined baseline stays 8,691 until R11.

```text
python -X utf8 outputs/research/mathematics/checkpoint_integer_newton.py verify
```
