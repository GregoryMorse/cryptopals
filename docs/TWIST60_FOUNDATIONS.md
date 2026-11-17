# Challenge 60: checked mathematical foundations

This is a partial mathematical checkpoint, not acceptance of challenge 60.
Challenges 47 and 48 remain user-deferred and unaccepted. The challenge
ledger still accepts 57 rows: 1–46 and 49–59. Its next active row is 60.
Native protocol sources were neither inspected nor executed in this pass.

The [official challenge](https://cryptopals.com/sets/8/challenges/60.txt)
supplies the public curve parameters. Existing accepted P27/P31 mathematics
is reused for the projective ladder, twist geometry, canonical lifts,
signed CRT and bounded logarithms. This checkpoint joins their premises to
manual mathematical programs; it does not replace them with successful
transcripts or secret-dependent program inputs.

| Checked component | Result |
| --- | --- |
| Reduced coordinate fibers | On an odd-period subgroup, the zero/infinity alias disappears; equal reduced coordinates identify exactly the two signs. |
| Original curve counters | Both completed original Schoof and SEA routes count the main curve. The paired-cardinality identity derives the twist count. The alternate-curve label mapper from challenge 59 is not used. |
| Manual trial program | The unchanged trial-division program derives its factor list. There are 2,269 checked 512-step blocks and 142 symbolic groups; the actual stop occurs after 1,161,728 steps, with 7,226,880 unused fuel. The factor list is a proof conclusion, not a program argument. |
| Computed factor plan | Seven odd primes survive the valuation-one screen. Their product is 37,220,200,115,549,684,379,403,037. The remaining quotient interval has 785,764,257,007 values and BSGS width at most 886,434. |
| Manual point admission | Integer quadratic character and projective ladders refine the group-level predicate. All eight sources start at coordinate 2. Proof witnesses at 6 and 1000 establish at most five tests per individual source and 999 combined-source tests: at most 1,034 in total. They are not successful-point program inputs. |
| Exact admitted orders | Cardinality and actual cofactor projection establish the group period before prime-divisor ladder screens establish exact order. An x-only zero result alone is not used as a period proof. |
| Observed unsigned scans | Actual manual ladder responses feed public first-match scans and recover the unsigned residues under the displayed unequal-input tag-separation premise. There is no secret or correct residue argument to the collector. |
| All sign branches | Manual signed CRT retains the true branch and bounds the raw list by 128. The manual duplicate-removal/filter component always retains the true candidate; its conditional narrowed set has at most two values. |
| Public completion | Public coordinate zero is proved equivalent to scalar zero on the canonical base interval. Infinity is decoded before applying the short-curve shift. Both canonical lifts and the complete manual BSGS fallback are included. The optional proposal is the actual bounded tame/wild walk, not a successful-log callback. |
| Parity tags | The u=1 response is classified against the two actual candidate tags. A classification error is contained in their collision. The KDF and MAC laws quantify only finite canonical encodings. |
| Statistical allocation | There are exactly 1,417,906 wrong unsigned comparisons. Their union plus parity contributes at most 2,835,814 / 2^256 under the explicit pair laws, which is at most 2^-128. No independence between comparisons is assumed. This union is not yet the composed client's whole bad event. |

Sixteen mathematical modules contain 2,504 kernel-checked new theorems.
The numerical blocks are checked individually and their complete dependency
closure is queried through the final factorization theorem. The audit queries
93 literal endpoint names. The receipt records each source/import hash,
source snapshot, compiler result, measured memory peak and standard-axiom
closure. These figures do not update the published combined baseline of 8,691;
the fresh combined release remains F26.

Standalone checks retain Lean's internal 2,048 MiB limit. The counter-bearing
closures use the previously justified 3,072 MiB internal limit and an
8,192 MiB Windows job cap. Imported mathematical state exceeds the preferred
2 GiB physical budget; failed smaller caps and every measured peak are
retained. Only one owned Lean compiler runs at a time.

## Remaining joins, in execution order

1. Build the dynamic entry that feeds the actual counter result into factor
   selection and all manual coordinate/candidate computations. The current
   readout lemmas use the proved reference-count normal form; that form must
   not become a hardcoded substitute for the computed runtime count.
2. Join the actual combined-order source and its manual response to the
   candidate filter. Retain every compatible sign branch and both public
   lifts; do not supply a successful mask or truncate to two assumed-good
   candidates. Bound all 128 branches even if false tag matches prevent
   ordinary narrowing.
3. Compose the observed unsigned records, manual CRT, filter, concrete
   bounded-walk proposal, complete fallback and actual parity classifier into
   one exact-scalar client. Charge rejected source candidates, failed walks,
   fallback tables/probes, CRT branches, duplicates and final guards.
4. Define that program's complete wrong-or-absent event and prove containment
   in the checked comparison/parity union. Derive the unequal-input pair laws
   from the explicit canonical KDF/MAC hypotheses, then publish the full
   challenge-60 receipt and only then advance to 61.

The receipt is `docs/benchmarks/twist60-foundations-math-proofs.json` and its
verifier is `python scripts/check_twist60_foundations.py verify`. It explicitly
sets `acceptsChallenge60`, `fullFailureProbabilityClaimed` and
`completeF15MathematicalDispositions` to false. No unconditional concrete
SHA/HMAC or physical-randomness probability is claimed.
