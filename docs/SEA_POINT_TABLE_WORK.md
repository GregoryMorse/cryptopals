# SEA points and tables: R5 work in progress

R0-R4 are source-closed. R5 is the current complete round in
[PURE_MATH_ROUNDS.md](PURE_MATH_ROUNDS.md). Its first two packets now
have 49 source-checked component endpoints; seven further endpoints
prepare the generic full-point keys. All ten new modules pass at 2048 MiB
with zero diagnostics. The fresh 56-name standard-axiom query and 1,388
unchanged prerequisite pins pass; see the
[component receipt](benchmarks/sea-point-core-source-checkpoint.json).
**R5.1 and R5.2 are source-closed; R5 is not yet closed**: actual bucket/table construction,
its original-input composition and the complete round evidence remain.

## Source map

| Module | Endpoints | Contract |
| --- | --- | --- |
| `SEAPointRhsWork` | 6 | Raw signed curve polynomial, every unreduced temporary and complete bounded root-call price. Original coefficient heights remain inputs. |
| `SEAPointScanProgram` | 7 | Actual coordinate order and optional verified/zero-budget skip, exact source erasure, attempt counts, retained prefix and exhausted stop. |
| `SEAPointScanWork` | 4 | All visited root calls, rejected coordinates, terminal guards and retained-point copies, with length/attempt bounds in the original limit. |
| `SEAPointRootMeaning` | 4 | Smaller canonical root and exact characterization of both roots, including their coincidence at zero. No nonresidue-availability premise. |
| `SEAPointScanMeaning` | 4 | Every returned tuple is canonical, satisfies the curve equation, retains the chosen sign and lifts to the actual smooth-curve group. |
| `SEAGroupEntryWork` | 6 | Once-only canonical affine coefficients, complete normalization fee, identical underlying curve and derived coefficient domain. |
| `SEAGroupNormalizationWork` | 6 | Full current-host normalization/inverse fees on the actual finite operand catalogue, membership residuals and negation. |
| `SEAGroupArithmeticWork` | 7 | Paid group addition/negation/scaling, actual visited signed binary loop and existing manual source semantics, with complete costs. |
| `SEAPointPreparationEntry` | 5 | Canonical group entry and original-input point scan compose; every generated tuple supplies the normalized group's point domain. |
| `SEAGroupPointKeyWork` | 7 | Generic Python/C# full-point key injectivity, infinity tagging, coordinate widths and explicit comparison/encoding prices. |

The finite normalization catalogue conservatively pays both slope
branches and raw signed denominator inversion. It augments the already
proved affine arithmetic core with the current host's conditional
normalization schedules; it does not assume a cheap field/inverse callback.
The scalar theorem carries these fees through the actual halving loop,
including negative scalars, the repeated membership guard after negation,
zero scalar, infinity and the final doubling.

## Native arithmetic routes

Python `WeierstrassCurve(..., manual=True)` uses handwritten Euclidean
inversion. The original built-in inverse remains its efficient default.
`count_points_sea(..., manual_group=True)` selects that route for all
matching point operations. Both controllers now normalize only their
affine group instance's coefficients once; discriminant, root-polynomial,
observation and result metadata inputs retain the original signed values.
The new entry theorem pays these normalizations and proves curve equality.

`PointBuckets` / `SeaPointBuckets` provide manual ordered binding scans
beside the existing efficient dictionary route. `manual_tables=True` /
`manualTables: true` selects them. They retain every representative in
insertion order, including repeated equal integers at one full-point key.
The formal insertion/build proof is the next R5.3 task; tested native
behavior alone does not close it. The later candidate-result set and
complete/aborted right scan remain R6.

[The isolated checker](../scripts/check_sea_point_routes.py) covers
1,923 root cases per host, including 531 bounded exhaustions; 5,952 group
operations per route over five exhaustive small smooth curves; rejected
noncanonical coordinates; and 120 C# / 240 Python controller cases.
The manual Python group tests forbid built-in inverse calls and observe
17,294 calls to the handwritten inverse. Both table and ordering routes,
zero/positive budgets, verified/unchecked modes and large signed
coefficient representatives are checked. Direct bucket queries additionally
check duplicate order, missing keys and infinity versus finite `(0,0)`.
See [the native evidence](benchmarks/sea-point-routes.json).

The C# build explicitly includes arithmetic sources and excludes every
challenge solution/global runner. The Python imported arithmetic closure
and each compiled C# file are pinned. This evidence supersedes affected
R4 native whole-file pins after the manual group/table routes and canonical
group instance were added. R4's Lean sources and its historical source
receipt retain their exact original scope. Reserved delegated files remain
unchanged.

## Exact next work

1. R5.3: formalize the actual manual bucket insertion/lookup, preserving
   every duplicate and binding order. Build left rows from the paid
   scale/negate/add operations and prove their full-point keys. Right images
   are computed on demand by the later scan; do not invent an eager giant
   table that the source never constructs.
2. R5.4: compose the paid source `q`, `g1`, `g2`, actual bucket build and
   scalar widths from R4's computed signed lists and original parameters.
   Keep prior allocations and public-budget rejection; no favorable table
   or successful point-search transcript is an input.
3. R5.5: complete source/name/axiom/hash audit, original-input theorem,
   proof map and isolated commit for the entire point/table package.
   Only then advance to R6.

Prime characteristic and original smoothness remain explicit mathematical
domains supplied by the R3 entry. Actual selector bounds are R8, final
field-size substitutions R9, supported complexity/paper reconciliation R10
and combined publication R11. The published combined baseline remains
8,691 endpoints. Whole-challenge entropy/distribution/recovery obligations
remain separately delegated.
