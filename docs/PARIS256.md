# PARIS256 carry-fault scope

The primary reference is Sean Devlin and Filippo Valsorda, [*Squeezing a Key Through a Carry
Bit*](https://i.blackhat.com/us-18/Wed-August-8/us-18-Valsorda-Squeezing-A-Key-Through-A-Carry-Bit-wp.pdf).
The paper analyzes a historical Go P-256 subtraction defect and an adaptive
private-key recovery attack. Challenge 66 permits an artificial fault oracle;
the current `Solution8_66` implementations use that oracle. They do **not**
claim to reproduce the vulnerable Go binary or the paper's five-bit attack.

The `P256CarryFault` modules in Lean, Python, and C# model the arithmetic
boundary of the real defect. The additional `P256CarryLimb` Lean model and
Python/C# `assembly_limb_trace`/`AssemblyLimbTrace` execute the published
four-register `SUBQ`/`SBBQ`, `ADDQ`/`ADCQ`, and final selector chain at the
64-bit word level. Lean proves each carry/borrow step and the full selector
output equal the aggregate `buggySub` for every canonical input pair. Host
boundary tests compare every register-chain output with the independent
aggregate model and check the P-256 correction words. This establishes the
arithmetic effect of the paper's listing; it is not a refinement from the
historical Go binary or through its point formulas.

The exact affected sources are now pinned to Go
[`1.8.1`](https://github.com/golang/go/blob/go1.8.1/src/crypto/elliptic/p256_asm_amd64.s)
and fixed [`1.8.2`](https://github.com/golang/go/blob/go1.8.2/src/crypto/elliptic/p256_asm_amd64.s).
Their amd64 assembly SHA-256 digests are respectively
`98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba`
and `cd1e814dfd94d5b90c09899ae090649bf963deff458a8f074ed06c59e75a114a`.
The two 39,526-byte files differ only at the five instructions in
`p256SubInternal`: the fix replaces `ADCQ $0, mul0` with `ANDQ $1, mul0`
and four `CMOVQNE` instructions with `CMOVQEQ`. The 1.8.1 and 1.8.2
`p256_amd64.go` wrappers have the identical SHA-256 digest
`3e39cf063f2ff5e0b50491b5f6ade95ba6bf410b285d23a01528bf3229aae068`.
The official Windows amd64 release archives are pinned by SHA-256 in
[`check_paris256_history.py`](../scripts/check_paris256_history.py). With
`python scripts/check_paris256_history.py --download`, the script runs the
same two CVE-2017-8932 vectors under both unmodified historical toolchains.
Go 1.8.1 returns off-curve points with shared x-coordinates
`e24cd3907bcca452ec783ef01c633484575a104087f82ebc97fa5934f7d46a8b`
and
`8c06e790a675a8d41abc0e4e36096050b174ecce47516082eee3a16a94b98544`.
Go 1.8.2 returns on-curve points and the two published shared x-coordinates.
This directly reproduces the vulnerable and patched behavior; it does not
yet prove how the assembly's noncanonical intermediate propagates through
the point formulas for every input.
The vulnerable 1.8.1 assembly has no `p256IsZero` routine. An earlier
project note and model incorrectly imported that routine from later Go;
those claims and their audit entries were removed. The point model must use
the actual 1.8.1 call sequence, not that later zero predicate.

For canonical operands `0 <= a,b < p`, define
`p = 2^256 - 2^224 + 2^192 + 2^96 - 1` and `g = 2^256 - p`. The model returns
the correct subtraction except when `b <= a` and `a-b < g`; there it returns
`a-b+p`. Lean proves that this trigger is exactly the condition for a
noncanonical result, that the result still fits in a 256-bit limb, and that it
has the **same residue modulo p** as the correct result. It also proves the
boundary cases at equal operands and at `a-b = g`, and brackets `g/p` between
`2^-33` and `2^-32`. The ratio is a scale indicator, **not** a derived
per-operation fault probability: a probability claim needs an operand
distribution and an account of how operations visit the trigger interval.
For any fixed canonical `b`, Lean also proves that exactly
`min(g, p-b)` of the `p` canonical choices of `a` trigger the defect. Thus if
`a` is uniform conditional on that `b`, its trigger probability is
`min(g, p-b)/p`; no uniformity premise is asserted for curve operations.
Summing the verified counts over all canonical `b` gives a proved upper bound
of `p*g` triggering ordered pairs among `p^2` pairs. Under independent uniform
canonical operands, this bounds the trigger probability by `g/p`, below
`2^-32`. It does not describe the distribution of operands in the vulnerable
point multiplication.

The Python and C# models test the exact interval boundary and a grid of
canonical operands. They are intentionally separate from the artificial
Challenge 66 oracle so the distinction between the challenge simulation and
the paper's bug remains explicit.

The historical assembly's `p256MulBy2Inline` macro provides one concrete
propagation step. It doubles a 256-bit limb, tentatively subtracts `p` once,
and selects the low 256 bits. For a faulty subtraction result `p+d` with
`0 <= d < g`, [`P256InlineDouble.lean`](../lean/P256InlineDouble.lean)
proves that the macro returns `p+2d` when `2d < g`, but `2d-g` when
`g <= 2d`. In the upper case, `2d-g` is **not congruent** to the correct
doubling `2d` modulo `p`. It composes this result with the proved faulty
subtraction model, and Python/C# execute the macro's low-word, carry,
tentative subtraction, borrow, and selector steps at the threshold. This
establishes a concrete way the noncanonical limb can corrupt later field
arithmetic. For Wycheproof case 330, the [pinned trace receipt](../data/paris256-go-regression.json)
and `python scripts/check_paris256_trace.py --replay` now show that the
unmodified Go 1.8.1 binary actually reaches this state. At subtraction call
870 (`p256PointDoubleAsm:2283`), vulnerable Go returns `p+d` and patched
Go returns `d`. The next point double receives those exact y-coordinate
limbs. Its inline doubling at source line 2225 returns `2d-g` versus `2d`,
and call 872 is the first subtraction whose inputs differ as field elements.
The replay checks all 2,800 subtraction returns per release against the
Python raw-limb and aggregate models and compares every preceding operation
modulo `p`; C# checks the same pinned arithmetic receipt. Lean's
[`P256HistoricalCall870.lean`](../lean/P256HistoricalCall870.lean) checks
the concrete operands and results in the kernel. The runtime call order and
operand transport are checked by GDB, not yet formalized in Lean.

The five-bit Booth recoding is now implemented separately in
[`p256_booth.py`](../Python/Set8/p256_booth.py) and
[`P256Booth.cs`](../CSharp/Set8/P256Booth.cs). A six-bit overlapping window
maps to a signed digit in `[-16,16]`; 52 low-to-high windows reconstruct any
256-bit scalar, including the final carry window. Both hosts compare the
clear decoder with the unsigned-mask formula in Go's
[`boothW5`](https://github.com/golang/go/blob/go1.8.1/src/crypto/elliptic/p256_amd64.go)
over all 64 inputs and exercise scalar boundaries. Their separate
`go181_windows`/`Go181Windows` routines mirror the 1.8.1 four-word
high-to-low extraction, including cross-word windows and the final low
window; host checks compare it against the independent low-to-high
representation across 64-, 128-, 192-, and 256-bit boundaries.
[`P256Booth.lean`](../lean/P256Booth.lean) proves the local carry identity,
digit range, and reconstruction of every 256-bit scalar from the corresponding
recursive radix-32 windows. It also proves that repeated five-bit shifts and
six-bit masks read those same overlapping windows and reconstruct the scalar.
`sourceWindow_eq_shifted` identifies each historical high-to-low window at
bit indices `254, 249, ..., 4` with its low-to-high arithmetic counterpart;
the low window is the separate `2*k` mask. This is the scalar-index bridge,
not a proof of the Python/C# four-word bit-shift implementation.
For any additive group, `groupRecoded_256` proves that the resulting signed
point sum equals ordinary scalar multiplication. The Python and C# reference
paths independently compare a 16-entry, five-doublings-per-window schedule
with binary multiplication on the actual P-256 generator and its double,
including the group order boundary. The curve parameters come from Go's
[historical P-256 source](https://github.com/golang/go/blob/go1.8.1/src/crypto/elliptic/p256_amd64.go).
Both hosts also check BoringSSL's pinned [Wycheproof P-256 ECDH cases 330
and 331](https://boringssl.googlesource.com/boringssl/+/281fb6d844f8ef70c95ce9d3d599652cc2448292/third_party/wycheproof_testvectors/ecdh_secp256r1_ecpoint_test.json),
which are tagged `CVE-2017-8932`: the supplied public point and private
scalar reproduce the published shared x-coordinate through the signed-window
reference route and independent binary multiplication. These fixtures
establish the correct outputs. The historical regression script above
establishes the corresponding vulnerable outputs.
Literal Python/C# source refinement remains separate from these arithmetic
theorems. The host extraction loops now match the exact 1.8.1 window
schedule, but a Lean proof of their four-word implementation and a complete
reimplementation of the vulnerable point formulas remain open. The traced
call-870-to-inline-double transition proves one concrete field-residue
divergence; it does not reconstruct the final off-curve point or the paper's
adaptive private-key recovery.

The artificial-oracle point search in both host languages now stops after
candidate x-coordinate `2^21` and reports exhaustion. The checked fixture
uses 3,557 curve points and 79 oracle queries, well below that cap. No theorem
yet shows that every supported secret succeeds before it, nor that exhaustion
has probability below `2^-128` under a specified model.

For this fixed fixture, [`fault66-official-probes.json`](benchmarks/fault66-official-probes.json)
records 30 increasing-x probes, one for each recoverable nonfinal bit. Run
`python -m scripts.certify_fault66` to verify it. That verifier recomputes the
prefix group state through scalar multiplication, checks each targeted and
untargeted next doubling with the manual SHA-256 implementation, replays the
entire successful secret operation trace, resolves the last bit against the
public point, and compares the production search's query counts. Lean's
[`Fault66BoundedScan.lean`](../lean/Fault66BoundedScan.lean) proves that a
finite search with a successful targeted-fault witness recovers the actual bit
for the modeled group oracle. Lean also checks the receipt's 30 increasing x
coordinates and reconstructs the fixture scalar from its target-bit sequence
and final public-key bit. The generated
[`ConcreteFault66HashProbe.lean`](../lean/ConcreteFault66HashProbe.lean) and
[`ConcreteFault66CurveProbe.lean`](../lean/ConcreteFault66CurveProbe.lean)
kernel-check all 30 accepted probes' decisive curve operations, point
encoding and SHA-256 fault flags. Thirty full-run certificates also check
every one of the 1,500 operations in the accepted probes' complete no-fault
oracle traces. Thirty canonical point-lift and classifier receipts connect
them to the bounded indexed scan.
[`ConcreteFault66AcceptedBridge.lean`](../lean/ConcreteFault66AcceptedBridge.lean)
now proves, without an extra premise for this fixed mathematical fixture,
that the scan recovers all thirty nonfinal bits. The checked public point
selects the final bit and yields scalar `0xD3A5B79D`. The host verifier
still checks skipped candidates, query counts, and literal source-loop
behavior; Python/C# Tonelli-Shanks and scan-loop refinement remain open.
This fixed-fixture result is not a distributional guarantee for arbitrary
secret keys.
Both Python and C# can run the complete attack through either the platform
SHA-256 API or the project's manual SHA-256 implementation. Their Set 8 checks
compare the recovered scalar, point count, and oracle-query count across the
two routes.

The outstanding paper-level steps are full binary/source-level refinement of
the affected Go assembly and point formulas beyond the proved call-870
transition, the link from that field divergence to the final off-curve
result, the paper's adaptive five-bit fault-recovery strategy beyond scalar
recoding, and an end-to-end reduction from actual host implementations to
Lean. No `2^-128` total-failure guarantee for that real attack follows from
the arithmetic model alone.
