# Kernel validation mathematics

Source checkpoint: **2026-11-04**. Derivative/cubic preparation and the
noncanonical-left Euclid-loop bound have **32 source-checked endpoints**
in four modules, all at **2048 MiB**, **Lean 4.35.0-rc3**, zero diagnostics.
The [source receipt](benchmarks/sea-kernel-gcd-source-checkpoint.json) pins
the exact sources and direct compiler results. Exact-name axiom checking
and combined registration are pending; the published combined audit remains
8,573 endpoints. This is a source checkpoint, not full validation closure.

The derivative executes every indexed product, reduces it using each host's
signed-remainder policy, then trims/copies the result. Its field meaning is
the formal polynomial derivative. The separately prepared array
`[b mod p,a mod p,0,1]` is exactly `X³+aX+b`. All output heights and widths
come from the original kernel and signed curve parameters. No normalized
kernel input or successful intermediate execution is a caller premise.

The Euclid bound allows raw signed coefficients in its original left buffer.
The first division pays its actual input normalization. Every subsequent
left buffer is the preceding canonical divisor. A decreasing right length
bounds all division rows, with original-input uniform heights and widths.
The plain-gcd projection charges division work without charging the unused
extended-coefficient updates of the common mathematical execution model.

Still pending: monic terminal scaling, including the empty-derivative route;
complete ordered gcd screens and their square-freeness/cubic-coprimality
meaning; both independent Bézout checks; fresh division-polynomial membership;
then the remaining [ordered mathematical packages](PURE_MATH_NEXT.md).

These are mathematical algorithm models. No literal AST/compiler/library,
allocator, wall-clock or new native-execution verification is claimed.
