# Source-derived compression separation checkpoint

This is a checked component of **R10.4a2**, which remains open. The
[source receipt](benchmarks/compression-suffix-source-checkpoint.json)
checks **110 public endpoints in 67 modules**, with 18 unchanged project
prerequisites. All retained source checks have zero diagnostics at a
2048 MiB Lean budget; their total is 366.363 compiler seconds. The fresh
literal-name standard-axiom query passes in 0.960 seconds. These figures
are compiler time, not measured development time or whole-project results.

## What is proved

The actual greedy manual LZSS program has a two-byte advantage when the
terminal candidate extends the copied secret correctly, under explicit
finite structural conditions. The proof transports the prefix execution
through a fresh-triple boundary, establishes the unique earlier source,
and proves one final backreference for the correct byte versus a shorter
backreference and literal for any differing byte. It supplies the missing
connection to the actual compressor without assuming cached output lengths.

| Checked package | Mathematical consequence |
| --- | --- |
| Prefix barrier, transport and terminal suffix | Actual greedy prefix execution is unchanged by the last-byte replacement; the terminal token counts are exact. |
| Suffix gap and replacement | Every differing final byte costs two actual compressed bytes; raw sums and padded monotonicity follow. |
| Concrete layout and suffix checker | The published teaching bytes are constructed explicitly; checker acceptance implies the structural hypotheses, including the unique earlier source. |
| 52 literal header certificates and formula | Every needed header length from 15 through 66 is computed by the kernel using the actual compressor. |
| Prefix-end and literal-alignment factorization | The relevant full inputs factor into actual compressed-header length, literal alignment cost and the final backreference. |
| Concrete CBC composition and 88 header checks | For every one of 44 depths, alignment 4 or 12 supplies the required CBC boundary crossing, once its suffix admission is provided. |
| Suffix admission stage 01 | All 65 structural alignment checks at the first depth pass in the kernel. |

The CBC argument uses the two exact header lengths 224/228, depending on
the payload's final decimal digit. Payload lengths at alignments 4 and 12
differ by eight, so they cannot both occupy the exceptional header case.
At least one correct compressed length has remainder 14 modulo 16; adding
two bytes crosses the padding boundary. Other alignments are monotone.

The earlier [80-name beam package](COMPRESSION_BEAM_WORK.md) proves the
selection, scoring, prefix, rejection and certificate machinery. This
checkpoint supplies source-derived separation theory for its remaining
concrete admission. The stored 185,900 raw profile values remain separate
finite computation evidence. None is a premise of the new source theorem.

## Resource evidence

The initial grouped-header experiment exceeded the intended memory budget:
Lean's own `-M2048` flag did not bound process working memory. The owned
process group was stopped, and its observed 14,962.2 MiB working set and
termination evidence are retained. No unrelated process was stopped.
Grouped sources are archived as failed experiments and must not be rerun.

Subsequent checks use an operating-system-enforced 2048 MiB Windows Job
Object budget as well as Lean's flag. The first monolithic suffix check
failed within that budget and was replaced with separate private literal
proofs. The successful first-stage check takes 138.520 seconds and peaks
at 1065.34 MiB job memory. All 88 header conditions pass in 97.064 seconds,
peaking at 1118.63 MiB. The first barrier/layout/header probe checks predate
the OS wrapper; their records certify the Lean flag, not an OS memory cap.

## Exact remaining exit

1. Check the prepared suffix-admission sources for depths 2 through 44.
   These 43 files are committed as **unchecked prepared work**, separately
   pinned in the receipt; they are not included in the 110 checked names.
2. Assemble all 44 depths and 65 alignments. Derive strict actual stream
   and CBC score sums, connect the indexed layout to the existing profile
   representation, and retain the complete 67-field score semantics.
3. Construct the full trace certificate and prove every recovered prefix
   and the final singleton using the actual manual length model. Recovery
   on that certified domain is deterministic; its failure event is empty.
4. Pass the final source/name/axiom gate and only then create the full
   `compression-beam-source-checkpoint.json` and close R10.4a2.

A source-only parallel-build snapshot is prepared, but **has not been
uploaded or authorized** at this checkpoint. Its exact archive hash and
file inventory are retained. Local proof work does not depend on approval.
The C# reference tie-order issue remains an explicit native handoff; the
proved unique-minimum case is permutation-safe. No native source or any
of the six protected delegated files was changed or executed here.

```text
python -X utf8 outputs/research/mathematics/checkpoint_compression_suffix.py verify
```

Twelve acceptance rounds remain. R10.4a2, A6e.2, final publication and the
complete 1-66 goal remain open. Follow [the ordered plan](PURE_MATH_ROUNDS.md).
