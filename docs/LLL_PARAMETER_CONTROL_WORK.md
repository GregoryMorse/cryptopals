# Full-parameter LLL control and total completion

This source-checked component closes P36-R1.1 of the
[registered parameter repair](LLL_PARAMETER_WORK.md). It contains **27
new public theorem declarations** in two modules, with a fresh literal
standard-axiom query. Quantitative iteration and quality remain R1.2;
complete default-execution specialization and final integration remain
R1.3. Neither the P32-P36 paper scope nor its parent gate is closed here.

`LllParameterControl62.Parameter` contains an actual rational value and
proofs that it lies strictly between one quarter and one. The iteration
uses the existing exact descending nearest-integer size reduction, the
parameter's actual Lovasz comparison, and precisely the source advance
or `max(index-1,1)` retreat. No supplied operation trace or successful
decision is an input.

The valid Gram-Schmidt state, lattice and independence are preserved.
The full processed-prefix invariant is parameterized: passing extends
it; swapping retains exactly the prefix justified by the source retreat.
At the end it gives all size and parameter-dependent Lovasz inequalities.
The default iteration is definitionally the existing `99/100` iteration.

`LllParameterTermination62` proves every failed swap decreases the same
positive integer Gram potential. The natural measure combines that
potential with the remaining cursor distance, so both branches decrease.
The actual well-founded recursive `finish` produces its own complete
execution, valid reduced output, lattice identity and a finite iteration
bound. `reduceIndependent` composes this with the actual initializer;
independence is an input-basis property, and all initial norms and
reconstruction are derived. Empty input and a nonempty independent
rectangular basis are both handled. These theorems do not assume a final
state, branch schedule, reducedness or termination.

All three final checks use Lean 4.35.0-rc3 with `-M2048` and one owned
compiler. A retained 2048 MiB OS import failure justifies the final
3072 MiB OS ceiling; the reported import file exists. Final measured
commitment is approximately 2.5-2.8 GiB. All sources have zero diagnostics;
only standard axioms are permitted. Development failures remain separate
from accepted checks. The earlier default/fixed/readout proofs are reused
by exact hash, not modified or rebuilt.

```text
python -X utf8 outputs/research/mathematics/checkpoint_lll_parameter_control.py verify
```

The [component receipt](benchmarks/lll-parameter-control-proofs.json)
retains exact source/name/configuration evidence and the primary review.
The temporary scanned paper and rendered pages were removed after visual
inspection; their hashes, URL and inspected page labels remain in that
review. No native program, protected draft, remote upload or push changes.
The published combined baseline remains 8,691 until R11.
