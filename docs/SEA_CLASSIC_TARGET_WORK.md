# Classic eta target arithmetic

This is in-progress mathematics **A6d.2e.3b.2c.3**. The published combined
audit remains **7,728 endpoints**. No complete classic target gate closes
from this source checkpoint.

The next exits are explicit:

1. **3b.2c.3a: raw scalar stages.** Original-input integer heights, manual
   inverse/modular-power/partial prices, the actual source schedules,
   regular and exceptional scalar-stage composition, and source-pinned
   arithmetic validation. Preserve all unreduced operands and failed work.
2. **3b.2c.3b: bounded modular square-root bit work.** Compose initial reduction,
   Euler testing, split-twos initialization, the bounded nonresidue scan,
   literal repeated-squaring search, every Tonelli–Shanks update, final
   verification and canonical-root selection. Include rejection and search
   exhaustion. The existing root correctness theorem does not itself supply
   this complete work bound.
3. **3b.2c.3c: whole classic target composition.** Join the dj branch, square-root
   work, both precomputed sixth-weight signs, sorting/deduplication,
   every discarded prefix and original eta-input bounds. This closes
   3b.2c.3 and then the parent target-body gate 3b.

The current sources supply an explicit unreduced integer-power route,
static per-register height propagation and primitives for raw arithmetic,
normalization, manual inverse, manual modular power and complete raw sparse
partials. The inline `12 / s` operation is separately charged; its zero
divisor rejects before modular exponentiation. The budgets never measure
an executed intermediate or assume a successful inverse transcript.

The literal schedules preserve each host's expression structure:

| Stage | Python operations | C# operations |
| --- | ---: | ---: |
| Common preparation | 41 | 43 |
| Regular suffix | 119 | 120 |
| Exceptional square-root argument | 26 | 27 |
| Both signs after a returned root | 18 | 18 |

Integer powers remain distinct from modular powers. In particular, the two
sixth-power calls execute before sign sorting/deduplication, even when the
root is zero. Constants, shared source variables and all normalization
boundaries remain explicit. The source reader handles only these selected
arithmetic methods; it does not migrate protocol or recovery code.

All nine source modules now pass without diagnostics at 2048 MiB: 53
endpoints across eight proof modules, plus a syntax support module.
This includes all sixteen literal source-count/scope endpoints.
The first literal-program check exhausted that allocation while importing
the complete cost graph. Separating operation syntax from the cost proofs
removed that memory failure: the unchanged schedules now compile at
2048 MiB. Static-budget congruence, successful prime-field interpretation,
complete scalar-stage/prefix costs and eta-derived input bounds pass.
The byte-stable native replay passes 408 scenarios, 30 synthetic rejecting
inverse prefixes, 13,335 ordered arithmetic boundaries and 1,852 independent
partial evaluations per host. All 16 audit-configuration tests pass.
Registered builds and the exact combined axiom audit remain in progress;
the published combined snapshot remains 7,728 endpoints. Subsequent coefficient
recurrences/kernel construction, validation/signed eigenvalues, complete
Elkies/Atkin/controller costs and parameter/asymptotic gates remain open.
