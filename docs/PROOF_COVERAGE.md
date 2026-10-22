# Lean proof coverage

The Lean toolchain is pinned to `v4.35.0-rc3`. The inventory on 2026-10-22
found **31,246 public theorem declarations** in root `lean/*.lean` modules.
The existing `Audit*.lean` files list 16,165 of those names; 15,081 names
are absent from those *audit listings*, not absent from the Lean sources.
There are 189 repeated static listings. The generated gate groups the
15,081 additional names into 115 batches and asks Lean for each theorem's
transitive axiom dependencies.

Run `python scripts/check_proof_coverage.py --report` for the inventory,
`python scripts/check_proof_coverage.py` for its generated axiom checks,
and `python scripts/check_proofs.py` for the complete build, static-audit,
and generated-audit gate. `--start N` resumes generated batches after a
previous run has visibly passed batches below `N`; generated files alone
are not success receipts. The full corrected gate remains incomplete and
must not be reported as green until it exits successfully.

At the 2026-10-21 checkpoint, the resumed generated run had passed batches
33–42, and batch 32 had passed separately. Batch 43 has only a partial
dependency rebuild recorded (81 of 384 identified leaves); it has no passing
batch receipt. These are partial results, not a repository-wide pass.

Because the theorem inventory has grown, earlier numbered batch receipts
must be reconciled against the current generated contents before reuse.
Before checking a batch, the gate asks Lake to identify the smallest stale
dependencies, then builds each one in a separate invocation. This follows
Lake's content-aware build trace and avoids simultaneous large Lean jobs.
Every non-audit root Lean source has a registered Lake target. The gate uses a
2,048 MiB Lean limit for axiom queries and permits an explicit 4,096 MiB
retry for an individual theorem that exceeds it.

The inventory also scans 9,355 local Lean files, including the copied
`TauCeti` sources, for executable `sorry`, `admit`, and custom `axiom`
markers; none were present at this checkpoint. `#print axioms` checks
public theorem endpoints against the standard foundational axioms
`propext`, `Classical.choice`, and `Quot.sound`. Private lemmas used by
those endpoints are checked transitively. The lexical scan covers private
declarations that are otherwise not named in generated batches.

This gate establishes kernel proof and axiom coverage for the scanned Lean
declarations. It does **not** by itself prove that every Python or C# loop
refines its mathematical model, that every research-paper premise is
discharged, or that every challenge meets the `2^-128` total-failure target.
Those obligations remain tracked in [the ordered audit](ORDERED_AUDIT.md),
[the research-paper audit](RESEARCH_PAPERS.md), and
[the reliability analysis](RELIABILITY.md).
