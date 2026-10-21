# Lean proof coverage

The Lean toolchain is pinned to `v4.35.0-rc3`. The inventory on 2026-10-21
found **29,316 public theorem declarations** in root `lean/*.lean` modules.
The existing `Audit*.lean` files list 14,280 of those names; 15,036 names
are absent from those *audit listings*, not absent from the Lean sources.
There are 189 repeated static listings. The generated gate groups the
15,036 additional names into 114 batches and asks Lean for each theorem's
transitive axiom dependencies.

Run `python scripts/check_proof_coverage.py --report` for the inventory,
`python scripts/check_proof_coverage.py` for its generated axiom checks,
and `python scripts/check_proofs.py` for the complete build, static-audit,
and generated-audit gate. `--start N` resumes generated batches after a
previous run has visibly passed batches below `N`; generated files alone
are not success receipts. The full corrected gate is still running and
must not be reported as green until it exits successfully.

Before checking a batch, the gate rebuilds a missing or stale local module
through Lake. Freshness includes local imported modules, so a change in a
dependency cannot silently leave an older compiled proof in the audit.
Conservative timestamp checks can cause redundant Lake validations; Lake's
build trace decides which objects actually need recompilation. The runner
builds stale local imports in dependency order and submits one root module
per Lake invocation to avoid simultaneous large Lean proof builds. Every
non-audit root Lean source has a registered Lake target. The gate uses a
2,048 MiB Lean limit for axiom queries and permits an explicit 4,096 MiB
retry for an individual theorem that exceeds it.

The inventory also scans 8,961 local Lean files, including the copied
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
