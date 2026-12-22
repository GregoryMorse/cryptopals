# Handoff status on 2026-12-22

The [live ledger](CURRENT_STATUS.md) records 64 accepted scoped results and nine open work units in eight gates. Challenges 47 and 48 remain open. The repository has no accepted final combined release receipt. This handoff preserves that status.

The reusable `manimext/` tool and `humanizer/` are separate projects. Both directories are ignored here. The 53 formerly tracked studio files were removed from the current Git index and preserved locally. Earlier commits remain unchanged. No separate repositories or tool remotes were created during this handoff. The local `.dotnet/` runtime cache is also ignored.

`VideoPlan/` stays tracked, including the episode scripts, scenes and metadata. The upstream Manim submodule remains at its existing revision. Cryptopals no longer packages the extension or installs its CLI entry points. `scripts/film.py` remains the episode launcher. Fresh environments can install a separate studio checkout with `python scripts/setup.py --manimext ../manimext`, or use an ignored local `./manimext` checkout.

Nineteen existing Lean draft files were saved without mathematical changes or validation. Ten are under `lean/` and nine under `scripts/`. The [draft manifest](benchmarks/handoff-drafts.json) identifies every file by path and SHA-256. These files are outside the accepted proof inventory, and at least one draft was known to be unfinished at the last attempt. F24 must reconcile them before the release inventory is frozen.

The [remaining checklist](REMAINING_GAPS.md) is authoritative for unfinished work. The recent administrative checks found that two cached publication files contained HTML, and the [edition inventory](ERRATA_EVIDENCE.md#local-edition-files) records the remaining provenance limits. The [studio validation](STUDIO_VALIDATION.md) passed 91 Python tests, 29 JavaScript test entries and standalone package checks at its recorded source revision.

The package separation was checked by parsing its configuration, reviewing the setup command's help and running its lint and formatting checks. The local studio files were compared by hash before and after removing Git tracking. No challenge implementations or mathematical proofs were run for this handoff.
