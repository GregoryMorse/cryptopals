# Repository hygiene at 175a76b2

This is a dated check of commit `175a76b2117a423b1ccfdddb73e0eada3f207681` on 2026-12-22. The [machine-readable results](benchmarks/repository-hygiene.json) include the scope, input fingerprints and counts. F25 and F27 remain open. No program, test suite or proof was executed for this report.

## Ruff findings

The F27 request to report outstanding lint and formatting failures separately is covered for this snapshot. Both commands exited with status 1. The configured run flags **221 distinct files**. Of these, 150 have both kinds of findings, five have lint findings alone and 66 need formatting alone.

| Area | Lint inputs | Diagnostics | Files with lint findings | Files to format | Overlap | Distinct affected files |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Python/` | 144 | 33 | 12 | 44 | 12 | 44 |
| `VideoPlan/` | 7 | 0 | 0 | 0 | 0 | 0 |
| `manimext/` | 27 | 0 | 0 | 0 | 0 | 0 |
| Root project metadata | 1 | 0 | 0 | 0 | 0 | 0 |
| `scripts/` | 316 | 2,054 | 133 | 155 | 129 | 159 |
| `tests/` | 60 | 29 | 10 | 17 | 9 | 18 |
| **Configured total** | **555** | **2,116** | **155** | **216** | **150** | **221** |

Ruff checked 553 Python files and two project metadata files. The formatter counted the 553 Python files only, with 337 already formatted. The previous ledger listed 228 files to format. The earlier run lacks a pinned input list here, so the difference of 12 cannot be attributed to specific edits.

Line length (`E501`, 1,866 findings) and import order (`I001`, 161) account for 2,027 diagnostics. The [JSON report](benchmarks/repository-hygiene.json) gives all rule counts. Formatting alone cannot be assumed to resolve lint diagnostics.

### Why the totals change outside Git

The repository tracks 345 Python files under `outputs/`, even though [the ignore rules](../.gitignore) exclude that directory. With Git ignores disabled and the same project exclusions, Ruff examined 900 inputs. It reported 11,168 diagnostics across 500 files, with 561 files to format. The additional 9,052 diagnostics and 345 formatting differences all came from `outputs/`. Neither run included the 12 Python files excluded by the project configuration.

### Reproducing the two scopes

The snapshot contained all 910 tracked Python files, the three tracked TOML files and the root `.gitignore`. There were no tracked notebooks, stubs or Python GUI scripts. An isolated temporary Git repository held only those inputs. Each file matched its Git blob before and after the checks. The temporary copies were removed. The measurements used Ruff 0.16.10 on Windows and LF bytes from Git. In a clean checkout of this commit with the same Ruff version, run the following from the root.

```text
python -m ruff check --no-cache --show-files --respect-gitignore .
python -m ruff check --no-cache --output-format=json --respect-gitignore .
python -m ruff format --no-cache --check --output-format=json --respect-gitignore .
```

For the second scope replace `--respect-gitignore` with `--no-respect-gitignore`. Count unique filenames within each JSON output, then count the union for distinct affected files. The machine report includes SHA-256 digests of the input lists. Each digest covers the sorted repository-relative paths, with each record encoded in UTF-8 as the Git blob ID, a space, the path with forward slashes and one LF.

## Git byte comparison

Before editing the ledgers, I compared the Windows working tree with all **25,293** tracked regular files at the audited commit. Git records 541,842,545 bytes for those files. The Manim submodule is a separate Git link, so its contents are outside the comparison.

| Comparison with the committed blob | Files |
| --- | ---: |
| Identical bytes | 11,218 |
| Match after replacing CRLF with LF | 14,075 |
| Other differences or missing files | 0 |

For each path I computed the Git blob ID of the working bytes, including Git’s length header. Where the raw ID differed, I repeated the calculation after CRLF conversion alone. All 914 inputs to the Ruff snapshot were covered, with 534 exact matches and 380 that needed newline conversion. There were no path collisions under Unicode case folding.

Git status flagged `lean/Fault66SourceTrialBridge.lean`. All 75 line endings were CRLF on disk and LF in the committed blob. The normalized bytes matched and the diff ignoring carriage returns was empty. The file was left untouched.

The nine untracked `scripts/CheckHost*.lean` drafts from the paused round were outside the committed snapshot. This check also excluded all other untracked files. The Git comparison describes the existing workspace before the documentation update. F25 still needs a fresh checkout of the eventual release revision.
