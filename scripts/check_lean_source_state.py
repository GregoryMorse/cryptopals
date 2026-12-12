"""Reconcile local Lean package sources and scan the complete tracked project.

The evidence is about source identities only. Dependencies are not fetched or
edited and this does not authenticate any external package's compiled objects.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tomllib
from hashlib import sha256
from pathlib import Path

import forecast_tracked_lean as forecast
import repair_mathlib_typetags_rc3 as typetags
from check_mathematics_candidate_integrity import SOURCE_MARKERS, check_source_markers

LEAN = forecast.LEAN
RECEIPT = forecast.BENCH / "tracked-lean-source-state.json"
ALIAS_FILE = "Mathlib/Algebra/Order/Hom/TypeTags.lean"
require = forecast.check


def git(path: Path, *args):
    return subprocess.check_output(
        [
            "git",
            "--no-optional-locks",
            "-c",
            f"core.excludesFile={os.devnull}",
            "-C",
            str(path),
            *args,
        ]
    )


def lines(raw):
    return [p.decode("utf-8") for p in raw.split(b"\0") if p]


def package_state(root, item):
    name = item["name"]
    checkout = (root / name).resolve(strict=True)
    require(
        checkout.parent == root and item["type"] == "git", f"Unexpected package {name}"
    )
    project = Path(
        git(checkout, "rev-parse", "--show-toplevel").decode().strip()
    ).resolve()
    require(project == checkout, f"Missing package repository for {name}")
    commit = git(checkout, "rev-parse", "HEAD").decode().strip()
    require(commit == item["rev"], f"Wrong revision for {name}")
    diff = lines(git(checkout, "diff", "--name-only", "-z", "HEAD", "--"))
    extra = lines(
        git(
            checkout,
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
            "*.lean",
            "*.toml",
            "lake-manifest.json",
        )
    )
    require(not extra, f"Untracked Lean inputs in {name}: {extra[:3]}")
    report = {"revision": commit, "changes": diff}
    if name == "mathlib":
        require(diff == [ALIAS_FILE], "Expected only the pinned rc3 TypeTags edit")
        prior = git(checkout, "show", "HEAD:" + ALIAS_FILE)
        now = (checkout / ALIAS_FILE).read_bytes()
        require(
            sha256(prior).hexdigest() == typetags.ORIGINAL_SHA256
            and sha256(now).hexdigest() == typetags.PATCHED_SHA256
            and prior.count(typetags.ALIAS) == 1
            and now == prior.replace(typetags.ALIAS, b""),
            "Unexpected TypeTags edit",
        )
        report.update(
            originalSha256=typetags.ORIGINAL_SHA256,
            effectiveSha256=typetags.PATCHED_SHA256,
        )
    else:
        require(not diff, f"Changed package sources in {name}: {diff[:3]}")
    return report


def packages():
    manifest = json.loads((LEAN / "lake-manifest.json").read_bytes())
    root = (LEAN / manifest["packagesDir"]).resolve(strict=True)
    require(root.is_relative_to(LEAN), "Packages outside Lean workspace")
    names = [item["name"] for item in manifest["packages"]]
    require(
        len(set(names)) == len(names) and "mathlib" in names, "Malformed package names"
    )
    providers = sorted(p.parents[3].name for p in root.glob("*/.lake/build/lib/lean"))
    require(set(providers) <= set(names), "Unlisted dependency on Lean search path")
    return {item["name"]: package_state(root, item) for item in manifest["packages"]}


def lake_additions(previous, current):
    """Allow only appending new single-file libraries as additional default roots."""
    old, new = (tomllib.loads(data.decode("utf-8")) for data in (previous, current))
    before = old.pop("lean_lib")
    after = new.pop("lean_lib")
    roots = old.pop("defaultTargets")
    targets = new.pop("defaultTargets")
    added = targets[len(roots) :]
    require(
        old == new
        and targets == roots + added
        and after == before + [{"name": name} for name in added]
        and len(added) == len(set(added))
        and not set(added).intersection(row["name"] for row in before)
        and all(name.isidentifier() for name in added),
        "Changed a recorded Lake target or build setting",
    )
    return added


def replay_inputs(pins, receipt):
    raw = receipt.read_bytes().replace(b"\r\n", b"\n")
    recorded = json.loads(raw)
    require(recorded["passed"] and recorded["freshProjectSources"], "Failed replay")
    prior = recorded["sourcePins"]
    require(
        set(prior)
        == {forecast.module_file(m) for m in recorded["serialOrder"]}
        | set(forecast.CONFIG_FILES),
        "Missing replay sources",
    )
    lake = "lean/lakefile.toml"
    for path in prior.keys() - {lake}:
        require(pins[path] == prior[path], f"Stale replay input {path}")
    before = git(LEAN, "cat-file", "blob", prior[lake]["gitBlob"])
    require(
        sha256(before.replace(b"\r\n", b"\n")).hexdigest() == prior[lake]["sha256Lf"],
        "Recorded Lake configuration hash mismatch",
    )
    added = lake_additions(before, (LEAN / "lakefile.toml").read_bytes())
    require(all(f"lean/{name}.lean" in pins for name in added), "Untracked addition")
    return {
        "receiptSha256Lf": sha256(raw).hexdigest(),
        "unchangedProjectModules": len(recorded["serialOrder"]),
        "addedLakeRoots": added,
    }


def snapshot():
    if not __debug__:
        raise RuntimeError("The historical marker checker requires assertions")
    ref = json.loads(forecast.TARGET.read_bytes())
    files, paths = forecast.sources()
    fmt = forecast.git("rev-parse", "--show-object-format").decode().strip()
    pins = forecast.current_pins(paths, files, fmt)
    digest = forecast.fingerprint(pins)
    require(digest == ref["sourceAndGitPinsSha256"], "Reconcile the tracked plan first")
    pkg = packages()
    report = check_source_markers(pins)
    require(
        report["leanFilesScanned"] == len(paths) and not report["violations"],
        "Incomplete source marker scan",
    )
    require(packages() == pkg, "Package state changed while checking")
    return {
        "passed": True,
        "toolchain": ref["toolchain"],
        "sourceAndGitPinsSha256": digest,
        "manifestSha256Lf": pins["lean/lake-manifest.json"]["sha256Lf"],
        "packages": pkg,
        "scopedReplayInputs": {
            name: replay_inputs(pins, forecast.BENCH / name)
            for name in (
                "common-failure47-48-fresh-closure.json",
                "fault66-supported-fresh-closure.json",
            )
        },
        "excludedMarkers": list(SOURCE_MARKERS),
        **report,
        "limits": [
            "Checks Git revisions and local changes, not dependency build provenance.",
            "The marker scan supplements the kernel and exact axiom checks.",
            "The final release freeze and fresh combined build are open.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("record", "verify"))
    args = parser.parse_args()
    state = snapshot()
    if args.mode == "record":
        RECEIPT.write_text(
            json.dumps(state, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    else:
        require(
            state == json.loads(RECEIPT.read_bytes()), "Source-state receipt mismatch"
        )
    print(f"{len(state['packages'])} packages, {state['leanFilesScanned']} Lean files")


if __name__ == "__main__":
    main()
