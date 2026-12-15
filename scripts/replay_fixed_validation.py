"""Report the fixed 47/48 experiment from pinned evidence without resampling.

The default checks the committed observations, design, sources, exact
integer inequalities and proof records. --lean also recompiles both
statistical proofs. Neither mode executes the host exercises.
"""

import argparse
import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import check_live_closure_ledger as ledger


def evidence():
    data = json.loads(ledger.LEDGER.read_bytes())
    ledger.check_statistical_acceptance(data)
    trial = ledger.check_joint_validation(data)
    return data["statisticalAcceptance47and48"], trial


def replay(trial):
    import replay_clean_lean as clean

    exe = clean.build.toolchain_path(trial["toolchain"], None)
    ledger.require(clean.sha(exe) == trial["compilerSha256"], "Lean compiler changed")
    checked = 0
    clean.BASE.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="validation-", dir=clean.BASE) as tmp:
        work = Path(tmp)
        env = clean.replay.isolated_env(work)
        for name in ("CheckFiniteValidation", "CheckAllClear"):
            path = f"scripts/{name}.lean"
            proof = trial["proofs"][path]
            raw = clean.build.normalize_lf((ledger.ROOT / path).read_bytes())
            ledger.require(sha256(raw).hexdigest() == proof["sha256Lf"], path)
            (work / f"{name}.lean").write_bytes(raw)
            out, runs = clean.replay.compile_one(
                exe, work, env, name, [2048], source_root=work
            )
            ledger.require(not runs[-1]["warnings"], f"Warnings in {name}")
            expected = proof["axiomDependencies"]
            actual = clean.replay.exact_queries(out, list(expected))
            ledger.require(actual == expected, f"Axiom lists changed for {name}")
            checked += len(actual)
    return checked


def report(decision, trial):
    print("Fixed Python keys and messages, fresh padding. No new trials.")
    print("95% simultaneous lower confidence limits on success")
    print("Challenge    Observed    Primary    Secondary (post hoc)")
    for i, ch in enumerate(("47", "48")):
        total = trial["trials"][i]
        successes = total - trial["observedFailures"][i]
        primary = decision["lowerSuccessMillionths"][ch]
        secondary = trial["jointLowerSuccessMillionths"][ch]
        observed = f"{successes}/{total}"
        print(
            f"{ch:>9} {observed:>11} {primary / 10000:>10.4f}%"
            f" {secondary / 10000:>11.4f}%"
        )
    print(
        "The 19/20 benchmark uses both clean samples. "
        "It gives no guarantee for the next 20 runs."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean", action="store_true", help="recompile the two proofs")
    args = parser.parse_args()
    decision, trial = evidence()
    if args.lean:
        count = replay(trial)
        ledger.require(evidence() == (decision, trial), "Input drift during replay")
        print(f"Verified {count} Lean declarations and their exact axiom lists.")
    report(decision, trial)


if __name__ == "__main__":
    main()
