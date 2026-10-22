"""Export the Lean Lucas witnesses for the native Python/C# fixture checkers.

The exported JSON is untrusted input: each host checker verifies all factors,
modular residues, and gcd conditions before accepting either RSA factor.
"""

import argparse
import json
import re
from pathlib import Path

from _common import ROOT, entrypoint


def certificate() -> dict:
    q_source = (ROOT / "lean/PrattPadding48Q.lean").read_text(encoding="utf-8")
    p_source = (ROOT / "lean/PrattPadding48P.lean").read_text(encoding="utf-8")
    q_rows = [
        {"n": n, "base": int(base), "factors": [factor.strip() for factor in factors.split(",")]}
        for n, base, factors in re.findall(
            r"apply prime_of_lucas_factorization (\d+) (\d+) \[([^]]+)\]", q_source
        )
    ]
    if len(q_rows) != 19:
        raise ValueError("Expected nineteen Q Lucas nodes")
    predecessor = re.search(
        r"private def factors : List Nat := List\.replicate (\d+) (\d+) \+\+\s*\[([^]]+)\]",
        p_source,
    )
    witness = re.search(r"apply prime_of_lucas_factorization\s+(\d+)\s+(\d+)\s+factors", p_source)
    if predecessor is None or witness is None:
        raise ValueError("Missing P Lucas node")
    repetitions, repeated, rest = predecessor.groups()
    p_row = {
        "n": witness.group(1),
        "base": int(witness.group(2)),
        "factors": [repeated] * int(repetitions) + [factor.strip() for factor in rest.split(",")],
    }
    q = max(q_rows, key=lambda row: int(row["n"]))["n"]
    fixture = json.loads((ROOT / "data/rsa-set6-fixtures.json").read_text(encoding="utf-8"))["keys"]["768"]
    if (int(p_row["n"]), int(q)) != (int(fixture["p_hex"], 16), int(fixture["q_hex"], 16)):
        raise ValueError("Lean roots differ from the active RSA fixture")
    return {"roots": {"p": p_row["n"], "q": q},
            "nodes": sorted([*q_rows, p_row], key=lambda row: int(row["n"]))}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check committed JSON without writing")
    args = parser.parse_args()
    output = ROOT / "data/pratt-padding48.json"
    rendered = json.dumps(certificate(), indent=2) + "\n"
    if args.check:
        if output.read_text(encoding="utf-8") != rendered:
            raise ValueError("Padding 48 host certificate has drifted from Lean")
    else:
        output.write_text(rendered, encoding="utf-8")
    print(output.relative_to(ROOT))


if __name__ == "__main__":
    entrypoint(main)
