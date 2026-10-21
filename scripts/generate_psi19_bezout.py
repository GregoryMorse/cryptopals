"""Generate Lean-checked Bézout certificates for classical Psi-19.

The Euclidean computation only proposes data. Lean checks every coefficient
of the identity and uses it to derive squarefreeness.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import generate_psi11_bezout as psi11  # noqa: E402
from generate_psi7_bezout import add, bezout, mul  # noqa: E402

from Python.Set8.division_polynomials import division_polynomial  # noqa: E402

FIELD = 233970423115425145524320034830162017933
COEFFICIENT_BOUND = 359
CHUNK_SIZE = 3
GROUP_SIZE = 8
HIGH_GROUP_START = 64
HIGH_GROUP_SIZE = 4
PREFIX = "SchoofPsi19"


def group_endpoints(stage_count: int) -> list[int]:
    starts = list(range(0, min(stage_count, HIGH_GROUP_START), GROUP_SIZE))
    starts += list(range(HIGH_GROUP_START, stage_count, HIGH_GROUP_SIZE))
    return [
        min(
            start + (GROUP_SIZE if start < HIGH_GROUP_START else HIGH_GROUP_SIZE),
            stage_count,
        )
        - 1
        for start in starts
    ]


def group_start(stage: int) -> bool:
    return (
        stage == 0
        or (stage < HIGH_GROUP_START and stage % GROUP_SIZE == 0)
        or (
            stage >= HIGH_GROUP_START
            and (stage - HIGH_GROUP_START) % HIGH_GROUP_SIZE == 0
        )
    )


def replace_names(content: str) -> str:
    return (
        content.replace("SchoofPsi11PublishedData", f"{PREFIX}BezoutData")
        .replace("SchoofPsi11Published", f"{PREFIX}Bezout")
        .replace("SchoofPsi11CoeffStage", f"{PREFIX}CoeffStage")
        .replace("Ψ11", "Ψ19")
    )


def generated_sources() -> list[tuple[str, str]]:
    coefficients = list(division_polynomial(19, -95051, 11279326, FIELD))
    derivative = [(index * value) % FIELD for index, value in enumerate(coefficients)][
        1:
    ]
    common, left, right = bezout(coefficients, derivative)
    assert common == [1]
    assert add(mul(left, coefficients), mul(right, derivative)) == [1]
    assert (len(coefficients), len(derivative), len(left), len(right)) == (
        181,
        180,
        179,
        180,
    )

    data = replace_names(psi11.lean_module(coefficients, left, right))
    data = data.replace("< 119", "< 359")
    data, count = re.subn(
        r"bezoutLeft\.length = 59 ∧ coefficients\.length = 61 ∧\n"
        r"\s+bezoutRight\.length = 60 ∧\n"
        r"\s+\(integerDerivative field coefficients\)\.length = 60",
        "bezoutLeft.length = 179 ∧ coefficients.length = 181 ∧\n"
        "      bezoutRight.length = 180 ∧\n"
        "      (integerDerivative field coefficients).length = 180",
        data,
    )
    assert count == 1
    data = data.replace(
        "import SchoofIntegerCertificate\n",
        "import SchoofIntegerCertificate\nimport SchoofPsi19ClassicalData\n",
    )
    data = data.replace(
        f"end Cryptopals.{PREFIX}BezoutData",
        f"""
theorem coefficients_eq_classical :
    coefficients = Cryptopals.SchoofPsi19ClassicalData.psi19 := by
  decide

end Cryptopals.{PREFIX}BezoutData""",
    )
    generated: list[tuple[str, str]] = [(f"{PREFIX}BezoutData", data)]

    for start in range(0, COEFFICIENT_BOUND, CHUNK_SIZE):
        source = replace_names(
            psi11.coefficient_stage(start, min(start + CHUNK_SIZE, COEFFICIENT_BOUND))
        )
        stage = start // CHUNK_SIZE
        if stage == 119:
            source = source.replace(
                "set_option maxRecDepth 8192\n",
                "set_option maxRecDepth 8192\nset_option maxHeartbeats 0\n",
            )
        if not group_start(stage):
            source = source.replace(
                f"import {PREFIX}BezoutData\n",
                f"import {PREFIX}CoeffStage{stage - 1}\n",
                1,
            )
        generated.append((f"{PREFIX}CoeffStage{stage}", source))

    final = replace_names(psi11.final_module())
    imports_end = final.index("/-! Assemble")
    stage_count = (COEFFICIENT_BOUND + CHUNK_SIZE - 1) // CHUNK_SIZE
    imports = "".join(
        f"import {PREFIX}CoeffStage{stage}\n" for stage in group_endpoints(stage_count)
    )
    final = imports + "\n" + final[imports_end:]
    final = final.replace("119", "359")
    final = final.replace(
        f"import {PREFIX}CoeffStage359\n",
        f"import {PREFIX}CoeffStage119\n",
    )
    final = final.replace(
        f"namespace Cryptopals.{PREFIX}Bezout\n",
        f"namespace Cryptopals.{PREFIX}Bezout\n\n"
        "set_option maxRecDepth 8192\nset_option maxHeartbeats 0\n",
        1,
    )
    first_case = final.index("  · interval_cases n\n") + len("  · interval_cases n\n")
    last_case = final.index("  · have outside", first_case)
    cases = "".join(
        f"    · simpa [Polynomial.coeff_one] using "
        f"Cryptopals.{PREFIX}CoeffStage{index // CHUNK_SIZE}.coeff_{index}\n"
        for index in range(COEFFICIENT_BOUND)
    )
    final = final[:first_case] + cases + final[last_case:]
    generated.append((f"{PREFIX}Bezout", final))
    return generated


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    generated = generated_sources()
    lakefile = ROOT / "lean" / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    for name, content in generated:
        path = ROOT / "lean" / f"{name}.lean"
        if args.check_lean:
            if path.read_text(encoding="utf-8") != content:
                raise SystemExit(f"Generated Lean source differs: {path}")
        elif not path.exists() or path.read_text(encoding="utf-8") != content:
            path.write_text(content, encoding="utf-8")
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in lake_content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {name}")
            lake_content += "\n" + block
        if name.startswith(f"{PREFIX}CoeffStage"):
            stage = int(name.removeprefix(f"{PREFIX}CoeffStage"))
            section = lake_content.split(block, 1)[1].split("[[lean_lib]]", 1)[0]
            if "extraDepTargets = [" in section:
                if args.check_lean:
                    raise SystemExit(f"Unexpected target dependency for {name}")
                lake_content = lake_content.replace(
                    block + section,
                    block
                    + "".join(
                        line
                        for line in section.splitlines(True)
                        if not line.startswith("extraDepTargets = ")
                    ),
                    1,
                )
            if stage >= 31:
                memory = 6144 if stage >= 89 else 4096 if stage >= 51 else 3072
                cap = f'moreLeanArgs = ["-M", "{memory}"]\n'
                section = lake_content.split(block, 1)[1].split("[[lean_lib]]", 1)[0]
                if cap not in section:
                    if args.check_lean:
                        raise SystemExit(f"Missing Lean memory cap for {name}")
                    replacement, found = re.subn(
                        r'^moreLeanArgs = \["-M", "\d+"\]\n',
                        cap,
                        section,
                        count=1,
                        flags=re.MULTILINE,
                    )
                    if found:
                        lake_content = lake_content.replace(
                            block + section, block + replacement, 1
                        )
                    else:
                        lake_content = lake_content.replace(block, block + cap)
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print(f"Generated {len(generated)} Psi-19 Bezout modules")


if __name__ == "__main__":
    main()
