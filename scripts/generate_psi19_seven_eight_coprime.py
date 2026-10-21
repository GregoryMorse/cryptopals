"""Propose and Lean-check a Bézout identity for Ψ₁₉ and Ψ₇·Ψ₈.

The Python Euclidean calculation is untrusted. Generated Lean modules check
every coefficient, while a separate source product check links Ψ₇·Ψ₈ to
the previously verified division-polynomial arrays.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import generate_psi11_bezout as psi11  # noqa: E402
from generate_psi7_bezout import add, bezout, lean_list, mul  # noqa: E402
from generate_psi13_classical_source import array  # noqa: E402

FIELD = 233970423115425145524320034830162017933
BOUND = 234
CHUNK = 3
GROUP = 8
HIGH_START = 48
HIGH_GROUP = 4
PREFIX = "SchoofPsi19SevenEight"


def endpoints(stage_count: int) -> list[int]:
    starts = list(range(0, min(stage_count, HIGH_START), GROUP))
    starts += list(range(HIGH_START, stage_count, HIGH_GROUP))
    return [
        min(start + (GROUP if start < HIGH_START else HIGH_GROUP), stage_count) - 1
        for start in starts
    ]


def begins_group(stage: int) -> bool:
    return (
        stage == 0
        or (stage < HIGH_START and stage % GROUP == 0)
        or (stage >= HIGH_START and (stage - HIGH_START) % HIGH_GROUP == 0)
    )


def replace_names(content: str) -> str:
    return (
        content.replace("SchoofPsi11PublishedData", f"{PREFIX}Data")
        .replace("SchoofPsi11Published", f"{PREFIX}Coprime")
        .replace("SchoofPsi11CoeffStage", f"{PREFIX}CoeffStage")
        .replace("integerDerivative field coefficients", "lowerProduct")
        .replace("integerDerivative, castCoefficients", "castCoefficients")
        .replace("Ψ11", "Ψ19")
    )


def sources() -> list[tuple[str, str]]:
    psi19 = list(array("SchoofPsi19ClassicalData.lean", "psi19"))
    psi7 = list(array("SchoofPsi7PublishedData.lean", "coefficients"))
    psi8 = list(array("SchoofPsi13ClassicalData.lean", "psi8"))
    lower = mul(psi7, psi8)
    common, left, right = bezout(psi19, lower)
    assert common == [1]
    assert add(mul(left, psi19), mul(right, lower)) == [1]
    assert (len(psi19), len(lower), len(left), len(right)) == (181, 55, 54, 180)

    data = replace_names(psi11.lean_module(psi19, left, right))
    data = data.replace("< 119", "< 234")
    data, length_replacements = re.subn(
        r"bezoutLeft\.length = 59 ∧ coefficients\.length = 61 ∧\n"
        r"\s+bezoutRight\.length = 60 ∧\n"
        r"\s+\(lowerProduct\)\.length = 60",
        "bezoutLeft.length = 54 ∧ coefficients.length = 181 ∧\n"
        "      bezoutRight.length = 180 ∧\n"
        "      lowerProduct.length = 55",
        data,
    )
    if length_replacements != 1:
        # The original expression may be unparenthesized after replacement.
        data, length_replacements = re.subn(
            r"bezoutLeft\.length = 59 ∧ coefficients\.length = 61 ∧\n"
            r"\s+bezoutRight\.length = 60 ∧\n"
            r"\s+lowerProduct\.length = 60",
            "bezoutLeft.length = 54 ∧ coefficients.length = 181 ∧\n"
            "      bezoutRight.length = 180 ∧\n"
            "      lowerProduct.length = 55",
            data,
        )
    assert length_replacements == 1
    data = data.replace(
        "import SchoofIntegerCertificate\n",
        "import SchoofIntegerCertificate\nimport SchoofPsi19ClassicalFinal\n",
    )
    data = data.replace(
        "def bezoutLeft : List ℤ :=",
        f"def lowerProduct : List ℤ :=\n  {lean_list(lower)}\n\n"
        "def bezoutLeft : List ℤ :=",
    )
    data = data.replace(
        f"end Cryptopals.{PREFIX}Data",
        f"""
theorem coefficients_eq_classical :
    coefficients = Cryptopals.SchoofPsi19ClassicalData.psi19 := by
  decide

end Cryptopals.{PREFIX}Data""",
    )
    generated: list[tuple[str, str]] = [(f"{PREFIX}Data", data)]

    product_left = "Cryptopals.SchoofPsi7PublishedData.coefficients"
    product_right = "Cryptopals.SchoofPsi13ClassicalData.psi8"
    product_chunks = []
    for start in range(0, len(lower), 8):
        name = f"{PREFIX}ProductChunk{start // 8}"
        previous = product_chunks[-1] if product_chunks else f"{PREFIX}Data"
        theorems = "\n\n".join(
            f"theorem coeff_{n} : (denote lowerProduct).coeff {n} =\n"
            f"    (denote {product_left} * denote {product_right}).coeff {n} := by\n"
            "  simp [denote, Polynomial.coeff_mul,\n"
            "    Cryptopals.SchoofIntBridge.castCoefficients,\n"
            "    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,\n"
            f"    lowerProduct, {product_left}, {product_right}] <;> decide"
            for n in range(start, min(start + 8, len(lower)))
        )
        product_chunk = f"""import {previous}

/-! Kernel-checked Ψ₇·Ψ₈ coefficient cells {start}–{min(start + 8, len(lower)) - 1}. -/
namespace Cryptopals.{name}

open Cryptopals.{PREFIX}Data
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

{theorems}

end Cryptopals.{name}
"""
        generated.append((name, product_chunk))
        product_chunks.append(name)
    cases = "\n".join(
        f"    · exact Cryptopals.{product_chunks[n // 8]}.coeff_{n}"
        for n in range(len(lower))
    )
    product = f"""import {product_chunks[-1]}

/-! Link the proposed product to the checked classical source arrays. -/
namespace Cryptopals.{PREFIX}Product

open Cryptopals.{PREFIX}Data
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : denote lowerProduct =
    denote {product_left} * denote {product_right} := by
  apply Polynomial.ext
  intro n
  by_cases within : n < {len(lower)}
  · interval_cases n
{cases}
  · have outBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field lowerProduct) (by decide)
    have leftBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field {product_left}) (by decide)
    have rightBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field {product_right}) (by decide)
    simp only [castCoefficients_length] at outBound leftBound rightBound
    have lengths : lowerProduct.length = {len(lower)} ∧
        {product_left}.length = {len(psi7)} ∧
        {product_right}.length = {len(psi8)} := by decide
    rcases lengths with ⟨ho, hl, hr⟩
    rw [ho] at outBound
    rw [hl] at leftBound
    rw [hr] at rightBound
    change (denote lowerProduct).natDegree < {len(lower)} at outBound
    change (denote {product_left}).natDegree < {len(psi7)} at leftBound
    change (denote {product_right}).natDegree < {len(psi8)} at rightBound
    have productBound := Polynomial.natDegree_mul_le
      (p := denote {product_left}) (q := denote {product_right})
    have outZero : (denote lowerProduct).coeff n = 0 := by
      apply Polynomial.coeff_eq_zero_of_natDegree_lt
      omega
    have productZero :
        (denote {product_left} * denote {product_right}).coeff n = 0 := by
      apply Polynomial.coeff_eq_zero_of_natDegree_lt
      omega
    rw [outZero, productZero]

end Cryptopals.{PREFIX}Product
"""
    generated.append((f"{PREFIX}Product", product))

    for start in range(0, BOUND, CHUNK):
        stage = start // CHUNK
        source = replace_names(
            psi11.coefficient_stage(start, min(start + CHUNK, BOUND))
        )
        if not begins_group(stage):
            source = source.replace(
                f"import {PREFIX}Data\n", f"import {PREFIX}CoeffStage{stage - 1}\n", 1
            )
        generated.append((f"{PREFIX}CoeffStage{stage}", source))

    final = replace_names(psi11.final_module())
    imports_end = final.index("/-! Assemble")
    stage_count = (BOUND + CHUNK - 1) // CHUNK
    imports = "".join(f"import {PREFIX}CoeffStage{n}\n" for n in endpoints(stage_count))
    final = imports + "\n" + final[imports_end:]
    final = final.replace("119", str(BOUND))
    first_case = final.index("  · interval_cases n\n") + len("  · interval_cases n\n")
    last_case = final.index("  · have outside", first_case)
    cases = "".join(
        f"    · simpa [Polynomial.coeff_one] using "
        f"Cryptopals.{PREFIX}CoeffStage{i // CHUNK}.coeff_{i}\n"
        for i in range(BOUND)
    )
    final = final[:first_case] + cases + final[last_case:]
    first_theorem = final.index("theorem coefficients_squarefree")
    final = (
        final[:first_theorem]
        + f"""theorem coefficients_coprime_lowerProduct :
    IsCoprime
      (fromCoefficients (castCoefficients field coefficients))
      (fromCoefficients (castCoefficients field lowerProduct)) := by
  have h := polynomial_bezout
  unfold bezoutSum at h
  exact ⟨fromCoefficients (castCoefficients field bezoutLeft),
    fromCoefficients (castCoefficients field bezoutRight), h⟩

end Cryptopals.{PREFIX}Coprime
"""
    )
    generated.append((f"{PREFIX}Coprime", final))
    return generated


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    parser.add_argument("--build-bounded", action="store_true")
    args = parser.parse_args()
    generated = sources()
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
        if name.startswith(f"{PREFIX}ProductChunk"):
            memory = 3072
        elif name.startswith(f"{PREFIX}CoeffStage"):
            stage = int(name.removeprefix(f"{PREFIX}CoeffStage"))
            memory = (
                6144
                if stage >= 70
                else 4096
                if stage >= 50
                else 3072
                if stage >= 32
                else None
            )
        else:
            memory = None
        if memory is not None:
            cap = f'moreLeanArgs = ["-M", "{memory}"]\n'
            section = lake_content.split(block, 1)[1].split("[[lean_lib]]", 1)[0]
            if cap not in section:
                if args.check_lean:
                    raise SystemExit(f"Missing {memory} MiB cap for {name}")
                lake_content = lake_content.replace(block, block + cap)
    if not args.check_lean and lakefile.read_text(encoding="utf-8") != lake_content:
        lakefile.write_text(lake_content, encoding="utf-8")
    print(f"Generated {len(generated)} Psi-19 seven-eight coprime modules")
    if args.build_bounded:
        toolchain = (
            (ROOT / "lean" / "lean-toolchain").read_text(encoding="utf-8").strip()
        )
        elan_home = Path(os.environ.get("ELAN_HOME", Path.home() / ".elan"))
        installed = (
            elan_home
            / "toolchains"
            / toolchain.replace("/", "--").replace(":", "---")
            / "bin"
            / ("lake.exe" if os.name == "nt" else "lake")
        )
        lake = str(installed) if installed.is_file() else "lake"
        stage_count = (BOUND + CHUNK - 1) // CHUNK
        targets = (
            [f"{PREFIX}Product"]
            + [f"{PREFIX}CoeffStage{stage}" for stage in endpoints(stage_count)]
            + [f"{PREFIX}Coprime", "SchoofPsi19SevenEightRoot"]
        )
        for target in targets:
            print(f"Building {target}", flush=True)
            subprocess.run(
                [
                    lake,
                    "--log-level=error",
                    "--quiet",
                    "--fail-fast",
                    "build",
                    target,
                ],
                cwd=ROOT / "lean",
                check=True,
            )


if __name__ == "__main__":
    main()
