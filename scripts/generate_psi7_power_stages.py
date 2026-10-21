"""Generate small, kernel-checkable steps for a Schoof Frobenius power.

The Python arithmetic proposes coefficients only. Lean checks every modular
product against the source-shaped integer-array reducer; no Python result is
accepted as a proof.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial  # noqa: E402
from Python.Set8.schoof import _PolynomialQuotient  # noqa: E402

FIELD = 233970423115425145524320034830162017933
A, B = -95051, 11279326


def lean_list(values: tuple[int, ...]) -> str:
    return "[" + ", ".join(str(value) for value in values) + "]"


def generate_ladder(
    kind: str, base: tuple[int, ...], exponent: int, check: bool,
    ell: int, chunk_size: int,
) -> list[tuple[str, int, int]]:
    modulus = division_polynomial(ell, A, B, FIELD)
    quotient = _PolynomialQuotient(FIELD, modulus)
    prefix = f"SchoofPsi{ell}"
    compute = (f"Cryptopals.{prefix}PowerCompute" if ell == 7
               else f"Cryptopals.{prefix}FastProof")
    exponent_bits = bin(exponent)[3:]  # Skip leading one: start at base.
    instructions: list[str] = []
    for bit in exponent_bits:
        instructions.append("square")
        if bit == "1":
            instructions.append("multiply")

    current = quotient.reduce(base)
    files: list[tuple[str, int, int]] = []
    seen_exponent = 1
    base_array = lean_list(current)
    for chunk_index in range(0, len(instructions), chunk_size):
        chunk = instructions[chunk_index : chunk_index + chunk_size]
        base_binder = "baseMeaning" if "multiply" in chunk else "_baseMeaning"
        module = f"{prefix}{kind}Stage{chunk_index // chunk_size}"
        namespace = f"Cryptopals.{module}"
        chunk_start_exponent = seen_exponent
        transitions: list[tuple[int, str, int, int]] = []
        previous_module = (
            f"{prefix}{kind}Stage{chunk_index // chunk_size - 1}"
            if chunk_index else None
        )
        lines = [
            f"import {previous_module or prefix + 'PowerCompute'}" if ell == 7
            else f"import {prefix}FastProof",
            "",
            f"/-! Kernel-checked {kind} ladder products {chunk_index + 1}"
            f"–{chunk_index + len(chunk)}. "
            "Generated from the manual quotient route. -/",
            f"namespace {namespace}",
            f"set_option maxRecDepth {32768 if ell >= 17 else 8192}",
            "set_option maxHeartbeats 0",
            "private def mulMod (left right : List Int) : List Int :=",
            f"  {compute}.mulMod left right",
            f"def value0 : List Int := {lean_list(current)}",
            "",
        ]
        if previous_module and ell == 7:
            lines.extend(
                [
                    f"theorem boundary : value0 = Cryptopals.{previous_module}"
                    f".value{chunk_size} := by",
                    "  decide",
                    "",
                ]
            )
        for local_number, instruction in enumerate(chunk, 1):
            operand = current if instruction == "square" else base
            following = quotient.mul(current, operand)
            previous_exponent = seen_exponent
            seen_exponent = (
                2 * seen_exponent if instruction == "square" else seen_exponent + 1
            )
            transitions.append(
                (local_number, instruction, previous_exponent, seen_exponent)
            )
            operand_name = (
                f"value{local_number - 1}"
                if instruction == "square"
                else lean_list(quotient.reduce(base))
            )
            lines.extend(
                [
                    f"def value{local_number} : List Int := {lean_list(following)}",
                    f"theorem step{chunk_index + local_number} : "
                    f"mulMod value{local_number - 1} {operand_name} "
                    f"= value{local_number} := by",
                    "  decide +kernel",
                    "",
                ]
            )
            current = following
        lines.extend(
            [
                "theorem ladder",
                "    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)",
                "    (mulMeaning : ∀ left right,",
                f"      denote ({compute}.mulMod left right) =",
                "        denote left * denote right)",
                f"    ({base_binder} : denote {base_array} = base)",
                f"    (start : denote value0 = base ^ {chunk_start_exponent}) :",
                f"    denote value{len(chunk)} = base ^ {seen_exponent} := by",
                "  have h0 := start",
            ]
        )
        for local_number, instruction, before, after in transitions:
            previous = f"value{local_number - 1}"
            operand = previous if instruction == "square" else base_array
            lines.extend(
                [
                    f"  have h{local_number} : "
                    f"denote value{local_number} = base ^ {after} := by",
                    "    calc",
                    f"      denote value{local_number} = denote "
                    f"({compute}.mulMod "
                    f"{previous} {operand}) :=",
                    f"        (congrArg denote step{chunk_index + local_number}).symm",
                    f"      _ = denote {previous} * denote {operand} := "
                    f"mulMeaning {previous} {operand}",
                ]
            )
            if instruction == "square":
                lines.extend(
                    [
                        f"      _ = base ^ {before} * base ^ {before} := by "
                        f"rw [h{local_number - 1}]",
                        f"      _ = base ^ {after} := by",
                        "        calc",
                        f"          _ = base ^ ({before} + {before}) := "
                        f"(pow_add base {before} {before}).symm",
                        f"          _ = base ^ {after} := by rfl",
                    ]
                )
            else:
                lines.extend(
                    [
                        f"      _ = base ^ {before} * base := by "
                        f"rw [h{local_number - 1}, baseMeaning]",
                        f"      _ = base ^ {after} := by",
                        "        calc",
                        f"          _ = base ^ ({before} + 1) := "
                        f"(pow_succ base {before}).symm",
                        f"          _ = base ^ {after} := by rfl",
                    ]
                )
        lines.extend([f"  exact h{len(chunk)}", ""])
        lines.extend(
            [
                f"end {namespace}",
                "",
            ]
        )
        output = ROOT / "lean" / f"{module}.lean"
        content = "\n".join(lines)
        if check:
            if output.read_text(encoding="utf-8") != content:
                raise SystemExit(f"Generated Lean source differs: {output}")
        else:
            if not output.exists() or output.read_text(encoding="utf-8") != content:
                output.write_text(content, encoding="utf-8")
        files.append((module, len(chunk), seen_exponent))
    if seen_exponent != exponent:
        raise AssertionError((kind, seen_exponent, exponent))
    print(f"{kind}: {len(instructions)} proposed product checks "
          f"in {len(files)} modules")
    return files


def aggregate_ladder(
    kind: str, files: list[tuple[str, int, int]], base_array: tuple[int, ...],
    ell: int,
) -> list[str]:
    compute = (f"Cryptopals.SchoofPsi{ell}PowerCompute" if ell == 7
               else f"Cryptopals.SchoofPsi{ell}FastProof")
    first = files[0][0]
    last, final_steps, final_exponent = files[-1]
    lines = [
        f"theorem {kind.lower()}_ladder",
        "    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)",
        "    (mulMeaning : ∀ left right,",
        f"      denote ({compute}.mulMod left right) =",
        "        denote left * denote right)",
        f"    (baseMeaning : denote {lean_list(base_array)} = base) :",
        f"    denote Cryptopals.{last}.value{final_steps} =",
        f"      base ^ {final_exponent} := by",
        f"  have h0 : denote Cryptopals.{first}.value0 = base ^ 1 := by",
        f"    simpa only [Cryptopals.{first}.value0, pow_one] using baseMeaning",
    ]
    for index in range(1, len(files)):
        previous, previous_steps, previous_exponent = files[index - 1]
        current = files[index][0]
        boundary = (
            [f"  have boundary{index} : "
             f"Cryptopals.{current}.value0 = "
             f"Cryptopals.{previous}.value{previous_steps} := by decide"]
            if ell != 7 else []
        )
        lines.extend(
            boundary + [
                f"  have h{index} : denote Cryptopals.{current}.value0 = "
                f"base ^ {previous_exponent} := by",
                "    rw [" + (f"boundary{index}" if ell != 7 else
                              f"Cryptopals.{current}.boundary") + "]",
                f"    exact Cryptopals.{previous}.ladder "
                f"denote base mulMeaning baseMeaning h{index - 1}",
            ]
        )
    lines.extend(
        [
            f"  exact Cryptopals.{last}.ladder "
            f"denote base mulMeaning baseMeaning h{len(files) - 1}",
            "",
        ]
    )
    return lines


def aggregate_block(
    files: list[tuple[str, int, int]], base_array: tuple[int, ...],
    start_exponent: int, prefix: str,
) -> list[str]:
    first = files[0][0]
    last, final_steps, final_exponent = files[-1]
    compute = f"Cryptopals.{prefix}FastProof"
    lines = [
        "theorem ladder",
        "    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)",
        "    (mulMeaning : ∀ left right,",
        f"      denote ({compute}.mulMod left right) =",
        "        denote left * denote right)",
        f"    (baseMeaning : denote {lean_list(base_array)} = base)",
        f"    (start : denote Cryptopals.{first}.value0 = base ^ {start_exponent}) :",
        f"    denote Cryptopals.{last}.value{final_steps} =",
        f"      base ^ {final_exponent} := by",
        "  have h0 := start",
    ]
    for index in range(1, len(files)):
        previous, previous_steps, previous_exponent = files[index - 1]
        current = files[index][0]
        lines.extend([
            f"  have boundary{index} : Cryptopals.{current}.value0 = "
            f"Cryptopals.{previous}.value{previous_steps} := by decide",
            f"  have h{index} : denote Cryptopals.{current}.value0 = "
            f"base ^ {previous_exponent} := by",
            f"    rw [boundary{index}]",
            f"    exact Cryptopals.{previous}.ladder "
            f"denote base mulMeaning baseMeaning h{index - 1}",
        ])
    lines.extend([
        f"  exact Cryptopals.{last}.ladder "
        f"denote base mulMeaning baseMeaning h{len(files) - 1}",
        "",
    ])
    return lines


def aggregate_blocks(
    kind: str,
    blocks: list[tuple[str, str, str, int, int]],
    base_array: tuple[int, ...],
    prefix: str,
) -> list[str]:
    last_module, _, last_stage, last_steps, last_exponent = blocks[-1]
    compute = f"Cryptopals.{prefix}FastProof"
    lines = [
        f"theorem {kind.lower()}_ladder",
        "    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)",
        "    (mulMeaning : ∀ left right,",
        f"      denote ({compute}.mulMod left right) =",
        "        denote left * denote right)",
        f"    (baseMeaning : denote {lean_list(base_array)} = base) :",
        f"    denote Cryptopals.{last_stage}.value{last_steps} =",
        f"      base ^ {last_exponent} := by",
        f"  have h0 : denote Cryptopals.{blocks[0][1]}.value0 = base ^ 1 := by",
        f"    simpa only [Cryptopals.{blocks[0][1]}.value0, pow_one] using baseMeaning",
    ]
    for index in range(1, len(blocks)):
        (previous_module, _, previous_stage,
         previous_steps, previous_exp) = blocks[index - 1]
        current_first = blocks[index][1]
        lines.extend([
            f"  have boundary{index} : Cryptopals.{current_first}.value0 = "
            f"Cryptopals.{previous_stage}.value{previous_steps} := by decide",
            f"  have h{index} : denote Cryptopals.{current_first}.value0 = "
            f"base ^ {previous_exp} := by",
            f"    rw [boundary{index}]",
            f"    exact Cryptopals.{previous_module}.ladder "
            f"denote base mulMeaning baseMeaning h{index - 1}",
        ])
    lines.extend([
        f"  exact Cryptopals.{last_module}.ladder "
        f"denote base mulMeaning baseMeaning h{len(blocks) - 1}",
        "",
    ])
    return lines


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    parser.add_argument("--ell", type=int, choices=(7, 11, 13, 17, 19), default=7)
    parser.add_argument("--chunk-size", type=int)
    args = parser.parse_args()
    chunk_size = (
        (8 if args.ell == 7 else 1)
        if args.chunk_size is None else args.chunk_size
    )
    if chunk_size < 1:
        parser.error("--chunk-size must be positive")
    prefix = f"SchoofPsi{args.ell}"
    quotient = _PolynomialQuotient(
        FIELD, division_polynomial(args.ell, A, B, FIELD)
    )
    cubic = (B, A, 0, 1)
    x_to_p = quotient.power((0, 1), FIELD)
    y_ratio = quotient.power(cubic, (FIELD - 1) // 2)
    specs = [
        ("X", (0, 1), FIELD),
        ("YRatio", cubic, (FIELD - 1) // 2),
        ("XSquare", x_to_p, FIELD),
        ("YConjugate", y_ratio, FIELD),
    ]
    ladders = [
        (kind, generate_ladder(kind, base, exponent, args.check_lean,
                               args.ell, chunk_size),
         quotient.reduce(base))
        for kind, base, exponent in specs
    ]
    block_specs = [
        (kind, [
            (f"{prefix}{kind}Block{index // 16}", files[index:index + 16],
             1 if index == 0 else files[index - 1][2])
            for index in range(0, len(files), 16)
        ])
        for kind, files, _ in ladders
    ] if args.ell != 7 else []
    if args.ell != 7:
        lakefile = ROOT / "lean" / "lakefile.toml"
        lake_content = lakefile.read_text(encoding="utf-8")
        if not args.check_lean:
            generated_name = re.compile(
                rf"{prefix}(?:X|YRatio|XSquare|YConjugate)Stage\d+\.lean"
            )
            lean_dir = lakefile.resolve().parent
            expected = {f"{name}.lean" for _, files, _ in ladders
                        for name, _, _ in files}
            for old in lean_dir.glob(f"{prefix}*Stage*.lean"):
                if old.resolve().parent != lean_dir:
                    raise RuntimeError(
                        f"Refusing to remove outside Lean directory: {old}")
                if generated_name.fullmatch(old.name) and old.name not in expected:
                    old.unlink()
        for name in [f"{prefix}PowerStages"] + [
            f"{prefix}{kind}Ladder" for kind, _, _ in ladders
        ] + [
            module for _, blocks in block_specs for module, _, _ in blocks
        ] + [
            name for _, files, _ in ladders for name, _, _ in files
        ]:
            block = f'[[lean_lib]]\nname = "{name}"\n'
            if block not in lake_content:
                if args.check_lean:
                    raise SystemExit(f"Missing Lake target: {name}")
                lake_content += "\n" + block
        if args.ell >= 19:
            # Build dependencies limit stage concurrency without making each
            # Lean proof import all preceding coefficient certificates.
            for family, (_kind, files, _) in enumerate(ladders):
                for index, (name, _, _) in enumerate(files):
                    dependency = (
                        files[index - 2][0] if index >= 2 else
                        f"{prefix}{ladders[family - 1][0]}Ladder" if family else None
                    )
                    if dependency is None:
                        continue
                    block = f'[[lean_lib]]\nname = "{name}"\n'
                    start = lake_content.index(block) + len(block)
                    end = lake_content.find("[[lean_lib]]", start)
                    end = len(lake_content) if end < 0 else end
                    section = lake_content[start:end]
                    needs = f'needs = ["{dependency}"]\n'
                    if needs not in section:
                        if args.check_lean:
                            raise SystemExit(
                                f"Missing bounded build dependency: {name}")
                        section = re.sub(r"^needs = .*\n", "", section, flags=re.M)
                        lake_content = (
                            lake_content[:start] + needs + section + lake_content[end:]
                        )
        if not args.check_lean:
            lakefile.write_text(lake_content, encoding="utf-8")
    output = ROOT / "lean" / f"{prefix}PowerStages.lean"
    if args.ell != 7:
        for (kind, _files, base), (_, grouped) in zip(
            ladders, block_specs, strict=True,
        ):
            blocks = []
            for block_module, block_files, start_exponent in grouped:
                block_path = ROOT / "lean" / f"{block_module}.lean"
                block_content = (
                    "\n".join(f"import {name}" for name, _, _ in block_files)
                    + f"\n\nnamespace Cryptopals.{block_module}\n"
                    + "set_option maxRecDepth 8192\n"
                    + "set_option maxHeartbeats 0\n\n"
                    + "\n".join(aggregate_block(
                        block_files, base, start_exponent, prefix))
                    + f"end Cryptopals.{block_module}\n"
                )
                if args.check_lean:
                    if block_path.read_text(encoding="utf-8") != block_content:
                        raise SystemExit(f"Generated Lean source differs: {block_path}")
                else:
                    if (not block_path.exists() or
                            block_path.read_text(encoding="utf-8") != block_content):
                        block_path.write_text(block_content, encoding="utf-8")
                blocks.append((block_module, block_files[0][0],
                               block_files[-1][0], block_files[-1][1],
                               block_files[-1][2]))
            module = f"{prefix}{kind}Ladder"
            module_path = ROOT / "lean" / f"{module}.lean"
            module_content = (
                "\n".join(f"import {name}" for name, _, _, _, _ in blocks)
                + f"\n\nnamespace Cryptopals.{module}\n"
                + "set_option maxRecDepth 8192\n"
                + "set_option maxHeartbeats 0\n\n"
                + "\n".join(aggregate_blocks(kind, blocks, base, prefix))
                + f"end Cryptopals.{module}\n"
            )
            if args.check_lean:
                if module_path.read_text(encoding="utf-8") != module_content:
                    raise SystemExit(f"Generated Lean source differs: {module_path}")
            else:
                module_path.write_text(module_content, encoding="utf-8")
        content = (
            "\n".join(f"import {prefix}{kind}Ladder" for kind, _, _ in ladders)
            + f"\n\nnamespace Cryptopals.{prefix}PowerStages\n"
            + "\n".join(
                f"export Cryptopals.{prefix}{kind}Ladder ({kind.lower()}_ladder)"
                for kind, _, _ in ladders
            )
            + f"\nend Cryptopals.{prefix}PowerStages\n"
        )
    else:
        content = (
            "\n".join(
                f"import {name}"
                for _, files, _ in ladders for name, _, _ in files
            )
            + "\n\n/-! Complete binary powers from individually "
            "kernel-checked products. -/\n"
            + f"namespace Cryptopals.{prefix}PowerStages\n\n"
            + "\n".join(
                line for kind, files, base in ladders
                for line in aggregate_ladder(kind, files, base, args.ell)
            )
            + f"end Cryptopals.{prefix}PowerStages\n"
        )
    if args.check_lean:
        if output.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {output}")
    else:
        output.write_text(content, encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
