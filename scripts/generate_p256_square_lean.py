"""Pin both complete optimized-square word programs as Lean data.

Input/output word locations use disjoint virtual register slots 15..18
and 19..22. This models fixed word-array transfers, not native addressing.
Only a literal self-XOR is normalized to the proved clear operation.
"""

from __future__ import annotations

import json
from hashlib import sha256

from _common import ROOT, entrypoint
from generate_p256_internal_mul_lean import REGISTERS, instruction
from generate_p256_word_programs import SOURCE_HASH, extract

PARTS = {
    "Internal": {
        "cross0": (0, 14),
        "cross1": (14, 26),
        "cross2": (26, 31),
        "double": (31, 39),
        "diagonal0": (39, 43),
        "diagonal1": (43, 49),
        "diagonal2": (49, 55),
        "diagonal3": (55, 60),
        "fold0": (60, 70),
        "fold1": (70, 80),
        "fold2": (80, 90),
        "fold3": (90, 100),
        "finish": (100, 119),
    },
    "Public": {
        "cross0": (0, 15),
        "cross1": (15, 28),
        "cross2": (28, 34),
        "double": (34, 42),
        "diagonal0": (42, 46),
        "diagonal1": (46, 52),
        "diagonal2": (52, 58),
        "diagonal3": (58, 64),
        "fold0": (64, 74),
        "fold1": (74, 84),
        "fold2": (84, 94),
        "clearCarry": (94, 95),
        "fold3": (95, 105),
        "finish": (105, 123),
        "stores": (123, 127),
    },
}


def square_instruction(value: dict) -> str:
    op, args = value["op"], value["args"]
    if op == "XORQ":
        assert args[0] == args[1] and args[0][0] == "register"
        return f".clear {REGISTERS[args[0][1]]}"
    if any(arg[0] == "memory" for arg in args):
        assert op == "MOVQ"
        source, destination = args
        if source[0] == "memory":
            assert source[1] == "left" and 0 <= source[2] < 4
            assert destination[0] == "register"
            return f".mov (.reg {15 + source[2]}) {REGISTERS[destination[1]]}"
        assert destination[1] == "output" and 0 <= destination[2] < 4
        assert source[0] == "register"
        return f".mov (.reg {REGISTERS[source[1]]}) {19 + destination[2]}"
    return instruction(value)


def render(variant: str) -> str:
    assert variant in PARTS
    source = ROOT / "data/research/go181/p256_asm_amd64.s"
    assert sha256(source.read_bytes()).hexdigest() == SOURCE_HASH
    programs = extract(source.read_text(encoding="utf-8"))
    manifest = json.loads(
        (ROOT / "data/research/go181/word-programs.json").read_text(encoding="utf-8")
    )
    assert programs == manifest["programs"]
    name = "p256SqrInternal" if variant == "Internal" else "p256Sqr"
    steps = programs[name]["instructions"]
    count = 119 if variant == "Internal" else 127
    assert len(steps) == count
    namespace = f"P256{variant}SquareProgram"
    text = (
        "import WordRegisterMachine\n\nset_option autoImplicit false\n\n"
        "/-! Complete generated square-program arithmetic, retaining every source\n"
        "instruction. Self-XOR is the proved clear operation. Virtual slots 15..18\n"
        "and 19..22 denote input/output words; no native pointer/ABI claim is made.\n"
        "Regeneration: python scripts/generate_p256_square_lean.py. -/\n"
        f"namespace Cryptopals.{namespace}\n\nopen WordRegisterMachine\n\n"
        f'def sourceSha256 : String := "{SOURCE_HASH}"\n\n'
    )
    text += "def program : List Instruction := [\n"
    for index, step in enumerate(steps):
        comma = "," if index + 1 < count else ""
        text += (
            f"  {square_instruction(step)}{comma} -- source line {step['sourceLine']}\n"
        )
    text += "]\n\n"
    for part, (start, stop) in PARTS[variant].items():
        text += f"def {part} : List Instruction := [\n"
        for index, step in enumerate(steps[start:stop]):
            comma = "," if index + 1 < stop - start else ""
            text += f"  {square_instruction(step)}{comma}\n"
        text += "]\n\n"
    text += "set_option maxRecDepth 4096 in\n"
    text += f"theorem instruction_count : program.length = {count} := by rfl\n\n"
    text += "set_option maxRecDepth 4096 in\ntheorem partition_exact : program = "
    text += " ++ ".join(PARTS[variant]) + " := by rfl\n\n"
    text += f"end Cryptopals.{namespace}\n"
    return text


def main() -> None:
    for variant in PARTS:
        path = ROOT / f"lean/P256{variant}SquareProgram.lean"
        path.write_text(render(variant), encoding="utf-8", newline="\n")
    (ROOT / "lean/P256SquareRenamings.lean").write_text(
        render_renamings(), encoding="utf-8", newline="\n"
    )
    print("Generated both optimized squares: 119 + 127 literal word instructions")


def render_renamings() -> str:
    layouts = {
        "doubleMap": {0: 0, 1: 1, 3: 5, 4: 6, 5: 7, 10: 8, 11: 9, 12: 3, 13: 11},
        "publicFold": {
            0: 0,
            1: 1,
            2: 4,
            3: 5,
            4: 6,
            5: 7,
            6: 8,
            7: 9,
            8: 3,
            9: 13,
            14: 11,
        },
        "internalAdd": {
            0: 0,
            1: 1,
            2: 2,
            3: 3,
            4: 4,
            5: 5,
            6: 10,
            7: 11,
            8: 12,
            9: 13,
            14: 14,
        },
        "internalSelect": {
            0: 0,
            1: 1,
            2: 10,
            3: 11,
            4: 12,
            5: 13,
            6: 6,
            7: 7,
            8: 8,
            9: 9,
            14: 14,
        },
        "publicAdd": {
            0: 0,
            1: 1,
            2: 8,
            3: 9,
            4: 3,
            5: 13,
            6: 4,
            7: 5,
            8: 6,
            9: 7,
            14: 10,
        },
        "publicSelect": {
            0: 0,
            1: 1,
            2: 8,
            3: 9,
            4: 3,
            5: 11,
            6: 4,
            7: 5,
            8: 6,
            9: 7,
            14: 10,
        },
    }
    text = (
        "import WordRegisterRenaming\n\nset_option autoImplicit false\n\n"
        "/-! Complete register permutations generated from "
        "the two literal square layouts.\n"
        "All unspecified physical registers are paired bijectively; "
        "virtual word slots\n"
        "remain fixed. The maps are equivalences built only from "
        "checked transpositions. -/\n"
        "namespace Cryptopals.P256SquareRenamings\n\n"
    )
    for name, partial in layouts.items():
        mapping = dict(partial)
        unused = iter(sorted(set(range(15)) - set(partial.values())))
        for index in sorted(set(range(15)) - set(partial)):
            mapping[index] = next(unused)
        assert sorted(mapping.values()) == list(range(15))
        remaining = set(range(15))
        swaps = []
        while remaining:
            first = min(remaining)
            cycle = [first]
            following = mapping[first]
            while following != first:
                cycle.append(following)
                following = mapping[following]
            remaining.difference_update(cycle)
            swaps.extend((first, following) for following in cycle[1:])
        expression = "Equiv.refl Nat"
        for a, b in swaps:
            expression = f"({expression}).trans (Equiv.swap {a} {b})"
        text += f"def {name} : Equiv.Perm Nat := {expression}\n\n"
        images = ", ".join(str(mapping[i]) for i in range(15))
        text += "set_option maxRecDepth 4096 in\n"
        text += f"theorem {name}_images : "
        text += f"(List.range 15).map {name} = [{images}] := by rfl\n\n"
    return text + "end Cryptopals.P256SquareRenamings\n"


if __name__ == "__main__":
    entrypoint(main)
