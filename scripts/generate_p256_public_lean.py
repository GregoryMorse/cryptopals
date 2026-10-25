"""Generate the remaining public P-256 word schedules and register layouts.

Fixed left/right/output words occupy slots 15..18, 19..22 and 23..26.
These are mathematical word locations, with no native addressing claim.
"""

from __future__ import annotations

import json
from hashlib import sha256

from _common import ROOT, entrypoint
from generate_p256_internal_mul_lean import REGISTERS, instruction
from generate_p256_word_programs import SOURCE_HASH, extract

PARTS = {
    "Decode": {
        "loads": (0, 5),
        "fold0": (5, 14),
        "clear0": (14, 15),
        "fold1": (15, 24),
        "clear1": (24, 25),
        "fold2": (25, 34),
        "clear2": (34, 35),
        "fold3": (35, 44),
        "select": (44, 56),
        "stores": (56, 60),
    },
    "PublicMul": {
        "row0": (0, 21),
        "fold0": (21, 32),
        "row1": (32, 59),
        "fold1": (59, 70),
        "row2": (70, 97),
        "fold2": (97, 108),
        "row3": (108, 135),
        "fold3": (135, 145),
        "select": (145, 158),
        "stores": (158, 162),
    },
}


def public_instruction(value: dict) -> str:
    op, args = value["op"], value["args"]
    if op == "XORQ":
        assert args[0] == args[1] and args[0][0] == "register"
        return f".clear {REGISTERS[args[0][1]]}"
    if any(arg[0] == "memory" for arg in args):
        assert op == "MOVQ"
        source, destination = args
        if source[0] == "memory":
            assert source[1] in ("left", "right") and 0 <= source[2] < 4
            assert destination[0] == "register"
            offset = 15 if source[1] == "left" else 19
            return f".mov (.reg {offset + source[2]}) {REGISTERS[destination[1]]}"
        assert destination[1] == "output" and 0 <= destination[2] < 4
        assert source[0] == "register"
        return f".mov (.reg {REGISTERS[source[1]]}) {23 + destination[2]}"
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
    name, count = ("p256FromMont", 60) if variant == "Decode" else ("p256Mul", 162)
    steps = programs[name]["instructions"]
    assert len(steps) == count
    namespace = f"P256{variant}Program"
    text = (
        "import WordRegisterMachine\n\nset_option autoImplicit false\n\n"
        "/-! Complete generated public word arithmetic. Fixed virtual slots\n"
        "15..18, 19..22 and 23..26 denote left/right/output words. Every\n"
        "arithmetic instruction and original source line is retained.\n"
        "Regeneration: python scripts/generate_p256_public_lean.py. -/\n"
        f"namespace Cryptopals.{namespace}\n\nopen WordRegisterMachine\n\n"
        f'def sourceSha256 : String := "{SOURCE_HASH}"\n\n'
        "def program : List Instruction := [\n"
    )
    for index, step in enumerate(steps):
        comma = "," if index + 1 < count else ""
        text += (
            f"  {public_instruction(step)}{comma} -- source line {step['sourceLine']}\n"
        )
    text += "]\n\n"
    for part, (start, stop) in PARTS[variant].items():
        text += f"def {part} : List Instruction := [\n"
        for index, step in enumerate(steps[start:stop]):
            comma = "," if index + 1 < stop - start else ""
            text += f"  {public_instruction(step)}{comma}\n"
        text += "]\n\n"
    text += "set_option maxRecDepth 4096 in\n"
    text += f"theorem instruction_count : program.length = {count} := by rfl\n\n"
    text += "set_option maxRecDepth 4096 in\ntheorem partition_exact : program = "
    text += " ++ ".join(PARTS[variant]) + " := by rfl\n\n"
    return text + f"end Cryptopals.{namespace}\n"


def render_layouts() -> str:
    layouts = {}
    for index, bank in enumerate(
        ((4, 5, 6, 7, 8), (5, 6, 7, 8, 9), (6, 7, 8, 9, 4), (7, 8, 9, 4, 5))
    ):
        layouts[f"decodeFold{index}"] = {0: 0, 1: 1, 14: 11} | dict(
            zip(range(2, 7), bank, strict=True)
        )
    layouts["decodeSelect"] = {
        0: 0,
        1: 1,
        2: 13,
        3: 7,
        4: 10,
        5: 11,
        6: 8,
        7: 9,
        8: 4,
        9: 5,
    }
    for index in range(4):
        bank = tuple(4 + (offset + index) % 6 for offset in range(6))
        layouts[f"wideFold{index}"] = {0: 0, 1: 1, 14: 11} | dict(
            zip(range(2, 8), bank, strict=True)
        )
        if index:
            layouts[f"column{index}"] = {0: 0, 1: 1, 10: 10, 11: 11} | dict(
                zip(range(4, 10), bank, strict=True)
            )
    layouts["mulSelect"] = layouts["decodeSelect"] | {14: 6}
    text = (
        "import WordRegisterRenaming\n\nset_option autoImplicit false\n\n"
        "/-! Computed physical register permutations; implicit MUL registers\n"
        "and virtual word locations remain fixed. -/\n"
        "namespace Cryptopals.P256PublicRenamings\n\n"
    )
    for name, partial in layouts.items():
        mapping = dict(partial)
        unused = iter(sorted(set(range(15)) - set(partial.values())))
        for index in sorted(set(range(15)) - set(partial)):
            mapping[index] = next(unused)
        assert sorted(mapping.values()) == list(range(15))
        remaining, swaps = set(range(15)), []
        while remaining:
            first = min(remaining)
            cycle, following = [first], mapping[first]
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
    return text + "end Cryptopals.P256PublicRenamings\n"


def main() -> None:
    for variant in PARTS:
        (ROOT / f"lean/P256{variant}Program.lean").write_text(
            render(variant), encoding="utf-8", newline="\n"
        )
    (ROOT / "lean/P256PublicRenamings.lean").write_text(
        render_layouts(), encoding="utf-8", newline="\n"
    )
    print("Generated 60 decoder and 162 public multiplication instructions")


if __name__ == "__main__":
    entrypoint(main)
