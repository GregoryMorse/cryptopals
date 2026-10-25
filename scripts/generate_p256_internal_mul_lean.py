"""Generate the exact arithmetic instruction list, with checked partitions.

The Lean list is data, not a successful numerical execution or proof premise.
The source transcription and its complete partition are checked separately.
"""

from __future__ import annotations

import json
from hashlib import sha256

from _common import ROOT, entrypoint
from generate_p256_word_programs import SOURCE_HASH, extract

REGISTERS = {
    name: index
    for index, name in enumerate(
        [
            "AX",
            "DX",
            "BX",
            "CX",
            "R8",
            "R9",
            "R10",
            "R11",
            "R12",
            "R13",
            "R14",
            "R15",
            "DI",
            "SI",
            "BP",
        ]
    )
}
PARTS = {
    "row0": (0, 19),
    "row1": (19, 45),
    "row2": (45, 71),
    "row3": (71, 97),
    "fold0": (97, 107),
    "fold1": (107, 117),
    "fold2": (117, 127),
    "fold3": (127, 137),
    "finish": (137, 156),
}


def operand(value: list) -> str:
    if value[0] == "register":
        return f"(.reg {REGISTERS[value[1]]})"
    assert value[0] == "immediate"
    return f"(.imm {int(value[1]) % (1 << 64)})"


def instruction(value: dict) -> str:
    op, args = value["op"], value["args"]
    if op == "MULQ":
        return f".mul {operand(args[0])}"
    assert args[1][0] == "register"
    destination = REGISTERS[args[1][1]]
    if op in ("SHLQ", "SHRQ"):
        assert args[0] == ["immediate", "32"]
        return f".{dict(SHLQ='shl', SHRQ='shr')[op]} 32 {destination}"
    name = dict(
        MOVQ="mov", ADDQ="add", ADCQ="adc", SUBQ="sub", SBBQ="sbb", CMOVQCS="cmov"
    )[op]
    return f".{name} {operand(args[0])} {destination}"


def render() -> str:
    source = ROOT / "data/research/go181/p256_asm_amd64.s"
    assert sha256(source.read_bytes()).hexdigest() == SOURCE_HASH
    programs = extract(source.read_text(encoding="utf-8"))
    manifest = json.loads(
        (ROOT / "data/research/go181/word-programs.json").read_text(encoding="utf-8")
    )
    assert programs == manifest["programs"]
    steps = programs["p256MulInternal"]["instructions"]
    assert len(steps) == 156
    text = (
        "import WordRegisterMachine\n\nset_option autoImplicit false\n\n"
        "/-! Generated pure arithmetic program data from the pinned Go 1.8.1 listing.\n"
        "Regeneration: python scripts/generate_p256_internal_mul_lean.py.\n"
        "Every instruction is retained; only calling-convention setup/RET are outside\n"
        "the word program. AX=0, DX=1; physical register names appear below. -/\n"
        "namespace Cryptopals.P256InternalMulProgram\n\nopen WordRegisterMachine\n\n"
    )
    for name, index in REGISTERS.items():
        text += f"def {name.lower()} : Nat := {index}\n"
    text += f'\ndef sourceSha256 : String := "{SOURCE_HASH}"\n\n'
    text += "def program : List Instruction := [\n"
    for index, step in enumerate(steps):
        comma = "," if index + 1 < len(steps) else ""
        text += f"  {instruction(step)}{comma} -- source line {step['sourceLine']}\n"
    text += "]\n\n"
    for name, (start, stop) in PARTS.items():
        text += f"def {name} : List Instruction := [\n"
        for index, step in enumerate(steps[start:stop]):
            comma = "," if index + 1 < stop - start else ""
            text += f"  {instruction(step)}{comma}\n"
        text += "]\n\n"
    text += "set_option maxRecDepth 4096 in\n"
    text += "theorem instruction_count : program.length = 156 := by rfl\n\n"
    text += (
        "set_option maxRecDepth 4096 in\n"
        "theorem partition_exact : program = " + " ++ ".join(PARTS) + " := by rfl\n\n"
    )
    text += "end Cryptopals.P256InternalMulProgram\n"
    return text


def main() -> None:
    target = ROOT / "lean/P256InternalMulProgram.lean"
    target.write_text(render(), encoding="utf-8", newline="\n")
    print("Generated all 156 instructions and nine exact source partitions")


if __name__ == "__main__":
    entrypoint(main)
