"""Pin and transcribe only Go 1.8.1's straight-line field word arithmetic.

No native code executes. Unknown instructions and operand forms reject the
transcription. The original source and BSD license are retained verbatim.
"""

from __future__ import annotations

import json
import re
from hashlib import sha256

from _common import ROOT, entrypoint

SOURCE_HASH = "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"
DESTINATION = ROOT / "data/research/go181"
REGISTERS = {
    "AX",
    "BX",
    "CX",
    "DX",
    "DI",
    "SI",
    "BP",
    "R8",
    "R9",
    "R10",
    "R11",
    "R12",
    "R13",
    "R14",
    "R15",
}
TARGETS = {"p256Mul", "p256Sqr", "p256FromMont", "p256MulInternal", "p256SqrInternal"}


def extract(source: str) -> dict:
    aliases = {}
    programs = {}
    current = None
    for number, raw in enumerate(source.splitlines(), 1):
        line = raw.split("//", 1)[0].strip()
        define = re.fullmatch(r"#define\s+(\w+)\s+(\w+)", line)
        if define and define[2] in REGISTERS:
            aliases[define[1]] = define[2]
        undefine = re.fullmatch(r"#undef\s+(\w+)", line)
        if undefine:
            aliases.pop(undefine[1], None)
        entry = re.match(r"TEXT\s+·?(\w+)\(SB\)", line)
        if entry:
            current = entry[1] if entry[1] in TARGETS else None
            if current:
                programs[current] = dict(sourceLine=number, instructions=[])
        if current is None or not line or line.startswith(("TEXT", "/*", "#")):
            continue
        if line == "RET":
            programs[current]["lastSourceLine"] = number
            current = None
            continue
        if re.fullmatch(r"MOVQ\s+\w+\+\d+\(FP\),\s*\w+", line):
            continue  # Calling-convention pointer loads are outside word arithmetic.
        if line.startswith("BYTE"):
            assert line == (
                "BYTE $0x48; BYTE $0xc7; BYTE $0xc5; BYTE $0x00; "
                "BYTE $0x00; BYTE $0x00; BYTE $0x00"
            )
            line = "MOVQ $0, BP"  # Exact immediate MOV; unlike XOR, preserves carry.
        match = re.fullmatch(
            r"(MOVQ|MULQ|ADDQ|ADCQ|XORQ|SHLQ|SHRQ|SUBQ|SBBQ|CMOVQCS)\s+(.+)", line
        )
        if match is None:
            raise ValueError(f"Unsupported source line {number}: {raw}")

        def operand(text: str, source_line: int = number):
            text = text.strip()
            if text in REGISTERS or text in aliases:
                return ["register", aliases.get(text, text)]
            if text.startswith("$"):
                return ["immediate", str(int(text[1:], 0))]
            if text == "p256const0<>(SB)":
                return ["immediate", str((1 << 32) - 1)]
            if text == "p256const1<>(SB)":
                return ["immediate", str((1 << 64) - (1 << 32) + 1)]
            memory = re.fullmatch(r"\(8\*(\d)\)\((x_ptr|y_ptr|res_ptr)\)", text)
            if memory:
                assert int(memory[1]) < 4
                return [
                    "memory",
                    dict(x_ptr="left", y_ptr="right", res_ptr="output")[memory[2]],
                    int(memory[1]),
                ]
            raise ValueError(f"Unsupported operand at {source_line}: {text}")

        arguments = [operand(part) for part in match[2].split(",")]
        assert len(arguments) == (1 if match[1] == "MULQ" else 2)
        programs[current]["instructions"].append(
            dict(op=match[1], args=arguments, sourceLine=number)
        )

    assert programs.keys() == TARGETS
    for name, program in programs.items():
        program["initialWords"] = {}
        if name.endswith("Internal"):
            for index, register in enumerate(["R10", "R11", "R12", "R13"]):
                program["initialWords"][register] = ["left", index]
            if name == "p256MulInternal":
                for index, register in enumerate(["R14", "R15", "DI", "SI"]):
                    program["initialWords"][register] = ["right", index]
            program["outputRegisters"] = ["R10", "R11", "R12", "R13"]
        else:
            program["outputRegisters"] = []
        program["multiplications"] = sum(
            step["op"] == "MULQ" for step in program["instructions"]
        )
        program["instructionCount"] = len(program["instructions"])
        validate_defined_reads(program)
    return programs


def validate_defined_reads(program: dict) -> None:
    """Every arithmetic read is initialized; no incoming flag is relied on."""
    defined = set(program["initialWords"])
    written = set()
    carry = False
    for instruction in program["instructions"]:
        op, args = instruction["op"], instruction["args"]
        reads = list(args)
        if op == "MOVQ":
            reads = reads[:1]
        if op == "XORQ" and args[0] == args[1]:
            reads = []
        for operand in reads:
            if operand[0] == "register":
                assert operand[1] in defined, (instruction, operand)
            if operand[0] == "memory":
                assert operand[1] in {"left", "right"}, instruction
        if op in {"ADCQ", "SBBQ", "CMOVQCS"}:
            assert carry, instruction
        if op == "MULQ":
            assert "AX" in defined, instruction
            defined.update(["AX", "DX"])
            carry = True
        else:
            destination = args[1]
            if destination[0] == "register":
                defined.add(destination[1])
            else:
                assert destination[0] == "memory" and destination[1] == "output"
                written.add(destination[2])
            if op not in {"MOVQ", "CMOVQCS"}:
                carry = True
    assert set(program["outputRegisters"]) <= defined
    assert not written if program["outputRegisters"] else written == set(range(4))


def main() -> None:
    DESTINATION.mkdir(parents=True, exist_ok=True)
    pinned = DESTINATION / "p256_asm_amd64.s"
    if not pinned.exists():
        cached = ROOT / "outputs/research/go-p256/go1.8.1-toolchain/go"
        original = cached / "src/crypto/elliptic/p256_asm_amd64.s"
        assert sha256(original.read_bytes()).hexdigest() == SOURCE_HASH
        pinned.write_bytes(original.read_bytes())
        (DESTINATION / "LICENSE").write_bytes((cached / "LICENSE").read_bytes())
    assert sha256(pinned.read_bytes()).hexdigest() == SOURCE_HASH
    result = dict(
        source="data/research/go181/p256_asm_amd64.s",
        sourceSha256=SOURCE_HASH,
        upstream="https://github.com/golang/go/blob/go1.8.1/src/crypto/elliptic/p256_asm_amd64.s",
        license="data/research/go181/LICENSE",
        wordBits=64,
        programs=extract(pinned.read_text(encoding="utf-8")),
    )
    (DESTINATION / "word-programs.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                name: {
                    key: value[key] for key in ("instructionCount", "multiplications")
                }
                for name, value in result["programs"].items()
            }
        )
    )


if __name__ == "__main__":
    entrypoint(main)
