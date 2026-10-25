"""Transcribe the complete conditional halver as pure mathematical word data."""

from __future__ import annotations

import json
import re
from hashlib import sha256

from _common import ROOT, entrypoint
from generate_p256_internal_mul_lean import REGISTERS, instruction
from generate_p256_word_programs import SOURCE_HASH


def extract() -> dict:
    path = ROOT / "data/research/go181/p256_asm_amd64.s"
    assert sha256(path.read_bytes()).hexdigest() == SOURCE_HASH
    aliases, steps = {}, []
    active = found = False
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        alias = re.fullmatch(r"#define\s+(\w+)\s+(\w+)", line)
        if alias and alias[2] in REGISTERS:
            aliases[alias[1]] = alias[2]
        if line == "// Divide by 2":
            assert not found
            active = found = True
            continue
        if not active or not line:
            continue
        if line == "ST (y)":
            active = False
            break
        match = re.fullmatch(
            r"(XORQ|MOVQ|ADDQ|ADCQ|TESTQ|CMOVQEQ|ANDQ|SHRQ)\s+(.+)", line
        )
        assert match, (number, raw)

        def operand(text, source_line=number):
            text = text.strip()
            if text in aliases:
                return ["register", aliases[text]]
            if text.startswith("$"):
                return ["immediate", str(int(text[1:], 0))]
            constants = {
                "p256const0<>(SB)": (1 << 32) - 1,
                "p256const1<>(SB)": (1 << 64) - (1 << 32) + 1,
            }
            assert text in constants, (source_line, text)
            return ["immediate", str(constants[text])]

        op, args = match[1], match[2].split(",")
        if op == "SHRQ":
            assert args[0].strip() == "$1"
            low, high = args[1].split(":")
            op, parsed = "SHRDQ", [operand(high), operand(low)]
        else:
            parsed = [operand(item) for item in args]
        steps.append(dict(op=op, args=parsed, sourceLine=number))
    assert found and not active and len(steps) == 20
    defined = {"R10", "R11", "R12", "R13"}
    carry_defined = zero_defined = False
    for step in steps:
        op, (source, destination) = step["op"], step["args"]
        is_clear = op == "XORQ" and source == destination
        if source[0] == "register" and not is_clear:
            assert source[1] in defined
        if op != "MOVQ" and not is_clear:
            assert destination[1] in defined
        if op == "ADCQ":
            assert carry_defined
        if op == "CMOVQEQ":
            assert zero_defined
        if op not in ("MOVQ", "CMOVQEQ"):
            carry_defined = zero_defined = True
        if op != "TESTQ":
            defined.add(destination[1])
    return dict(
        source="data/research/go181/p256_asm_amd64.s",
        sourceSha256=SOURCE_HASH,
        license="data/research/go181/LICENSE",
        wordBits=64,
        program=dict(
            initialWords={
                register: ["left", index]
                for index, register in enumerate(("R10", "R11", "R12", "R13"))
            },
            outputRegisters=["R10", "R11", "R12", "R13"],
            instructionCount=20,
            multiplications=0,
            instructions=steps,
        ),
    )


def render(data: dict) -> str:
    steps = data["program"]["instructions"]

    def core(step):
        if step["op"] == "XORQ":
            assert step["args"][0] == step["args"][1]
            return f".clear {REGISTERS[step['args'][0][1]]}"
        return instruction(step)

    def extended(step):
        op = step["op"]
        if op not in ("TESTQ", "CMOVQEQ", "ANDQ", "SHRDQ"):
            return f".core ({core(step)})"
        source, destination = step["args"]
        src = (
            f".reg {REGISTERS[source[1]]}"
            if source[0] == "register"
            else f".imm {int(source[1]) % (1 << 64)}"
        )
        name = {
            "TESTQ": "test",
            "CMOVQEQ": "cmovEq",
            "ANDQ": "bitand",
            "SHRDQ": "shrd1",
        }[op]
        return f".{name} ({src}) {REGISTERS[destination[1]]}"

    def emit(name, typ, group, translate):
        items = [
            f"  {translate(step)}{',' if i + 1 < len(group) else ''}"
            f" -- source line {step['sourceLine']}"
            for i, step in enumerate(group)
        ]
        return f"def {name} : List {typ} := [\n" + "\n".join(items) + "\n]\n\n"

    return (
        "import WordRegisterControl\n\nset_option autoImplicit false\n\n"
        "/-! All 20 source instructions of the conditional 257-bit halver. -/\n"
        "namespace Cryptopals.P256HalfProgram\n\nopen WordRegisterControl\n\n"
        f'def sourceSha256 : String := "{SOURCE_HASH}"\n\n'
        + emit("program", "Instruction", steps, extended)
        + emit("corePrefix", "WordRegisterMachine.Instruction", steps[:10], core)
        + emit("selection", "Instruction", steps[10:16], extended)
        + emit("shifts", "Instruction", steps[16:], extended)
        + "theorem instruction_count : program.length = 20 := rfl\n\n"
        "theorem partitions_exact : program = corePrefix.map Instruction.core ++ "
        "selection ++ shifts := rfl\n\n"
        "end Cryptopals.P256HalfProgram\n"
    )


def main() -> None:
    data = extract()
    (ROOT / "data/research/go181/half-program.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    (ROOT / "lean/P256HalfProgram.lean").write_text(
        render(data), encoding="utf-8", newline="\n"
    )
    print("Generated all 20 conditional-halving instructions with their source lines")


if __name__ == "__main__":
    entrypoint(main)
