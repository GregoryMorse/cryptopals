"""Pin the actual inline addition/doubling word schedules as mathematical data."""

from __future__ import annotations

import json
import re
from hashlib import sha256

from _common import ROOT, entrypoint
from generate_p256_internal_mul_lean import REGISTERS, instruction
from generate_p256_word_programs import SOURCE_HASH, validate_defined_reads

NAMES = {"p256AddInline": "addProgram", "p256MulBy2Inline": "doubleProgram"}


def extract() -> dict:
    path = ROOT / "data/research/go181/p256_asm_amd64.s"
    assert sha256(path.read_bytes()).hexdigest() == SOURCE_HASH
    aliases, programs, current = {}, {}, None
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("//", 1)[0].strip()
        alias = re.fullmatch(r"#define\s+(\w+)\s+(\w+)", line)
        if alias and alias[2] in REGISTERS:
            aliases[alias[1]] = alias[2]
        start = re.fullmatch(r"#define\s+(p256AddInline|p256MulBy2Inline)\s*\\", line)
        if start:
            assert current is None and start[1] not in programs
            current = start[1]
            programs[current] = dict(sourceLine=number, instructions=[])
            continue
        if current is None:
            continue
        continued = line.endswith("\\")
        body = line.removesuffix("\\").strip()
        assert body.endswith(";")
        body = body.removesuffix(";")
        match = re.fullmatch(r"(XORQ|ADDQ|ADCQ|MOVQ|SUBQ|SBBQ|CMOVQCS)\s+(.+)", body)
        if match is None:
            raise ValueError(f"unsupported inline arithmetic at {number}: {raw}")

        def operand(text, source_line=number):
            text = text.strip()
            if text in aliases or text in REGISTERS:
                return ["register", aliases.get(text, text)]
            if text.startswith("$"):
                return ["immediate", str(int(text[1:], 0))]
            if text == "p256const0<>(SB)":
                return ["immediate", str((1 << 32) - 1)]
            if text == "p256const1<>(SB)":
                return ["immediate", str((1 << 64) - (1 << 32) + 1)]
            raise ValueError(f"unsupported inline operand at {source_line}: {text}")

        args = [operand(value) for value in match[2].split(",")]
        assert len(args) == 2
        programs[current]["instructions"].append(
            dict(op=match[1], args=args, sourceLine=number)
        )
        if not continued:
            programs[current]["lastSourceLine"] = number
            current = None
    assert current is None and programs.keys() == NAMES.keys()
    for name, program in programs.items():
        program["initialWords"] = {
            register: ["left", index]
            for index, register in enumerate(["R10", "R11", "R12", "R13"])
        }
        if name == "p256AddInline":
            program["initialWords"].update(
                {
                    register: ["right", index]
                    for index, register in enumerate(["R14", "R15", "DI", "SI"])
                }
            )
        program["outputRegisters"] = ["R14", "R15", "DI", "SI"]
        program["instructionCount"] = len(program["instructions"])
        program["multiplications"] = 0
        assert program["instructionCount"] == 19
        validate_defined_reads(program)
    assert [
        dict(op=s["op"], args=s["args"])
        for s in programs["p256AddInline"]["instructions"][6:]
    ] == [
        dict(op=s["op"], args=s["args"])
        for s in programs["p256MulBy2Inline"]["instructions"][6:]
    ]
    return dict(
        source="data/research/go181/p256_asm_amd64.s",
        sourceSha256=SOURCE_HASH,
        license="data/research/go181/LICENSE",
        wordBits=64,
        programs=programs,
    )


def render(data: dict) -> str:
    text = (
        "import WordRegisterMachine\n\nset_option autoImplicit false\n\n"
        "/-! Both complete 19-instruction inline arithmetic macros. Every\n"
        "source instruction, carry update, copy and restore is retained.\n"
        "Regeneration: python scripts/generate_p256_inline_programs.py. -/\n"
        "namespace Cryptopals.P256InlinePrograms\n\nopen WordRegisterMachine\n\n"
        f'def sourceSha256 : String := "{SOURCE_HASH}"\n\n'
    )

    def emit(name, steps, lines=False):
        result = f"def {name} : List Instruction := [\n"
        for index, step in enumerate(steps):
            if step["op"] == "XORQ":
                assert step["args"][0] == step["args"][1]
                item = f".clear {REGISTERS[step['args'][0][1]]}"
            else:
                item = instruction(step)
            comma = "," if index + 1 < len(steps) else ""
            comment = f" -- source line {step['sourceLine']}" if lines else ""
            result += f"  {item}{comma}{comment}\n"
        return result + "]\n\n"

    for name, lean_name in NAMES.items():
        text += emit(lean_name, data["programs"][name]["instructions"], True)
    text += emit("addPrefix", data["programs"]["p256AddInline"]["instructions"][:6])
    text += emit(
        "doublePrefix", data["programs"]["p256MulBy2Inline"]["instructions"][:6]
    )
    text += emit("suffix", data["programs"]["p256AddInline"]["instructions"][6:])
    text += (
        "theorem instruction_counts : addProgram.length = 19 ∧ "
        "doubleProgram.length = 19 := ⟨rfl, rfl⟩\n\n"
        "theorem partitions_exact : addProgram = addPrefix ++ suffix ∧ "
        "doubleProgram = doublePrefix ++ suffix := ⟨rfl, rfl⟩\n\n"
        "end Cryptopals.P256InlinePrograms\n"
    )
    return text


def main() -> None:
    data = extract()
    (ROOT / "data/research/go181/point-macros.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    (ROOT / "lean/P256InlinePrograms.lean").write_text(
        render(data), encoding="utf-8", newline="\n"
    )
    print("Generated all 38 inline ADD/double instructions with their source lines")


if __name__ == "__main__":
    entrypoint(main)
