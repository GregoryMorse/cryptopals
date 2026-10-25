"""Pin the literal subtraction and conditional ordinate-negation arithmetic."""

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
    aliases, programs, name = {}, {}, None
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("//", 1)[0].strip()
        alias = re.fullmatch(r"#define\s+(\w+)\s+(\w+)", line)
        if alias and alias[2] in REGISTERS:
            aliases[alias[1]] = alias[2]
        if line.startswith("TEXT p256SubInternal(SB)"):
            name = "subtraction"
            programs[name] = []
            continue
        if number > 1720 and line == "MOVQ $-1, acc0":
            assert name is None
            name = "negation"
            programs[name] = []
        if name is None or not line:
            continue
        if line == "RET" or name == "negation" and line == "MOVQ acc0, y2in(8*0)":
            name = None
            continue
        match = re.fullmatch(
            r"(XORQ|MOVQ|ADDQ|ADCQ|SUBQ|SBBQ|CMOVQNE|TESTQ|CMOVQEQ)\s+(.+)", line
        )
        assert match, (number, line)

        def operand(text, source_line=number):
            text = text.strip()
            if text in aliases or text in REGISTERS:
                return ["register", aliases.get(text, text)]
            if text.startswith("$"):
                return ["immediate", str(int(text[1:], 0))]
            constants = {
                "p256const0<>(SB)": (1 << 32) - 1,
                "p256const1<>(SB)": (1 << 64) - (1 << 32) + 1,
            }
            assert text in constants, (source_line, text)
            return ["immediate", str(constants[text])]

        programs[name].append(
            dict(
                op=match[1],
                args=[operand(a) for a in match[2].split(",")],
                sourceLine=number,
            )
        )
    assert name is None and {k: len(v) for k, v in programs.items()} == {
        "subtraction": 19,
        "negation": 28,
    }
    for key, steps in tuple(programs.items()):
        initial = (
            {
                r: [which, i]
                for which, regs in (
                    ("left", ("R10", "R11", "R12", "R13")),
                    ("right", ("R14", "R15", "DI", "SI")),
                )
                for i, r in enumerate(regs)
            }
            if key == "subtraction"
            else {r: ["left", i] for i, r in enumerate(("R10", "R11", "R12", "R13"))}
            | {"DX": ["sign", 0]}
        )
        defined = set(initial)
        carry_defined = zero_defined = False
        for step in steps:
            op, (source, destination) = step["op"], step["args"]
            clear = op == "XORQ" and source == destination
            if source[0] == "register" and not clear:
                assert source[1] in defined
            if op != "MOVQ" and not clear:
                assert destination[1] in defined
            if op in ("ADCQ", "SBBQ"):
                assert carry_defined
            if op in ("CMOVQEQ", "CMOVQNE"):
                assert zero_defined
            if op not in ("MOVQ", "CMOVQEQ", "CMOVQNE"):
                carry_defined = zero_defined = True
            if op != "TESTQ":
                defined.add(destination[1])
        programs[key] = dict(
            initialWords=initial,
            instructions=steps,
            instructionCount=len(steps),
            multiplications=0,
            outputRegisters=["R10", "R11", "R12", "R13"]
            if key == "subtraction"
            else ["BX", "CX", "R8", "R9"],
        )
    return dict(
        source="data/research/go181/p256_asm_amd64.s",
        sourceSha256=SOURCE_HASH,
        license="data/research/go181/LICENSE",
        wordBits=64,
        programs=programs,
    )


def core(step):
    if step["op"] == "XORQ":
        assert step["args"][0] == step["args"][1]
        return f".clear {REGISTERS[step['args'][0][1]]}"
    return instruction(step)


def extended(step):
    if step["op"] not in ("TESTQ", "CMOVQNE", "CMOVQEQ"):
        return f".core ({core(step)})"
    source, destination = step["args"]
    src = f".reg {REGISTERS[source[1]]}"
    name = {"TESTQ": "test", "CMOVQEQ": "cmovEq", "CMOVQNE": "cmovNe"}[step["op"]]
    return f".{name} ({src}) {REGISTERS[destination[1]]}"


def emit(name, typ, steps, translate):
    items = [
        f"  {translate(s)}{',' if i + 1 < len(steps) else ''}"
        f" -- source line {s['sourceLine']}"
        for i, s in enumerate(steps)
    ]
    return f"def {name} : List {typ} := [\n" + "\n".join(items) + "\n]\n\n"


def render(data: dict, name: str) -> str:
    steps = data["programs"][name]["instructions"]
    module = "P256SubProgram" if name == "subtraction" else "P256NegProgram"
    count = 19 if name == "subtraction" else 28
    # For negation, retain the four actual constant loads before the common chain.
    split = 0 if name == "subtraction" else 4
    result = (
        "import WordRegisterControl\n\nset_option autoImplicit false\n\n"
        "/-! Literal pure arithmetic, including every flag and conditional move. -/\n"
        f"namespace Cryptopals.{module}\n\nopen WordRegisterControl\n\n"
        f'def sourceSha256 : String := "{SOURCE_HASH}"\n\n'
    )
    result += emit("program", "Instruction", steps, extended)
    result += emit(
        "subPrefix", "WordRegisterMachine.Instruction", steps[: split + 10], core
    )
    result += emit(
        "addPrefix",
        "WordRegisterMachine.Instruction",
        steps[split + 10 : split + 15],
        core,
    )
    result += emit("selection", "Instruction", steps[split + 15 :], extended)
    result += f"theorem instruction_count : program.length = {count} := rfl\n\n"
    result += (
        "theorem partitions_exact : program = subPrefix.map Instruction.core ++ "
        "addPrefix.map Instruction.core ++ selection := rfl\n\n"
    )
    return result + f"end Cryptopals.{module}\n"


def main() -> None:
    data = extract()
    (ROOT / "data/research/go181/control-programs.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    for name, module in (
        ("subtraction", "P256SubProgram"),
        ("negation", "P256NegProgram"),
    ):
        (ROOT / f"lean/{module}.lean").write_text(
            render(data, name), encoding="utf-8", newline="\n"
        )
    print("Generated all 19 subtraction and 28 conditional-negation instructions")


if __name__ == "__main__":
    entrypoint(main)
