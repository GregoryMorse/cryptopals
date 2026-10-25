"""Pin both standalone controls without substituting the mixed-add routines."""

from __future__ import annotations

import json
import re
from hashlib import sha256

from _common import ROOT, entrypoint
from generate_p256_internal_mul_lean import REGISTERS
from generate_p256_word_programs import SOURCE_HASH


def extract() -> dict:
    path = ROOT / "data/research/go181/p256_asm_amd64.s"
    assert sha256(path.read_bytes()).hexdigest() == SOURCE_HASH
    lines = path.read_text(encoding="utf8").splitlines()
    aliases = dict(re.findall(r"^#define (\w+) (\w+)$", "\n".join(lines[:26]), re.M))

    def reg(name: str) -> int:
        return REGISTERS[aliases.get(name, name)]

    def operand(name: str) -> str:
        if name == "$-1":
            return f".imm {(1 << 64) - 1}"
        if name == "$0":
            return ".imm 0"
        if name in ("p256const0<>(SB)", "p256const1<>(SB)"):
            value = (
                (1 << 32) - 1 if name.endswith("0<>(SB)") else (1 << 64) - (1 << 32) + 1
            )
            return f".imm {value}"
        return f".reg {reg(name)}"

    programs = {}
    for name in ("p256NegCond", "p256MovCond"):
        first = next(
            i for i, line in enumerate(lines) if line.startswith(f"TEXT ·{name}(SB)")
        )
        steps = []
        for i in range(first + 1, len(lines)):
            line = lines[i].split("//", 1)[0].strip()
            if not line:
                continue
            if line == "RET":
                instruction = ".ret"
            else:
                op, arguments = line.split(maxsplit=1)
                args = [a.strip() for a in arguments.split(",")]
                if name == "p256NegCond":
                    source, dest = args
                    if source == "val+0(FP)":
                        instruction = ".pointer"
                    elif source == "cond+24(FP)":
                        instruction = f".condition {reg(dest)}"
                    elif match := re.fullmatch(r"\(8\*(\d+)\)\(res_ptr\)", source):
                        assert op == "MOVQ"
                        instruction = f".load {match[1]} {reg(dest)}"
                    elif match := re.fullmatch(r"\(8\*(\d+)\)\(res_ptr\)", dest):
                        assert op == "MOVQ"
                        instruction = f".store {reg(source)} {match[1]}"
                    else:
                        mnemonic = {
                            "MOVQ": "core (.mov",
                            "SUBQ": "core (.sub",
                            "SBBQ": "core (.sbb",
                            "TESTQ": "test",
                            "CMOVQEQ": "cmovEq",
                        }[op]
                        core = f".{mnemonic} ({operand(source)}) {reg(dest)}"
                        if op in ("MOVQ", "SUBQ", "SBBQ"):
                            core += ")"
                        instruction = f".core ({core})"
                else:
                    if args[0] in ("res+0(FP)", "a+24(FP)", "b+48(FP)"):
                        instruction = ".pointer"
                    elif args[0] == "cond+72(FP)":
                        instruction = ".condition 12"
                    elif op == "PSHUFD":
                        assert args == ["$0", "X12", "X12"]
                        instruction = ".shuffle 12 12"
                    elif match := re.fullmatch(r"\(16\*(\d+)\)\(x_ptr\)", args[0]):
                        assert op == "PANDN"
                        instruction = (
                            f".andNotLeft {16 * int(match[1])} {int(args[1][1:])}"
                        )
                    elif match := re.fullmatch(r"\(16\*(\d+)\)\(y_ptr\)", args[0]):
                        assert op == "MOVOU"
                        instruction = (
                            f".loadRight {16 * int(match[1])} {int(args[1][1:])}"
                        )
                    elif match := re.fullmatch(r"\(16\*(\d+)\)\(res_ptr\)", args[1]):
                        assert op == "MOVOU"
                        instruction = f".store {int(args[0][1:])} {16 * int(match[1])}"
                    else:
                        mnemonic = {
                            "MOVOU": "move",
                            "PXOR": "xor",
                            "PAND": "and",
                            "PCMPEQL": "equal",
                        }[op]
                        instruction = (
                            f".{mnemonic} {int(args[0][1:])} {int(args[1][1:])}"
                        )
            steps.append(
                dict(sourceLine=i + 1, sourceText=line, instruction=instruction)
            )
            if line == "RET":
                break
        programs[name] = steps
    assert len(programs["p256NegCond"]) == 24 and len(programs["p256MovCond"]) == 44
    return dict(
        source="data/research/go181/p256_asm_amd64.s",
        sourceSha256=SOURCE_HASH,
        license="data/research/go181/LICENSE",
        programs=programs,
        modelBoundary="Relative independent arrays; no native pointer/ABI claim.",
    )


def emit(name: str, typ: str, steps: list[dict], *, inner: bool = False) -> str:
    items = []
    for i, step in enumerate(steps):
        instruction = step["instruction"]
        if inner:
            assert instruction.startswith(".core (") and instruction.endswith(")")
            instruction = instruction[7:-1]
        items.append(
            f"  {instruction}{',' if i + 1 < len(steps) else ''} "
            f"-- source line {step['sourceLine']}"
        )
    return f"def {name} : List {typ} := [\n" + "\n".join(items) + "\n]\n\n"


def render(data: dict, negation: bool) -> str:
    module = "P256StandaloneNegProgram" if negation else "P256MoveProgram"
    machine = "P256StandaloneNegMachine" if negation else "P256MoveMachine"
    steps = data["programs"]["p256NegCond" if negation else "p256MovCond"]
    text = (
        f"import {machine}\n\nset_option autoImplicit false\n\n"
        "/-! Every instruction of the actual standalone control. -/\n"
        f"namespace Cryptopals.{module}\n\nopen {machine}\n\n"
        f'def sourceSha256 : String := "{SOURCE_HASH}"\n\n'
    )
    text += emit("program", "Instruction", steps)
    if negation:
        text += emit("header", "Instruction", steps[:10])
        text += emit(
            "arithmetic", "WordRegisterControl.Instruction", steps[10:19], inner=True
        )
        text += emit(
            "subtraction",
            "WordRegisterMachine.Instruction",
            [dict(s, instruction=s["instruction"][7:-1]) for s in steps[10:14]],
            inner=True,
        )
        text += emit(
            "selection", "WordRegisterControl.Instruction", steps[14:19], inner=True
        )
        text += emit("footer", "Instruction", steps[19:])
        text += (
            "theorem partitions_exact : program = header ++ "
            "arithmetic.map Instruction.core ++ footer := rfl\n\n"
            "theorem arithmetic_exact : arithmetic = "
            "subtraction.map WordRegisterControl.Instruction.core "
            "++ selection := rfl\n\n"
            "theorem operands_checked : program.all checked = true := by decide\n\n"
        )
    text += (
        f"theorem instruction_count : program.length = {len(steps)} "
        f":= rfl\n\nend Cryptopals.{module}\n"
    )
    return text


def main() -> None:
    data = extract()
    (ROOT / "data/research/go181/scalar-controls.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf8", newline="\n"
    )
    for negation, module in (
        (True, "P256StandaloneNegProgram"),
        (False, "P256MoveProgram"),
    ):
        (ROOT / f"lean/{module}.lean").write_text(
            render(data, negation), encoding="utf8", newline="\n"
        )
    print(
        "Generated the exact 24-instruction negation and "
        "44-instruction conditional move"
    )


if __name__ == "__main__":
    entrypoint(main)
