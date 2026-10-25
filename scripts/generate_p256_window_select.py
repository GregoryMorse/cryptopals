"""Extract every instruction of the pinned sixteen-row SIMD table lookup."""

from __future__ import annotations

import json
import re
from hashlib import sha256

from _common import ROOT, entrypoint

SOURCE_HASH = "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"
WRAPPER_HASH = "3e39cf063f2ff5e0b50491b5f6ade95ba6bf410b285d23a01528bf3229aae068"


def translate(line: str) -> str:
    fixed = {
        "MOVQ idx+48(FP),AX": ".index",
        "MOVQ table+24(FP),DI": ".tableBase",
        "MOVQ point+0(FP),DX": ".outputBase",
        "MOVL AX, X14": ".low 14",
        "MOVQ $16, AX": ".count 16",
        "ADDQ $(16*6), DI": ".advance 96",
        "DECQ AX": ".decrement",
        "JNE loop_select": ".jump",
        "RET": ".ret",
    }
    if line in fixed:
        return fixed[line]
    vector = re.fullmatch(r"(MOVOU|PXOR|PAND|PCMPEQL|PADDL|PSUBL) X(\d+), X(\d+)", line)
    if vector:
        op, source, dest = vector.groups()
        name = {
            "MOVOU": "move",
            "PXOR": "xor",
            "PAND": "and",
            "PCMPEQL": "equal",
            "PADDL": "add",
            "PSUBL": "sub",
        }[op]
        return f".{name} {source} {dest}"
    shuffle = re.fullmatch(r"PSHUFD \$0, X(\d+), X(\d+)", line)
    if shuffle:
        return f".shuffle {shuffle[1]} {shuffle[2]}"
    load = re.fullmatch(r"MOVOU \(16\*(\d+)\)\(DI\), X(\d+)", line)
    if load:
        return f".load {16 * int(load[1])} {load[2]}"
    store = re.fullmatch(r"MOVOU X(\d+), \(16\*(\d+)\)\(DX\)", line)
    if store:
        return f".store {store[1]} {16 * int(store[2])}"
    raise ValueError(f"Untranslated source instruction: {line}")


def extract() -> dict:
    path = ROOT / "data/research/go181/p256_asm_amd64.s"
    assert sha256(path.read_bytes()).hexdigest() == SOURCE_HASH
    wrapper = ROOT / "data/research/go181/p256_amd64.go"
    assert sha256(wrapper.read_bytes()).hexdigest() == WRAPPER_HASH
    lines = path.read_text(encoding="utf8").splitlines()
    first = next(
        i for i, line in enumerate(lines) if line.startswith("TEXT ·p256Select(SB)")
    )
    sections = {"header": [], "body": [], "footer": []}
    section = "header"
    for i in range(first + 1, len(lines)):
        line = lines[i].split("//", 1)[0].strip()
        if not line:
            continue
        if line == "loop_select:":
            section = "body"
            continue
        if section == "body" and line.startswith("MOVOU X0, (16*0)(DX)"):
            section = "footer"
        sections[section].append(
            {"sourceLine": i + 1, "sourceText": line, "instruction": translate(line)}
        )
        if line == "RET":
            break
    assert [len(sections[s]) for s in sections] == [16, 24, 7]
    assert sections["body"][-1]["instruction"] == ".jump"
    return {
        "source": "data/research/go181/p256_asm_amd64.s",
        "sourceSha256": SOURCE_HASH,
        "wrapperSource": "data/research/go181/p256_amd64.go",
        "wrapperSha256": WRAPPER_HASH,
        "license": "data/research/go181/LICENSE",
        "sections": sections,
        "iterations": 16,
        "rows": 16,
        "wordsPerRow": 12,
        "strideBytes": 96,
        "dynamicInstructionsIncludingControlAndReturn": 407,
        "sourceCommentErratum": "Indexed from 1 to 15 should read 1 to 16.",
        "modelBoundary": (
            "Independent relative arrays; no pointer alias or native ABI claim."
        ),
    }


def render(data: dict) -> str:
    text = (
        "import P256SelectMachine\n\nset_option autoImplicit false\n\n"
        "/-! Every instruction of the pinned p256Select, with its actual loop. -/\n"
        "namespace Cryptopals.P256SelectProgram\n\nopen P256SelectMachine\n\n"
        f'def sourceSha256 : String := "{SOURCE_HASH}"\n\n'
    )
    for name, section in data["sections"].items():
        items = [
            f"  {item['instruction']}{',' if i + 1 < len(section) else ''}"
            f" -- source line {item['sourceLine']}"
            for i, item in enumerate(section)
        ]
        text += f"def {name} : List Instruction := [\n" + "\n".join(items) + "\n]\n\n"
    text += (
        "def select (table : Nat → Nat) (index : Nat) (state : State) : State :=\n"
        "  run table index footer (loop table index body 16 "
        "(run table index header state))\n\n"
        "theorem source_lengths : header.length = 16 ∧ "
        "body.length = 24 ∧ footer.length = 7 := by decide\n\n"
        "theorem instruction_count : header.length + "
        "16 * body.length + footer.length = 407 := by decide\n\n"
        "end Cryptopals.P256SelectProgram\n"
    )
    return text


def main() -> None:
    data = extract()
    (ROOT / "data/research/go181/window-select.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf8", newline="\n"
    )
    (ROOT / "lean/P256SelectProgram.lean").write_text(
        render(data), encoding="utf8", newline="\n"
    )
    print(
        "Extracted all 47 source instructions; "
        "407 executed instructions across sixteen rows"
    )


if __name__ == "__main__":
    entrypoint(main)
