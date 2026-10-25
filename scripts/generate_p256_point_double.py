"""Transcribe every arithmetic call and four-word transfer in point doubling."""

from __future__ import annotations

import json
import re
from collections import Counter
from hashlib import sha256

from _common import ROOT, entrypoint
from generate_p256_half_program import extract as half_program
from generate_p256_word_programs import SOURCE_HASH

SLOTS = {"x": 0, "y": 1, "z": 2, "s": 3, "m": 4, "zsqr": 5, "tmp": 6}
CALLS = {
    "p256MulInternal": "multiply",
    "p256SqrInternal": "square",
    "p256SubInternal": "subtract",
}
COSTS = {
    "multiply": 156,
    "square": 119,
    "subtract": 19,
    "add": 19,
    "double": 19,
    "half": 20,
}


def extract() -> dict:
    path = ROOT / "data/research/go181/p256_asm_amd64.s"
    assert sha256(path.read_bytes()).hexdigest() == SOURCE_HASH
    lines = path.read_text(encoding="utf-8").splitlines()
    macros, slots = {}, {}
    for line in lines:
        match = re.fullmatch(r"#define\s+(LDacc|LDt|ST|STt)(\([^)]*\))?\s+(.+)", line)
        if match:
            macros[match[1]] = match[3]
        slot = re.fullmatch(
            r"#define\s+(\w+)\(off\)\s+\(32\*(\d+)\s*\+\s*off\)\(SP\)", line
        )
        if slot:
            slots[slot[1]] = int(slot[2])
    assert {name: slots[name] for name in SLOTS} == SLOTS
    for name, bank, load in (
        ("LDacc", ("acc4", "acc5", "acc6", "acc7"), True),
        ("LDt", ("t0", "t1", "t2", "t3"), True),
        ("ST", ("acc4", "acc5", "acc6", "acc7"), False),
        ("STt", ("t0", "t1", "t2", "t3"), False),
    ):
        argument = "src" if load else "dst"
        expected = "; ".join(
            f"MOVQ {argument}(8*{i}), {reg}"
            if load
            else f"MOVQ {reg}, {argument}(8*{i})"
            for i, reg in enumerate(bank)
        )
        assert macros[name] == expected
    start = (
        next(
            i for i, line in enumerate(lines) if line.strip() == "// Begin point double"
        )
        + 1
    )
    body = []
    for i in range(start, len(lines)):
        text = lines[i].split("//", 1)[0].strip()
        if text == "RET":
            break
        if text:
            body.append((i + 1, text))
    half_steps = half_program()["program"]["instructions"]
    half_lines = [step["sourceLine"] for step in half_steps]
    steps, excluded = [], []
    position = 0
    while position < len(body):
        number, text = body[position]
        item = dict(sourceLines=[number], sourceText=[text])
        if text in ("MOVQ rptr, AX", "MOVQ $0, rptr"):
            excluded.append(
                dict(
                    sourceLine=number,
                    text=text,
                    reason=(
                        "Pointer-only ABI administration; "
                        "no arithmetic value is read from AX afterwards."
                    ),
                )
            )
            position += 1
            continue
        move = re.fullmatch(r"(LDacc|LDt|ST|STt)\s+\((\w+)\)", text)
        call = re.fullmatch(r"CALL (p256\w+)\(SB\)", text)
        store = re.fullmatch(r"MOVQ (t0|acc4), \(16\*([024]) \+ 8\*0\)\(AX\)", text)
        if move:
            name, slot = move.groups()
            item |= dict(
                kind="load" if name.startswith("LD") else "store",
                bank="left" if name in ("LDacc", "ST") else "right",
                slot=SLOTS[slot],
            )
        elif call:
            item |= dict(kind="call", call=CALLS[call[1]])
        elif text in ("p256AddInline", "p256MulBy2Inline"):
            item |= dict(
                kind="call", call="add" if text == "p256AddInline" else "double"
            )
        elif number == half_lines[0]:
            group = body[position : position + 20]
            assert [n for n, _ in group] == half_lines
            item |= dict(
                kind="call",
                call="half",
                sourceLines=half_lines,
                sourceText=[s for _, s in group],
            )
            position += 19
        elif text in ("t2acc", "acc2t"):
            source = "right" if text == "t2acc" else "left"
            item |= dict(
                kind="copy",
                bank=source,
                destination="left" if source == "right" else "right",
            )
            definition = next(
                line for line in lines if line.startswith(f"#define {text} ")
            )
            expected = "; ".join(
                f"MOVQ t{i}, acc{i + 4}"
                if source == "right"
                else f"MOVQ acc{i + 4}, t{i}"
                for i in range(4)
            )
            assert re.sub(r"^#define\s+\w+\s+", "", definition) == expected
            item["copyDefinition"] = definition
        elif text == "MOVQ acc4, t0":
            group = body[position : position + 4]
            assert [s for _, s in group] == [f"MOVQ acc{i + 4}, t{i}" for i in range(4)]
            item |= dict(
                kind="copy",
                bank="left",
                destination="right",
                sourceLines=[n for n, _ in group],
                sourceText=[s for _, s in group],
            )
            position += 3
        elif store:
            bank = "right" if store[1] == "t0" else "left"
            component = int(store[2]) // 2
            group = body[position : position + 4]
            registers = [
                f"t{i}" if bank == "right" else f"acc{i + 4}" for i in range(4)
            ]
            assert [s for _, s in group] == [
                f"MOVQ {reg}, (16*{2 * component} + 8*{i})(AX)"
                for i, reg in enumerate(registers)
            ]
            item |= dict(
                kind="output",
                bank=bank,
                slot=component,
                sourceLines=[n for n, _ in group],
                sourceText=[s for _, s in group],
            )
            position += 3
        else:
            raise ValueError((number, text))
        item["arithmeticInstructions"] = (
            COSTS[item["call"]] if item["kind"] == "call" else 0
        )
        item["wordTransfers"] = 0 if item["kind"] == "call" else 4
        steps.append(item)
        position += 1
    assert len(steps) == 48
    calls = Counter(step["call"] for step in steps if step["kind"] == "call")
    assert calls == dict(multiply=4, square=4, subtract=4, add=2, double=4, half=1)
    covered = [n for step in steps for n in step["sourceLines"]] + [
        step["sourceLine"] for step in excluded
    ]
    assert len(covered) == len(set(covered)) == len(body) and set(covered) == {
        n for n, _ in body
    }
    # All reads are checked after deliberately killing every unproved callee bank.
    banks, stored = set(), {0, 1, 2}
    for step in steps:
        kind = step["kind"]
        if kind == "load":
            assert step["slot"] in stored
            banks.add(step["bank"])
        elif kind == "call":
            assert "left" in banks
            if step["call"] in ("multiply", "add", "subtract"):
                assert "right" in banks
            banks = {"right" if step["call"] in ("add", "double") else "left"}
        else:
            assert step["bank"] in banks
            if kind == "store":
                stored.add(step["slot"])
            if kind == "copy":
                banks.add(step["destination"])
    return dict(
        source="data/research/go181/p256_asm_amd64.s",
        sourceSha256=SOURCE_HASH,
        license="data/research/go181/LICENSE",
        slots=SLOTS,
        steps=steps,
        excludedPointerInstructions=excluded,
        arithmeticInstructions=sum(s["arithmeticInstructions"] for s in steps),
        wordTransfers=sum(s["wordTransfers"] for s in steps),
        calls=dict(calls),
    )


def render(data: dict) -> str:
    def instruction(step):
        kind = step["kind"]
        if kind == "call":
            return f".call .{step['call']}"
        if kind == "copy":
            return f".copy .{step['bank']} .{step['destination']}"
        return f".{kind} .{step['bank']} {step['slot']}"

    items = [
        f"  {instruction(step)}{',' if i < 47 else ''} -- source lines "
        + ",".join(map(str, step["sourceLines"]))
        for i, step in enumerate(data["steps"])
    ]
    return (
        "import P256PointSchedule\n\nset_option autoImplicit false\n\n"
        "/-! Every arithmetic call and four-word movement in the point-double body.\n"
        "Pointer-only ABI administration is retained in the source inventory. -/\n"
        "namespace Cryptopals.P256DoubleProgram\n\nopen P256PointSchedule\n\n"
        f'def sourceSha256 : String := "{SOURCE_HASH}"\n\n'
        + "def program : List Instruction := [\n"
        + "\n".join(items)
        + "\n]\n\n"
        + "theorem schedule_length : program.length = 48 := rfl\n\n"
        "end Cryptopals.P256DoubleProgram\n"
    )


def main() -> None:
    data = extract()
    (ROOT / "data/research/go181/point-double.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    (ROOT / "lean/P256DoubleProgram.lean").write_text(
        render(data), encoding="utf-8", newline="\n"
    )
    print(
        f"Generated all 48 schedule steps: {data['arithmeticInstructions']} "
        f"arithmetic instructions and {data['wordTransfers']} word transfers"
    )


if __name__ == "__main__":
    entrypoint(main)
