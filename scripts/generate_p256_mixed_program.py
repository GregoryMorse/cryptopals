"""Pin the complete mixed-add arithmetic schedule and its output tail."""

from __future__ import annotations

import json
import re
from collections import Counter
from hashlib import sha256

from _common import ROOT, entrypoint
from generate_p256_mixed_algebra import NODES
from generate_p256_point_double import CALLS, COSTS
from generate_p256_point_double import extract as validate_macros
from generate_p256_word_programs import SOURCE_HASH

SLOTS = dict(
    zip(
        (
            "x1in",
            "y1in",
            "z1in",
            "x2in",
            "y2in",
            "xout",
            "yout",
            "zout",
            "s2",
            "z1sqr",
            "h",
            "r",
            "hsqr",
            "rsqr",
            "hcub",
        ),
        range(15),
        strict=True,
    )
)


def extract() -> dict:
    path = ROOT / "data/research/go181/p256_asm_amd64.s"
    assert sha256(path.read_bytes()).hexdigest() == SOURCE_HASH
    validate_macros()
    lines = path.read_text(encoding="utf-8").splitlines()
    text_index = next(
        i
        for i, s in enumerate(lines)
        if "TEXT" in s and "p256PointAddAffineAsm(SB)" in s
    )
    frame = {}
    for line in lines[:text_index]:
        match = re.fullmatch(
            r"#define\s+(\w+)\(off\)\s+\(32\*(\d+)\s*\+\s*off\)\(SP\)", line
        )
        if match:
            frame[match[1]] = int(match[2])
    assert {name: frame[name] for name in SLOTS} == SLOTS
    start = (
        next(
            i
            for i in range(text_index, len(lines))
            if lines[i].strip() == "// Begin point add"
        )
        + 1
    )
    body, tail = [], []
    for i in range(start, len(lines)):
        s = lines[i].split("//", 1)[0].strip()
        if s == "RET":
            break
        if s:
            (tail if tail or s == "MOVQ rptr, AX" else body).append((i + 1, s))
    steps, position = [], 0
    while position < len(body):
        number, s = body[position]
        item = dict(sourceLines=[number], sourceText=[s])
        movement = re.fullmatch(r"(LDacc|LDt|ST|STt)\s+\((\w+)\)", s)
        call = re.fullmatch(r"CALL (p256\w+)\(SB\)", s)
        if movement:
            name, slot = movement.groups()
            item |= dict(
                kind="load" if name.startswith("LD") else "store",
                bank="left" if name in ("LDacc", "ST") else "right",
                slot=SLOTS[slot],
            )
        elif call:
            item |= dict(kind="call", call=CALLS[call[1]])
        elif s == "p256MulBy2Inline":
            item |= dict(kind="call", call="double")
        elif s == "MOVQ acc4, t0":
            group = body[position : position + 4]
            assert [line for _, line in group] == [
                f"MOVQ acc{i + 4}, t{i}" for i in range(4)
            ]
            item |= dict(
                kind="copy",
                bank="left",
                destination="right",
                sourceLines=[n for n, _ in group],
                sourceText=[line for _, line in group],
            )
            position += 3
        else:
            raise ValueError((number, s))
        item["arithmeticInstructions"] = (
            COSTS[item["call"]] if item["kind"] == "call" else 0
        )
        item["wordTransfers"] = 0 if item["kind"] == "call" else 4
        steps.append(item)
        position += 1
    covered = [n for step in steps for n in step["sourceLines"]]
    assert len(covered) == len(set(covered)) == len(body)
    counts = Counter(s["call"] for s in steps if s["kind"] == "call")
    assert counts == dict(square=3, multiply=8, subtract=6, double=1)
    banks = {}
    values = dict(enumerate(("left.x", "left.y", "left.z", "right.x", "right.y")))
    node = 0
    for step in steps:
        kind = step["kind"]
        if kind == "load":
            banks[step["bank"]] = values[step["slot"]]
        elif kind == "store":
            values[step["slot"]] = banks[step["bank"]]
        elif kind == "copy":
            banks[step["destination"]] = banks[step["bank"]]
        else:
            name, operation, *args = NODES[node]
            assert operation == step["call"]
            assert args == [banks["left"]] + (
                [banks["right"]] if operation in ("multiply", "subtract") else []
            )
            retained = {"right": banks["right"]} if operation == "multiply" else {}
            banks = retained | {"right" if operation == "double" else "left": name}
            node += 1
    assert node == len(NODES) and [values[i] for i in (5, 6, 7)] == [
        "xout",
        "yout",
        "zout",
    ]
    assert tail[0][1] == "MOVQ rptr, AX" and tail[-1][1] == "MOVQ $0, rptr"
    assert [s for _, s in tail[1:3]] == ["MOVL sel_save, BX", "MOVL zero_save, CX"]
    # sign is a full MOVQ load; only sel and zero are truncated by MOVL.
    assert lines[text_index + 5 : text_index + 8] == [
        "\tMOVQ sign+72(FP), DX",
        "\tMOVQ sel+80(FP), t1",
        "\tMOVQ zero+88(FP), t2",
    ]
    one = []
    for i in range(4):
        pattern = rf"DATA p256one<>\+0x{i * 8:02x}\(SB\)/8, \$0x([0-9a-f]+)"
        found = [re.fullmatch(pattern, line) for line in lines]
        one.append(int(next(m[1] for m in found if m), 16))
    vectors = []
    for number, s in tail[1:-1]:
        item = dict(sourceLine=number, sourceText=s)
        flag = re.fullmatch(r"MOVL (sel_save|zero_save), (BX|CX)", s)
        scalar = re.fullmatch(r"MOVL (BX|CX), X(\d+)", s)
        load = re.fullmatch(r"MOVOU (\w+)\(16\*([01])\), X(\d+)", s)
        constant = re.fullmatch(r"MOVOU p256one<>\+0x(00|10)\(SB\), X(\d+)", s)
        store = re.fullmatch(r"MOVOU X(\d+), \(16\*([0-5])\)\(AX\)", s)
        operation = re.fullmatch(r"(MOVOU|PXOR|PAND|PANDN|PCMPEQL) X(\d+), X(\d+)", s)
        shuffle = re.fullmatch(r"PSHUFD \$0, X(\d+), X(\d+)", s)
        if flag:
            name, destination = flag.groups()
            assert (name, destination) in (("sel_save", "BX"), ("zero_save", "CX"))
            item |= dict(
                kind="flag",
                flag="selector" if name == "sel_save" else "zero",
                destination=2 if destination == "BX" else 3,
            )
        elif scalar:
            source, destination = scalar.groups()
            item |= dict(
                kind="scalar",
                source=2 if source == "BX" else 3,
                destination=int(destination),
            )
        elif load:
            slot, half, destination = load.groups()
            item |= dict(
                kind="load",
                slot=SLOTS[slot],
                half=int(half),
                destination=int(destination),
            )
        elif constant:
            half, destination = constant.groups()
            item |= dict(
                kind="constant", half=int(half, 16) // 16, destination=int(destination)
            )
        elif store:
            source, offset = map(int, store.groups())
            item |= dict(kind="store", source=source, slot=offset // 2, half=offset % 2)
        elif operation:
            op, source, destination = operation.groups()
            item |= dict(
                kind=dict(
                    MOVOU="move",
                    PXOR="xor",
                    PAND="and",
                    PANDN="andNot",
                    PCMPEQL="equal",
                )[op],
                source=int(source),
                destination=int(destination),
            )
        elif shuffle:
            source, destination = map(int, shuffle.groups())
            item |= dict(kind="shuffle", source=source, destination=destination)
        else:
            raise ValueError((number, s))
        vectors.append(item)
    assert len(vectors) == len(tail) - 2
    return dict(
        source="data/research/go181/p256_asm_amd64.s",
        sourceSha256=SOURCE_HASH,
        license="data/research/go181/LICENSE",
        slots=SLOTS,
        steps=steps,
        tail=[dict(sourceLine=n, sourceText=s) for n, s in tail],
        calls=dict(counts),
        vectorSteps=vectors,
        oneWords=one,
        arithmeticInstructions=sum(s["arithmeticInstructions"] for s in steps),
        wordTransfers=sum(s["wordTransfers"] for s in steps),
    )


def render(data: dict) -> str:
    items = []
    for i, step in enumerate(data["steps"]):
        kind = step["kind"]
        instruction = (
            f".call .{step['call']}"
            if kind == "call"
            else ".copy .left .right"
            if kind == "copy"
            else f".{kind} .{step['bank']} {step['slot']}"
        )
        items.append(
            f"  {instruction}{',' if i + 1 < len(data['steps']) else ''}"
            " -- source lines " + ",".join(map(str, step["sourceLines"]))
        )
    return (
        "import P256MixedSchedule\n\nset_option autoImplicit false\n\n"
        "/-! Every arithmetic/dataflow step of the original mixed-add body. -/\n"
        "namespace Cryptopals.P256MixedProgram\n\nopen P256PointSchedule\n\n"
        f'def sourceSha256 : String := "{SOURCE_HASH}"\n\n'
        "def program : List Instruction := [\n" + "\n".join(items) + "\n]\n\n"
        f"theorem schedule_length : program.length = {len(data['steps'])} := rfl\n\n"
        "end Cryptopals.P256MixedProgram\n"
    )


def render_output(data: dict) -> str:
    items = []
    for i, step in enumerate(data["vectorSteps"]):
        kind = step["kind"]
        if kind == "flag":
            args = f".{step['flag']} {step['destination']}"
        elif kind == "load":
            args = f"{step['slot']} {step['half']} {step['destination']}"
        elif kind == "constant":
            args = f"{step['half']} {step['destination']}"
        elif kind == "store":
            args = f"{step['source']} {step['slot']} {step['half']}"
        else:
            args = f"{step['source']} {step['destination']}"
        items.append(
            f"  .{kind} {args}{',' if i + 1 < len(data['vectorSteps']) else ''}"
            f" -- source line {step['sourceLine']}"
        )
    return (
        "import P256SimdMachine\n\nset_option autoImplicit false\n\n"
        "/-! Every value instruction of the mixed-add conditional output tail. -/\n"
        "namespace Cryptopals.P256MixedOutputProgram\n\nopen P256SimdMachine\n\n"
        "def one : P256CarryLimb.Words := ⟨"
        + ", ".join(map(str, data["oneWords"]))
        + "⟩\n\n"
        "def program : List Instruction := [\n" + "\n".join(items) + "\n]\n\n"
        f"theorem instruction_count : program.length = {len(items)} := rfl\n\n"
        "end Cryptopals.P256MixedOutputProgram\n"
    )


def main() -> None:
    data = extract()
    (ROOT / "data/research/go181/point-mixed.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    (ROOT / "lean/P256MixedProgram.lean").write_text(
        render(data), encoding="utf-8", newline="\n"
    )
    (ROOT / "lean/P256MixedOutputProgram.lean").write_text(
        render_output(data), encoding="utf-8", newline="\n"
    )
    print(
        f"Generated {len(data['steps'])} dataflow steps, "
        f"{data['arithmeticInstructions']} arithmetic instructions"
    )


if __name__ == "__main__":
    entrypoint(main)
