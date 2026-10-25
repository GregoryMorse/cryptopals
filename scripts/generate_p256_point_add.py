"""Pin every full-add arithmetic call, word transfer and MOVOU output."""

from __future__ import annotations

import json
import re
from collections import Counter
from hashlib import sha256

from _common import ROOT, entrypoint
from generate_p256_add_algebra import NODES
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
            "z2in",
            "xout",
            "yout",
            "zout",
            "u1",
            "u2",
            "s1",
            "s2",
            "z1sqr",
            "z2sqr",
            "h",
            "r",
            "hsqr",
            "rsqr",
            "hcub",
        ),
        range(20),
        strict=True,
    )
)


def extract() -> dict:
    path = ROOT / "data/research/go181/p256_asm_amd64.s"
    assert sha256(path.read_bytes()).hexdigest() == SOURCE_HASH
    validate_macros()
    lines = path.read_text(encoding="utf-8").splitlines()
    text_index = next(
        i for i, s in enumerate(lines) if "TEXT" in s and "p256PointAddAsm(SB)" in s
    )
    frame = {}
    for line in lines[:text_index]:
        match = re.fullmatch(
            r"#define\s+(\w+)\(off\)\s+\(32\*(\d+)\s*\+\s*off\)\(SP\)", line
        )
        if match:
            frame[match[1]] = int(match[2])
    assert {n: frame[n] for n in SLOTS} == SLOTS
    start = (
        next(
            i
            for i in range(text_index, len(lines))
            if lines[i].strip() == "// Begin point add"
        )
        + 1
    )
    body = []
    for i in range(start, len(lines)):
        s = lines[i].split("//", 1)[0].strip()
        if s == "RET":
            break
        if s:
            body.append((i + 1, s))
    steps, vectors, excluded = [], [], []
    position = 0
    while position < len(body):
        number, s = body[position]
        item = dict(sourceLines=[number], sourceText=[s])
        movement = re.fullmatch(r"(LDacc|LDt|ST|STt)\s+\((\w+)\)", s)
        call = re.fullmatch(r"CALL (p256\w+)\(SB\)", s)
        load_vec = re.fullmatch(r"MOVOU (xout|yout|zout)\(16\*([01])\), X([0-5])", s)
        store_vec = re.fullmatch(r"MOVOU X([0-5]), \(16\*([0-5])\)\(AX\)", s)
        if s in ("MOVQ rptr, AX", "MOVQ $0, rptr"):
            excluded.append(
                dict(
                    sourceLine=number, text=s, reason="Pointer-only ABI administration."
                )
            )
            position += 1
            continue
        if load_vec or store_vec:
            if load_vec:
                slot, half, register = load_vec.groups()
                item |= dict(
                    kind="load",
                    slot=SLOTS[slot],
                    half=int(half),
                    register=int(register),
                )
            else:
                register, offset = map(int, store_vec.groups())
                assert register == offset
                item |= dict(
                    kind="store", register=register, slot=offset // 2, half=offset % 2
                )
            vectors.append(item)
            position += 1
            continue
        assert not vectors, (number, s)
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
    assert (
        len(vectors) == 12
        and [v["kind"] for v in vectors] == ["load"] * 6 + ["store"] * 6
    )
    assert [(v["slot"], v["half"], v["register"]) for v in vectors[:6]] == [
        (6 + i // 2, i % 2, i) for i in range(6)
    ]
    covered = [n for step in steps + vectors for n in step["sourceLines"]] + [
        e["sourceLine"] for e in excluded
    ]
    assert len(covered) == len(set(covered)) == len(body) and set(covered) == {
        n for n, _ in body
    }
    counts = Counter(step["call"] for step in steps if step["kind"] == "call")
    assert counts == dict(square=4, multiply=12, subtract=6, double=1)
    # Symbolic execution independently matches every callee to the ordered DAG.
    banks = {}
    values = {
        i: n
        for i, n in enumerate(
            ("left.x", "left.y", "left.z", "right.x", "right.y", "right.z")
        )
    }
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
            banks = {"right" if operation == "double" else "left": name}
            node += 1
    assert node == 23 and [values[i] for i in (6, 7, 8)] == ["xout", "yout", "zout"]
    return dict(
        source="data/research/go181/p256_asm_amd64.s",
        sourceSha256=SOURCE_HASH,
        license="data/research/go181/LICENSE",
        slots=SLOTS,
        steps=steps,
        vectorSteps=vectors,
        excludedPointerInstructions=excluded,
        calls=dict(counts),
        arithmeticInstructions=sum(s["arithmeticInstructions"] for s in steps),
        wordTransfers=sum(s["wordTransfers"] for s in steps),
        vectorWordTransfers=24,
    )


def render(data: dict) -> str:
    items = []
    for i, step in enumerate(data["steps"]):
        kind = step["kind"]
        if kind == "call":
            instruction = f".call .{step['call']}"
        elif kind == "copy":
            instruction = ".copy .left .right"
        else:
            instruction = f".{kind} .{step['bank']} {step['slot']}"
        items.append(
            f"  {instruction}{',' if i + 1 < len(data['steps']) else ''}"
            " -- source lines " + ",".join(map(str, step["sourceLines"]))
        )
    text = (
        "import P256PointSchedule\nimport "
        "P256VectorCopy\n\nset_option autoImplicit false\n\n"
        "/-! Complete full-add body and its twelve literal MOVOU output steps. -/\n"
        "namespace Cryptopals.P256AddProgram\n\nopen P256PointSchedule\n\n"
        f'def sourceSha256 : String := "{SOURCE_HASH}"\n\n'
        "def program : List Instruction := [\n" + "\n".join(items) + "\n]\n\n"
        "def vectorProgram : List P256VectorCopy.Instruction := [\n"
    )
    for i, step in enumerate(data["vectorSteps"]):
        args = (
            (step["slot"], step["half"], step["register"])
            if step["kind"] == "load"
            else (step["register"], step["slot"], step["half"])
        )
        text += (
            f"  .{step['kind']} {' '.join(map(str, args))}{',' if i < 11 else ''}"
            f" -- source line {step['sourceLines'][0]}\n"
        )
    text += (
        "]\n\n"
        + f"theorem schedule_length : program.length = {len(data['steps'])} := rfl\n\n"
        "theorem vector_source_exact : vectorProgram = "
        "P256VectorCopy.copyProgram := rfl\n\n"
        "end Cryptopals.P256AddProgram\n"
    )
    return text


def main() -> None:
    data = extract()
    (ROOT / "data/research/go181/point-add.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    (ROOT / "lean/P256AddProgram.lean").write_text(
        render(data), encoding="utf-8", newline="\n"
    )
    print(
        f"Generated {len(data['steps'])} arithmetic/dataflow steps, 12 vectors, "
        f"{data['arithmeticInstructions']} primitive instructions"
    )


if __name__ == "__main__":
    entrypoint(main)
