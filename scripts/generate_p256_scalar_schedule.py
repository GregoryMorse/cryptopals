"""Extract the variable-point wrapper's exact caller order and loop controls."""

from __future__ import annotations

import json
import re
from hashlib import sha256

from _common import ROOT, entrypoint

SOURCE_HASH = "3e39cf063f2ff5e0b50491b5f6ade95ba6bf410b285d23a01528bf3229aae068"
CALLS = {
    "p256PointDoubleAsm(p.xyz[:],p.xyz[:])": ".double 0 0",
    "p256Select(t0.xyz[0:],precomp[0:],sel)": ".select 1",
    "p256NegCond(t0.xyz[4:8],sign)": ".negate 1",
    "p256PointAddAsm(t1.xyz[:],p.xyz[:],t0.xyz[:])": ".add 2 0 1",
    "p256MovCond(t1.xyz[0:12],t1.xyz[0:12],p.xyz[0:12],sel)": ".move 2 2 0 .magnitude",
    "p256MovCond(p.xyz[0:12],t1.xyz[0:12],t0.xyz[0:12],zero)": ".move 0 2 1 .zero",
}


def extract() -> dict:
    path = ROOT / "data/research/go181/p256_amd64.go"
    assert sha256(path.read_bytes()).hexdigest() == SOURCE_HASH
    lines = path.read_text(encoding="utf8").splitlines()
    start = next(
        i
        for i, s in enumerate(lines)
        if s.strip() == "// Start scanning the window from top bit"
    )
    section, depth = "initial", 0
    sections = {"initial": [], "body": [], "final": []}
    statements = []
    for i in range(start + 1, len(lines)):
        text = lines[i].split("//", 1)[0].strip()
        if not text:
            continue
        statements.append(dict(sourceLine=i + 1, sourceText=text))
        if text == "for index > 4 {":
            section, depth = "body", 1
            continue
        if section == "body":
            depth += text.count("{") - text.count("}")
            if depth == 0:
                section = "final"
                continue
        if re.match(r"p256\w+\(", text):
            compact = re.sub(r"\s+", "", text)
            instruction = ".select 0" if section == "initial" else CALLS[compact]
            if section == "initial":
                assert compact == "p256Select(p.xyz[0:12],precomp[0:],sel)"
            sections[section].append(
                dict(sourceLine=i + 1, sourceText=text, instruction=instruction)
            )
    assert [len(sections[s]) for s in sections] == [1, 10, 10]
    assert [s["instruction"] for s in sections["body"]] == [
        s["instruction"] for s in sections["final"]
    ]
    assert [s["instruction"] for s in sections["body"]] == [".double 0 0"] * 5 + list(
        CALLS.values()
    )[1:]
    texts = [s["sourceText"] for s in statements]
    assert texts.count("index := uint(254)") == texts.count("index -= 5") == 1
    assert texts.count("zero := sel") == texts.count("zero |= sel") == 1
    assert texts.count("sel, sign = boothW5(uint(wvalue))") == 2
    assert texts.count("sel, _ = boothW5(uint(wvalue))") == 1
    assert texts.count("wvalue = (scalar[0] << 1) & 0x3f") == 1
    assert texts.count("if index < 192 {") == 1
    return dict(
        source="data/research/go181/p256_amd64.go",
        sourceSha256=SOURCE_HASH,
        license="data/research/go181/LICENSE",
        statements=statements,
        sections=sections,
        topIndex=254,
        lastIndex=4,
        stride=5,
        iterations=50,
        finalUpdatesZero=False,
    )


def emit(name: str, steps: list[dict]) -> str:
    items = [
        f"  {s['instruction']}{',' if i + 1 < len(steps) else ''} "
        f"-- source line {s['sourceLine']}"
        for i, s in enumerate(steps)
    ]
    return f"def {name} : List Instruction := [\n" + "\n".join(items) + "\n]\n\n"


def render(data: dict) -> str:
    text = (
        "import P256ScalarMachine\n\nset_option autoImplicit false\n\n"
        "/-! Exact caller point-register instructions from the pinned Go wrapper. -/\n"
        "namespace Cryptopals.P256ScalarProgram\n\nopen P256ScalarMachine\n\n"
        f'def sourceSha256 : String := "{SOURCE_HASH}"\n\n'
    )
    text += emit("initialProgram", data["sections"]["initial"])
    text += emit("program", data["sections"]["body"])
    text += emit("finalProgram", data["sections"]["final"])
    text += (
        "theorem final_same : finalProgram = program := rfl\n\n"
        "theorem source_lengths : initialProgram.length = 1 ∧ "
        "program.length = 10 := by decide\n\n"
        "end Cryptopals.P256ScalarProgram\n"
    )
    return text


def main() -> None:
    data = extract()
    (ROOT / "data/research/go181/scalar-schedule.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf8", newline="\n"
    )
    (ROOT / "lean/P256ScalarProgram.lean").write_text(
        render(data), encoding="utf8", newline="\n"
    )
    print(
        "Extracted initial/body/final point-register programs and "
        "the exact fifty-iteration controls"
    )


if __name__ == "__main__":
    entrypoint(main)
