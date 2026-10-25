"""Pin the actual Go 1.8.1 sixteen-point precomputation and its ordered DAG."""

from __future__ import annotations

import json
import re
from hashlib import sha256

from _common import ROOT, entrypoint

SOURCE_HASH = "3e39cf063f2ff5e0b50491b5f6ade95ba6bf410b285d23a01528bf3229aae068"
NODES = (
    (2, "double", 1),
    (4, "double", 2),
    (8, "double", 4),
    (16, "double", 8),
    (3, "add", 2, 1),
    (5, "add", 4, 1),
    (9, "add", 8, 1),
    (6, "double", 3),
    (10, "double", 5),
    (7, "add", 6, 1),
    (11, "add", 10, 1),
    (12, "double", 6),
    (14, "double", 7),
    (13, "add", 12, 1),
    (15, "add", 14, 1),
)
REGISTERS = {"p": 0, "t0": 1, "t1": 2, "t2": 3, "t3": 4}


def extract() -> dict:
    path = ROOT / "data/research/go181/p256_amd64.go"
    assert sha256(path.read_bytes()).hexdigest() == SOURCE_HASH
    lines = path.read_text(encoding="utf8").splitlines()
    text = "\n".join(lines)
    assert "xyz [12]uint64" in text
    assert re.search(
        "func \\(p \\*p256Point\\) p256StorePoint\\(r \\*\\[16 \\* 4 \\* "
        "3\\]uint64, index int\\) \\{\\s*copy\\(r\\[index\\*12:\\], "
        "p.xyz\\[:\\]\\)\\s*\\}",
        text,
    )
    begin = next(
        i
        for i, line in enumerate(lines)
        if "func (p *p256Point) p256ScalarMult(" in line
    )
    start = (
        next(
            i
            for i in range(begin, len(lines))
            if lines[i].strip() == "// Prepare the table"
        )
        + 1
    )
    stop = next(
        i
        for i in range(start, len(lines))
        if lines[i].strip() == "// Start scanning the window from top bit"
    )
    assert "var precomp [16 * 4 * 3]uint64" in "\n".join(lines[begin:start])
    steps, reached, node, stores = [], {0: 1}, 0, []
    for i in range(start, stop):
        s = lines[i].split("//", 1)[0].strip()
        if not s:
            continue
        call = re.fullmatch(
            "p256Point(Double|Add)Asm\\((\\w+).xyz\\[:\\], "
            "(\\w+).xyz\\[:\\](?:, (\\w+).xyz\\[:\\])?\\)",
            s,
        )
        store = re.fullmatch(r"(\w+).p256StorePoint\(&precomp, (\d+)\)", s)
        item = dict(sourceLine=i + 1, sourceText=s)
        if call:
            kind, dest, left, right = call.groups()
            number, operation, *operands = NODES[node]
            assert operation == kind.lower()
            assert operands == [reached[REGISTERS[left]]] + (
                [reached[REGISTERS[right]]] if right else []
            )
            reached[REGISTERS[dest]] = number
            item |= dict(
                kind=operation,
                destination=REGISTERS[dest],
                left=REGISTERS[left],
                multiple=number,
            )
            if right:
                item["right"] = REGISTERS[right]
            node += 1
        elif store:
            register, slot = store.groups()
            slot = int(slot)
            assert reached[REGISTERS[register]] == slot + 1
            stores.append(slot)
            item |= dict(kind="store", register=REGISTERS[register], slot=slot)
        else:
            raise ValueError((i + 1, s))
        steps.append(item)
    assert node == 15 and sorted(stores) == list(range(16)) and len(steps) == 31
    return dict(
        source="data/research/go181/p256_amd64.go",
        sourceSha256=SOURCE_HASH,
        license="data/research/go181/LICENSE",
        steps=steps,
        storeOrder=[i + 1 for i in stores],
        doubles=8,
        additions=7,
        pointStores=16,
        wordsPerPoint=12,
        tableWords=192,
    )


def render_algebra() -> str:
    text = (
        "import Mathlib.Data.List.Forall2\n\nset_option autoImplicit false\n\n"
        "/-! The actual fifteen-node point-operation DAG, "
        "retaining all sixteen entries. -/\n"
        "namespace Cryptopals.P256TableAlgebra\n\n"
        "structure Ops (V : Type*) where\n  double : V → V\n  add : V → V → V\n\n"
        "structure Trace (V : Type*) where\n"
    )
    text += "".join(f"  p{i} : V\n" for i in range(1, 17))
    text += (
        "\ndef calculate {V : Type*} (ops : Ops V) (input : V) : "
        "Trace V :=\n  let p1 := input\n"
    )
    for number, operation, *args in NODES:
        text += (
            f"  let p{number} := ops.{operation} "
            + " ".join("p" + str(n) for n in args)
            + "\n"
        )
    text += "  ⟨" + ", ".join(f"p{i}" for i in range(1, 17)) + "⟩\n\n"
    text += (
        "def entries {V : Type*} (trace : Trace V) : List V :=\n  ["
        + ", ".join(f"trace.p{i}" for i in range(1, 17))
        + "]\n\n"
    )
    text += (
        "structure OpRel {V W : Type*} (R : V → W → Prop) (ops : "
        "Ops V) (other : Ops W) : Prop where\n"
        "  double : ∀ a b, R a b → R (ops.double a) (other.double b)\n"
        "  add : ∀ a b c d, R a c → R b d → R (ops.add a b) (other.add c d)\n\n"
        "structure TraceRel {V W : Type*} (R : V → W → Prop) "
        "(left : Trace V) (right : Trace W) : Prop where\n"
    )
    text += "".join(f"  p{i} : R left.p{i} right.p{i}\n" for i in range(1, 17))
    text += (
        "\ntheorem calculate_related {V W : Type*} (R : V → W → "
        "Prop) (ops : Ops V) (other : Ops W)\n"
        "    (laws : OpRel R ops other) (input : V) (otherInput "
        ": W) (related : R input otherInput) :\n"
        "    TraceRel R (calculate ops input) (calculate other otherInput) := by\n"
        "  let l := calculate ops input\n  let r := calculate other otherInput\n"
        "  have p1 : R l.p1 r.p1 := related\n"
    )
    for number, operation, *args in NODES:
        text += f"  have p{number} : R l.p{number} r.p{number} := laws.{operation} "
        text += " ".join(["_"] * (2 if operation == "double" else 4)) + " "
        text += " ".join(f"p{n}" for n in args) + "\n"
    text += "  exact ⟨" + ", ".join(f"p{i}" for i in range(1, 17)) + "⟩\n\n"
    text += (
        "theorem entries_related {V W : Type*} (R : V → W → "
        "Prop) (left : Trace V) (right : Trace W)\n"
        "    (related : TraceRel R left right) : List.Forall₂ R "
        "(entries left) (entries right) := by\n"
        "  exact "
    )
    text += (
        "".join(f".cons related.p{i} (" for i in range(1, 17))
        + ".nil"
        + ")" * 16
        + "\n\n"
    )
    text += (
        "theorem entries_length {V : Type*} (trace : Trace V) : "
        "(entries trace).length = 16 := rfl\n\n"
    )
    text += "end Cryptopals.P256TableAlgebra\n"
    return text


def render_program(data: dict) -> str:
    items = []
    for i, step in enumerate(data["steps"]):
        kind = step["kind"]
        args = (
            [step["register"], step["slot"]]
            if kind == "store"
            else [step["destination"], step["left"]]
            + ([step["right"]] if kind == "add" else [])
        )
        items.append(
            f"  .{kind} {' '.join(map(str, args))}"
            f"{',' if i + 1 < len(data['steps']) else ''}"
            f" -- source line {step['sourceLine']}"
        )
    return (
        "import P256TableMachine\n\nset_option autoImplicit false\n\n"
        "/-! Every precomputation update and store from the pinned wrapper. -/\n"
        "namespace Cryptopals.P256TableProgram\n\nopen P256TableMachine\n\n"
        f'def sourceSha256 : String := "{SOURCE_HASH}"\n\n'
        "def program : List Instruction := [\n" + "\n".join(items) + "\n]\n\n"
        "theorem program_length : program.length = 31 := rfl\n\n"
        "end Cryptopals.P256TableProgram\n"
    )


def render_range() -> str:
    text = (
        "import P256TableRaw\n\nset_option autoImplicit false\n\n"
        "/-! Exact computed range conditions at all fifteen reached point calls. -/\n"
        "namespace Cryptopals.P256TableRange\n\n"
        "structure Safe (trace : P256TableAlgebra.Trace "
        "(P256PointAlgebra.Point Nat)) : Prop where\n"
    )
    for number, operation, *args in NODES:
        owner = "P256DoubleField" if operation == "double" else "P256AddField"
        text += (
            f"  p{number} : {owner}.Safe {' '.join('trace.p' + str(n) for n in args)}\n"
        )
    text += (
        "\ndef safeCheck (trace : P256TableAlgebra.Trace "
        "(P256PointAlgebra.Point Nat)) : Bool :=\n  "
    )
    text += " &&\n  ".join(
        f"{'P256DoubleField' if op == 'double' else 'P256AddField'}.safeCheck "
        + " ".join("trace.p" + str(n) for n in args)
        for _, op, *args in NODES
    )
    text += (
        "\n\ntheorem safe_check_exact (trace : "
        "P256TableAlgebra.Trace (P256PointAlgebra.Point Nat)) :\n"
        "    safeCheck trace = true ↔ Safe trace := by\n"
        "  simp only [safeCheck, Bool.and_eq_true, "
        "P256DoubleField.safe_check_exact, "
        "P256AddField.safe_check_exact, and_assoc]\n"
        "  constructor\n  · rintro ⟨"
        + ", ".join("h" + str(n) for n, *_ in NODES)
        + "⟩\n    exact ⟨"
        + ", ".join("h" + str(n) for n, *_ in NODES)
        + "⟩\n"
        "  · intro safe; exact ⟨"
        + ", ".join("safe.p" + str(n) for n, *_ in NODES)
        + "⟩\n\n"
        "theorem word_integer_safe_iff (input : "
        "P256PointAlgebra.Point P256CarryLimb.Words)\n"
        "    (within : P256TableRaw.WordBound input) :\n"
        "    Safe (P256TableRaw.packedTrace "
        "(P256TableAlgebra.calculate P256TableRaw.words input)) "
        "↔\n"
        "      Safe (P256TableAlgebra.calculate "
        "P256TableRaw.integers (P256RawPointOps.packed input)) "
        ":= by\n"
        "  rw [P256TableRaw.packed_trace_exact input within]\n\n"
        "end Cryptopals.P256TableRange\n"
    )
    return text


def render_group() -> str:
    text = (
        "import P256TableGroupStep\n\nset_option autoImplicit false\n\n"
        "/-! All sixteen actual raw table entries represent "
        "their exact group multiples. -/\n"
        "namespace Cryptopals.P256TableGroup\n\nopen P256PointAlgebra P256CarryLimb\n\n"
        "variable {F : Type*} [Field F] [DecidableEq F] [CharP F "
        "P256CarryFault.prime]\n\n"
        "def multiples {G : Type*} [AddGroup G] (P : G) : "
        "P256TableAlgebra.Trace G :=\n  ⟨"
        + ", ".join(str(i) + " • P" for i in range(1, 17))
        + "⟩\n\n"
        "theorem complete_group_trace (b : F) (input : Point Words)\n"
        "    (P : (AffinePointArithmetic.curve (-3) b).Point)\n"
        "    (within : P256TableRaw.WordBound input) (order : "
        "P256TableGroupStep.GoodOrder P)\n"
        "    (safe : P256TableRange.Safe "
        "(P256TableRaw.packedTrace (P256TableAlgebra.calculate "
        "P256TableRaw.words input)))\n"
        "    (represents : JacobianGroupArithmetic.Represents "
        "(-3) b (P256AddGroup.imported input) P) :\n"
        "    P256TableAlgebra.TraceRel (fun value point => "
        "JacobianGroupArithmetic.Represents (-3) b\n"
        "      (P256AddGroup.imported (F := F) value) point)\n"
        "      (P256TableAlgebra.calculate P256TableRaw.words "
        "input) (multiples P) := by\n"
        "  let t := P256TableAlgebra.calculate P256TableRaw.words input\n"
        "  have bounds := P256TableRaw.complete_raw_trace input within\n"
        "  have p1 : JacobianGroupArithmetic.Represents (-3) b "
        "(P256AddGroup.imported t.p1) (1 • P) := by\n"
        "    simpa only [t, P256TableAlgebra.calculate, one_nsmul] using represents\n"
    )
    for number, operation, *args in NODES:
        text += (
            f"  have p{number} : JacobianGroupArithmetic.Represents (-3) b "
            f"(P256AddGroup.imported t.p{number}) ({number} • P) :=\n"
        )
        if operation == "double":
            n = args[0]
            text += (
                f"    P256TableGroupStep.double_multiple b t.p{n} P {n} "
                f"bounds.p{n}.1 safe.p{number} p{n}\n"
            )
        else:
            n = args[0]
            text += (
                f"    P256TableGroupStep.add_multiple b t.p{n} t.p1 P {n} "
                "(by decide) (by decide) order\n"
            )
            text += f"      bounds.p{n}.1 bounds.p1.1 safe.p{number} p{n} p1\n"
    text += "  exact ⟨" + ", ".join("p" + str(i) for i in range(1, 17)) + "⟩\n\n"
    text += (
        "theorem complete_group_table (b : F) (input : Point Words)\n"
        "    (P : (AffinePointArithmetic.curve (-3) b).Point)\n"
        "    (within : P256TableRaw.WordBound input) (order : "
        "P256TableGroupStep.GoodOrder P)\n"
        "    (safe : P256TableRange.Safe "
        "(P256TableRaw.packedTrace (P256TableAlgebra.calculate "
        "P256TableRaw.words input)))\n"
        "    (represents : JacobianGroupArithmetic.Represents "
        "(-3) b (P256AddGroup.imported input) P) :\n"
        "    List.Forall₂ (fun value point => "
        "JacobianGroupArithmetic.Represents (-3) b\n"
        "      (P256AddGroup.imported (F := F) value) point)\n"
        "      (P256TableAlgebra.entries "
        "(P256TableAlgebra.calculate P256TableRaw.words input))\n"
        "      (P256TableAlgebra.entries (multiples P)) :=\n"
        "  P256TableAlgebra.entries_related _ _ _ "
        "(complete_group_trace b input P within order safe "
        "represents)\n\n"
        "theorem complete_source_group (b : F) (input : Point Words)\n"
        "    (P : (AffinePointArithmetic.curve (-3) b).Point)\n"
        "    (within : P256TableRaw.WordBound input) (order : "
        "P256TableGroupStep.GoodOrder P)\n"
        "    (safe : P256TableRange.Safe "
        "(P256TableRaw.packedTrace (P256TableAlgebra.calculate "
        "P256TableRaw.words input)))\n"
        "    (represents : JacobianGroupArithmetic.Represents "
        "(-3) b (P256AddGroup.imported input) P) :\n"
        "    ∃ table, P256TableSource.build P256TableRaw.words input = some table ∧\n"
        "      List.Forall₂ (fun value point => "
        "JacobianGroupArithmetic.Represents (-3) b\n"
        "        (P256AddGroup.imported (F := F) value) point) "
        "table (P256TableAlgebra.entries (multiples P)) :=\n"
        "  ⟨_, P256TableSource.complete_table P256TableRaw.words input,\n"
        "    complete_group_table b input P within order safe represents⟩\n\n"
        "end Cryptopals.P256TableGroup\n"
    )
    return text


def main() -> None:
    data = extract()
    (ROOT / "data/research/go181/window-table.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf8", newline="\n"
    )
    (ROOT / "lean/P256TableAlgebra.lean").write_text(
        render_algebra(), encoding="utf8", newline="\n"
    )
    (ROOT / "lean/P256TableProgram.lean").write_text(
        render_program(data), encoding="utf8", newline="\n"
    )
    (ROOT / "lean/P256TableRange.lean").write_text(
        render_range(), encoding="utf8", newline="\n"
    )
    (ROOT / "lean/P256TableGroup.lean").write_text(
        render_group(), encoding="utf8", newline="\n"
    )
    print(
        "Generated the exact 8-double/7-add/16-store table and "
        "all fifteen point operations"
    )


if __name__ == "__main__":
    entrypoint(main)
