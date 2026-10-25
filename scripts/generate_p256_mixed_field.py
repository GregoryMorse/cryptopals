"""Render the seven reached-range gates and every decoded addition node."""

from __future__ import annotations

from _common import ROOT, entrypoint
from generate_p256_mixed_algebra import NODES


def render() -> str:
    def raw(arg):
        return arg if "." in arg else "n." + arg

    def field(arg):
        return "decode " + arg if "." in arg else "f." + arg

    def bound(arg):
        if "." not in arg:
            return "bounds." + arg + ".2"
        point, coord = arg.split(".")
        return point + "Bound." + {"x": "1", "y": "2.1", "z": "2.2"}[coord]

    gates = []
    for name, op, *args in NODES:
        if op == "subtract":
            gates.append((name, f"{raw(args[1])} ≤ {raw(args[0])} + prime"))
        if op == "double":
            gates.append(
                (name, f"{raw(args[0])} + {raw(args[0])} < limbModulus + prime")
            )
    text = (
        "import P256MixedRaw\nimport P256DoubleField\n\n"
        "set_option autoImplicit false\n\n"
        "/-! Seven exact per-step residue gates on the actual raw mixed-add trace.\n"
        "They are mathematical diagnostics, not source-inserted rejection. -/\n"
        "namespace Cryptopals.P256MixedField\n\n"
        "open P256PointAlgebra P256RawPointOps P256FieldPrimitives\n"
        "open P256CarryFault (prime limbModulus)\n\n"
        "structure Safe (left right : Point Nat) : Prop where\n"
    )
    for name, condition in gates:
        expression = condition.replace(
            "n.", "(P256MixedAlgebra.calculate integers left right)."
        )
        text += f"  {name} : {expression}\n"
    text += (
        "\ndef safeCheck (left right : Point Nat) : Bool :=\n"
        "  let n := P256MixedAlgebra.calculate integers left right\n"
        "  decide (" + " ∧\n    ".join(c for _, c in gates) + ")\n\n"
        "theorem safe_check_exact (left right : Point Nat) : "
        "safeCheck left right = true ↔ Safe left right := by\n"
        "  simp only [safeCheck, decide_eq_true_eq]\n  constructor\n"
        "  · rintro ⟨a, b, c, d, e, f, g⟩; exact ⟨a, b, c, d, e, f, g⟩\n"
        "  · intro h; exact ⟨" + ", ".join("h." + n for n, _ in gates) + "⟩\n\n"
        "variable {F : Type*} [Field F] [CharP F prime]\n\n"
        "theorem complete_field_trace (left right : Point Nat)\n"
        "    (leftBound : left.x < limbModulus ∧ left.y < "
        "limbModulus ∧ left.z < limbModulus)\n"
        "    (rightBound : right.x < limbModulus ∧ right.y < "
        "limbModulus ∧ right.z < limbModulus)\n"
        "    (safe : Safe left right) :\n"
        "    P256MixedAlgebra.TraceRel (fun value coordinate => "
        "(decode value : F) = coordinate)\n"
        "      (P256MixedAlgebra.calculate integers left right)\n"
        "      (P256MixedAlgebra.calculate P256DoubleField.field "
        "(P256DoubleField.decoded left) (P256DoubleField.decoded "
        "right)) := by\n"
        "  let n := P256MixedAlgebra.calculate integers left right\n"
        "  let f := P256MixedAlgebra.calculate "
        "(P256DoubleField.field (F := F)) "
        "(P256DoubleField.decoded left) (P256DoubleField.decoded "
        "right)\n"
        "  have bounds := P256MixedRaw.every_raw_value_bounded "
        "left right leftBound rightBound\n"
    )
    for name, op, *args in NODES:
        a = raw(args[0])
        fa = field(args[0])
        rewrites = [arg for arg in dict.fromkeys(args) if "." not in arg]
        if op == "square":
            expression = f"multiply {a} {a}"
            target = f"({fa}) ^ 2"
            law = f"decode_square _ {bound(args[0])}"
        elif op == "double":
            expression = f"P256RawAddition.addValue {a} {a}"
            target = f"({fa}) + ({fa})"
            law = f"decode_double _ safe.{name}"
        else:
            b, fb = raw(args[1]), field(args[1])
            function = "multiply" if op == "multiply" else "P256RawSubtraction.rawValue"
            expression = f"{function} {a} {b}"
            target = f"({fa}) {'*' if op == 'multiply' else '-'} ({fb})"
            law = (
                f"decode_multiply _ _ {bound(args[0])} {bound(args[1])}"
                if op == "multiply"
                else f"decode_subtract _ _ safe.{name}"
            )
        text += (
            f"  have {name} : (decode n.{name} : F) = f.{name} := by\n"
            f"    change decode ({expression}) = {target}\n"
            f"    rw [{', '.join([law, *rewrites])}]\n"
        )
    text += "  exact ⟨" + ", ".join(n[0] for n in NODES) + "⟩\n\n"
    text += (
        "theorem complete_field_output (left right : Point Nat)\n"
        "    (leftBound : left.x < limbModulus ∧ left.y < "
        "limbModulus ∧ left.z < limbModulus)\n"
        "    (rightBound : right.x < limbModulus ∧ right.y < "
        "limbModulus ∧ right.z < limbModulus) (safe : Safe left "
        "right) :\n"
        "    PointRel (fun value coordinate => (decode value : F) = coordinate)\n"
        "      (P256MixedAlgebra.result (P256MixedAlgebra.calculate "
        "integers left right))\n"
        "      (P256MixedAlgebra.result (P256MixedAlgebra.calculate "
        "P256DoubleField.field (P256DoubleField.decoded left) "
        "(P256DoubleField.decoded right))) :=\n"
        "  P256MixedAlgebra.result_related _ _ _ "
        "(complete_field_trace left right leftBound rightBound "
        "safe)\n\n"
        "end Cryptopals.P256MixedField\n"
    )
    return text


def main() -> None:
    (ROOT / "lean/P256MixedField.lean").write_text(
        render(), encoding="utf-8", newline="\n"
    )
    print("Generated all seven range gates and eighteen decoded operations")


if __name__ == "__main__":
    entrypoint(main)
