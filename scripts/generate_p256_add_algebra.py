"""Render the ordered, source-checked arithmetic DAG for full addition."""

from __future__ import annotations

from _common import ROOT, entrypoint

NODES = (
    ("z2sqr", "square", "right.z"),
    ("z2cub", "multiply", "z2sqr", "right.z"),
    ("s1", "multiply", "z2cub", "left.y"),
    ("z1sqr", "square", "left.z"),
    ("z1cub", "multiply", "z1sqr", "left.z"),
    ("s2", "multiply", "z1cub", "right.y"),
    ("r", "subtract", "s2", "s1"),
    ("u1", "multiply", "z2sqr", "left.x"),
    ("u2", "multiply", "z1sqr", "right.x"),
    ("h", "subtract", "u2", "u1"),
    ("rsqr", "square", "r"),
    ("hsqr", "square", "h"),
    ("hcub", "multiply", "hsqr", "h"),
    ("s1hcub", "multiply", "hcub", "s1"),
    ("z12", "multiply", "left.z", "right.z"),
    ("zout", "multiply", "z12", "h"),
    ("v", "multiply", "hsqr", "u1"),
    ("v2", "double", "v"),
    ("xpartial", "subtract", "rsqr", "v2"),
    ("xout", "subtract", "xpartial", "hcub"),
    ("delta", "subtract", "v", "xout"),
    ("rtmp", "multiply", "delta", "r"),
    ("yout", "subtract", "rtmp", "s1hcub"),
)


def render() -> str:
    text = (
        "import P256PointAlgebra\n\nset_option autoImplicit false\n\n"
        "/-! All twenty-three ordered arithmetic nodes in the full-add body.\n"
        "Regeneration: python scripts/generate_p256_add_algebra.py. -/\n"
        "namespace Cryptopals.P256AddAlgebra\n\nopen P256PointAlgebra\n\n"
        "structure Trace (V : Type*) where\n"
    )
    text += "".join(f"  {n[0]} : V\n" for n in NODES)
    text += (
        "\ndef calculate {V : Type*} (ops : Ops V) (left right : "
        "Point V) : Trace V :=\n"
    )
    text += "".join(
        f"  let {name} := ops.{operation} {' '.join(args)}\n"
        for name, operation, *args in NODES
    )
    text += "  ⟨" + ", ".join(n[0] for n in NODES) + "⟩\n\n"
    text += (
        "def result {V : Type*} (trace : Trace V) : Point V := "
        "⟨trace.xout, trace.yout, trace.zout⟩\n\n"
    )
    text += (
        "structure TraceRel {V W : Type*} (relation : V → W → "
        "Prop) (left : Trace V) (right : Trace W) : Prop where\n"
    )
    text += "".join(f"  {n[0]} : relation left.{n[0]} right.{n[0]}\n" for n in NODES)
    text += (
        "\ntheorem calculate_related {V W : Type*} (relation : V "
        "→ W → Prop) (ops : Ops V) (other : Ops W)\n"
        "    (laws : OpRel relation ops other) (left right : "
        "Point V) (otherLeft otherRight : Point W)\n"
        "    (leftRel : PointRel relation left otherLeft) "
        "(rightRel : PointRel relation right otherRight) :\n"
        "    TraceRel relation (calculate ops left right) "
        "(calculate other otherLeft otherRight) := by\n"
        "  let a := calculate ops left right\n  let b := "
        "calculate other otherLeft otherRight\n"
    )
    projections = {"x": "1", "y": "2.1", "z": "2.2"}
    for name, operation, *args in NODES:
        proofs = []
        for arg in args:
            if "." in arg:
                point, coord = arg.split(".")
                proofs.append(point + "Rel." + projections[coord])
            else:
                proofs.append(arg)
        count = 4 if len(args) == 2 else 2
        text += (
            f"  have {name} : relation a.{name} b.{name} := laws.{operation} "
            f"{' '.join(['_'] * count)} {' '.join(proofs)}\n"
        )
    text += "  exact ⟨" + ", ".join(n[0] for n in NODES) + "⟩\n\n"
    text += (
        "theorem result_related {V W : Type*} (relation : V → W "
        "→ Prop) (left : Trace V) (right : Trace W)\n"
        "    (related : TraceRel relation left right) : PointRel "
        "relation (result left) (result right) :=\n"
        "  ⟨related.xout, related.yout, related.zout⟩\n\nend "
        "Cryptopals.P256AddAlgebra\n"
    )
    return text


def main() -> None:
    (ROOT / "lean/P256AddAlgebra.lean").write_text(
        render(), encoding="utf-8", newline="\n"
    )
    print("Generated the twenty-three-node full-addition arithmetic program")


if __name__ == "__main__":
    entrypoint(main)
