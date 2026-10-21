"""Generate isolated Lean checks for the single Psi-13 Jacobian addition."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial  # noqa: E402
from Python.Set8.schoof import _TorsionComponent  # noqa: E402
from generate_psi13_scan import lean_pair  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933


def save(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    ring = _TorsionComponent(
        FIELD, -95051, 11279326,
        division_polynomial(13, -95051, 11279326, FIELD),
    )
    first, second = ring.frobenius_points(FIELD)
    total = ring.add_points(first, second)
    values: dict[str, tuple[tuple[int, ...], tuple[int, ...]]] = {}
    checks: list[tuple[str, str, int]] = []

    def product(name: str, left: str, right: str,
                a: tuple[tuple[int, ...], tuple[int, ...]],
                b: tuple[tuple[int, ...], tuple[int, ...]]):
        value = ring.mul(a, b)
        values[name] = value
        checks.append((name, f"pairMul {left} {right}",
                       len(a[0]) * len(b[0]) + len(a[1]) * len(b[1])))
        return value

    def subtraction(name: str, left: str, right: str,
                    a: tuple[tuple[int, ...], tuple[int, ...]],
                    b: tuple[tuple[int, ...], tuple[int, ...]]):
        value = ring.sub(a, b)
        values[name] = value
        checks.append((name, f"pairSub {left} {right}", 0))
        return value

    def scaling(name: str, scalar: int, source: str,
                value: tuple[tuple[int, ...], tuple[int, ...]]):
        result = ring.scale(value, scalar)
        values[name] = result
        checks.append((name, f"pairScale {scalar} {source}", 0))
        return result

    z1_sq = product("z1Sq", "firstZ", "firstZ", first[2], first[2])
    z2_sq = product("z2Sq", "secondZ", "secondZ", second[2], second[2])
    z1_cube = product("z1Cube", "firstZ", "z1Sq", first[2], z1_sq)
    z2_cube = product("z2Cube", "secondZ", "z2Sq", second[2], z2_sq)
    u1 = product("u1", "firstX", "z2Sq", first[0], z2_sq)
    u2 = product("u2", "secondX", "z1Sq", second[0], z1_sq)
    s1 = product("s1", "firstY", "z2Cube", first[1], z2_cube)
    s2 = product("s2", "secondY", "z1Cube", second[1], z1_cube)
    h = subtraction("h", "u2", "u1", u2, u1)
    r = subtraction("r", "s2", "s1", s2, s1)
    h2 = product("h2", "h", "h", h, h)
    h3 = product("h3", "h", "h2", h, h2)
    u1h2 = product("u1h2", "u1", "h2", u1, h2)
    rr = product("rr", "r", "r", r, r)
    rr_minus_h3 = subtraction("rrMinusH3", "rr", "h3", rr, h3)
    two_u1h2 = scaling("twoU1H2", 2, "u1h2", u1h2)
    x3 = subtraction("x3", "rrMinusH3", "twoU1H2",
                     rr_minus_h3, two_u1h2)
    u1h2_minus_x3 = subtraction("u1h2MinusX3", "u1h2", "x3",
                               u1h2, x3)
    r_times = product("rTimes", "r", "u1h2MinusX3", r, u1h2_minus_x3)
    s1h3 = product("s1h3", "s1", "h3", s1, h3)
    y3 = subtraction("y3", "rTimes", "s1h3", r_times, s1h3)
    hz1 = product("hz1", "h", "firstZ", h, first[2])
    z3 = product("z3", "hz1", "secondZ", hz1, second[2])
    if (x3, y3, z3) != total:
        raise ArithmeticError("source addition differs from trace-scan total")

    namespace = "Cryptopals.SchoofPsi13AddData"
    data = (
        "import SchoofPsi13ScanData\n\n"
        "/-! Untrusted intermediates for the single Ψ₁₃ Jacobian addition. -/\n"
        f"namespace {namespace}\n\n"
        "open Cryptopals.SchoofPsi13ScanData\n\n"
        + "\n".join(
            f"def {name} : Cryptopals.SchoofTorsionRing.Pair (List Int) := "
            f"{lean_pair(value)}"
            for name, value in values.items()
        )
        + f"\n\nend {namespace}\n"
    )
    save(LEAN / "SchoofPsi13AddData.lean", data, args.check_lean)
    for index, (name, operation, cost) in enumerate(checks):
        module = f"SchoofPsi13AddStep{index}"
        content = (
            "import SchoofPsi13JacobianSource\n"
            "import SchoofPsi13AddData\n\n"
            "/-! One kernel-checked Ψ₁₃ Jacobian source operation. -/\n"
            f"namespace Cryptopals.{module}\n\n"
            "open Cryptopals.SchoofPsi13JacobianSource\n"
            "open Cryptopals.SchoofPsi13ScanData\n"
            f"open {namespace}\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            f"theorem checked : {operation} = {name} := by\n"
            "  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel\n\n"
            f"end Cryptopals.{module}\n"
        )
        save(LEAN / f"{module}.lean", content, args.check_lean)
    imports = "".join(f"import SchoofPsi13AddStep{i}\n"
                      for i in range(len(checks)))
    rewrites = ",\n    ".join(
        f"Cryptopals.SchoofPsi13AddStep{i}.checked"
        for i in range(len(checks))
    )
    final = (
        imports + "\n"
        "/-! The checked source addition is the proposed trace-scan point. -/\n"
        "namespace Cryptopals.SchoofPsi13AddFinal\n\n"
        "open Cryptopals.SchoofPsi13JacobianSource\n"
        f"open {namespace}\n\n"
        "theorem source_add_checked :\n"
        "    sourceAddDistinct first second = ⟨x3, y3, z3⟩ := by\n"
        "  simp only [sourceAddDistinct, Id.run, first, second]\n"
        f"  rw [{rewrites}]\n"
        "  rfl\n\n"
        "theorem matches_scan : sourceAddDistinct first second = total := by\n"
        "  rw [source_add_checked]\n"
        "  rfl\n\n"
        "end Cryptopals.SchoofPsi13AddFinal\n"
    )
    save(LEAN / "SchoofPsi13AddFinal.lean", final, args.check_lean)
    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    for name in ["SchoofPsi13AddData", *[f"SchoofPsi13AddStep{i}"
                 for i in range(len(checks))], "SchoofPsi13AddFinal"]:
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in lake_content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {name}")
            lake_content += "\n" + block
            if name.startswith("SchoofPsi13AddStep"):
                index = int(name.removeprefix("SchoofPsi13AddStep"))
                if checks[index][2] > 1000:
                    lake_content += 'moreLeanArgs = ["-M", "4096"]\n'
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print(f"Generated {len(checks)} checked Psi-13 Jacobian operations")


if __name__ == "__main__":
    main()
