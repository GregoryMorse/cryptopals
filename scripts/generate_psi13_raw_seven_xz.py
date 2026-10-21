"""Check the unreduced seventh Jacobian X/Z coordinates operation by operation."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.schoof import _TorsionRing  # noqa: E402
from generate_psi13_scan import lean_pair  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi13RawSevenXZ"
DATA = f"Cryptopals.{PREFIX}Data"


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
    ring = _TorsionRing(FIELD, -95051, 11279326, (0,) * 256 + (1,))
    origin = (ring.x, ring.y, ring.one)
    two = ring.double(origin)
    three = ring.add_points(origin, two)
    four = ring.double(two)
    seven = ring.add_points(three, four)
    values = {}
    checks = []

    def product(name, left, right, a, b):
        value = ring.mul(a, b)
        values[name] = value
        checks.append((name, f"pairMul {left} {right}",
                       len(a[0]) * len(b[0]) + len(a[1]) * len(b[1])))
        return value

    def subtraction(name, left, right, a, b):
        value = ring.sub(a, b)
        values[name] = value
        checks.append((name, f"pairSub {left} {right}", 0))
        return value

    def scaling(name, scalar, source, value):
        result = ring.scale(value, scalar)
        values[name] = result
        checks.append((name, f"pairScale {scalar} {source}", 0))
        return result

    z1_sq = product("z1Sq", "three.z", "three.z", three[2], three[2])
    z2_sq = product("z2Sq", "four.z", "four.z", four[2], four[2])
    z1_cube = product("z1Cube", "three.z", "z1Sq", three[2], z1_sq)
    z2_cube = product("z2Cube", "four.z", "z2Sq", four[2], z2_sq)
    u1 = product("u1", "three.x", "z2Sq", three[0], z2_sq)
    u2 = product("u2", "four.x", "z1Sq", four[0], z1_sq)
    s1 = product("s1", "three.y", "z2Cube", three[1], z2_cube)
    s2 = product("s2", "four.y", "z1Cube", four[1], z1_cube)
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
    hz1 = product("hz1", "h", "three.z", h, three[2])
    z3 = product("z3", "hz1", "four.z", hz1, four[2])
    if x3 != seven[0] or z3 != seven[2]:
        raise ArithmeticError("computed seventh X/Z differ from raw addition")
    from Python.Set8.division_polynomials import division_polynomial  # noqa: E402
    from Python.Set8.schoof import _TorsionComponent  # noqa: E402
    quotient = _TorsionComponent(
        FIELD, -95051, 11279326,
        division_polynomial(13, -95051, 11279326, FIELD),
    )
    qo = (quotient.x, quotient.y, quotient.one)
    qt = quotient.double(qo)
    qthree = quotient.add_points(qo, qt)
    qfour = quotient.double(qt)
    qseven = quotient.add_points(qthree, qfour)
    if x3 != qseven[0] or z3 != qseven[2]:
        raise ArithmeticError("raw seventh X/Z differ from quotient proposal")
    data = (
        "import SchoofPsi13ScalarData\n\n"
        "/-! Untrusted intermediate arrays for unreduced 3P + 4P X/Z. -/\n"
        f"namespace {DATA}\n\n"
        + "\n".join(
            f"def {name} : Cryptopals.SchoofTorsionRing.Pair (List Int) := "
            f"{lean_pair(value)}"
            for name, value in values.items()
        )
        + f"\n\nend {DATA}\n"
    )
    save(LEAN / f"{PREFIX}Data.lean", data, args.check_lean)
    modules = [f"{PREFIX}Data"]
    for index, (name, operation, cost) in enumerate(checks):
        module = f"{PREFIX}Step{index}"
        content = (
            "import SchoofPsi13RawSource\n"
            f"import {PREFIX}Data\n\n"
            f"namespace Cryptopals.{module}\n"
            "open Cryptopals.SchoofPsi13RawSource\n"
            "open Cryptopals.SchoofPsi13ScalarData (three four)\n"
            f"open {DATA}\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            f"theorem checked : {operation} = {name} := by\n"
            "  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel\n\n"
            f"end Cryptopals.{module}\n"
        )
        save(LEAN / f"{module}.lean", content, args.check_lean)
        modules.append(module)
    final_module = f"{PREFIX}Final"
    rewrites = ",\n    ".join(
        f"Cryptopals.{PREFIX}Step{i}.checked" for i in range(len(checks))
    )
    final = (
        "".join(f"import {module}\n" for module in modules[1:])
        + "\n"
        f"namespace Cryptopals.{final_module}\n"
        "open Cryptopals.SchoofPsi13RawSource\n"
        "open Cryptopals.SchoofPsi13ScalarData (three four seven)\n"
        f"open {DATA}\n\n"
        "theorem seventh_x : (sourceAddDistinct three four).x = seven.x := by\n"
        "  simp only [sourceAddDistinct, Id.run]\n"
        f"  simp only [{rewrites}]\n"
        "  rfl\n\n"
        "theorem seventh_z : (sourceAddDistinct three four).z = seven.z := by\n"
        "  simp only [sourceAddDistinct, Id.run]\n"
        f"  simp only [{rewrites}]\n"
        "  rfl\n\n"
        f"end Cryptopals.{final_module}\n"
    )
    save(LEAN / f"{final_module}.lean", final, args.check_lean)
    modules.append(final_module)
    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    for module in modules:
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in lake_content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {module}")
            lake_content += "\n" + block
        if module.startswith(f"{PREFIX}Step"):
            index = int(module.removeprefix(f"{PREFIX}Step"))
            if checks[index][2] > 400:
                segment = lake_content.split(block, 1)[1].split(
                    "[[lean_lib]]", 1
                )[0]
                memory = 4096 if checks[index][2] > 1000 else 3072
                cap = f'moreLeanArgs = ["-M", "{memory}"]\n'
                if cap not in segment:
                    if args.check_lean:
                        raise SystemExit(f"Missing {memory} MB cap: {module}")
                    previous = 'moreLeanArgs = ["-M", "3072"]\n'
                    if previous in segment:
                        lake_content = lake_content.replace(
                            block + previous, block + cap
                        )
                    else:
                        lake_content = lake_content.replace(block, block + cap)
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print(f"Generated {len(checks)} unreduced seventh X/Z checks")


if __name__ == "__main__":
    main()
