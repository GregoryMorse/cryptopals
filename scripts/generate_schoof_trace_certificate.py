"""Propose a finite projective Schoof trace circuit for Lean verification.

Every primitive operation and every proposed Z inverse is checked by Lean.
The generator rejects paths with nonunit denominators; exceptional paths
require their own branch certificates rather than an assumed inverse.
Primitive batches use a 2 GiB Lean cap for doubling and 4 GiB for addition;
the published nineteen-torsion addition benchmark exceeds even 2 GiB for
a single identity, so the larger cap is an explicit measured exception.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial, gcd  # noqa: E402
from Python.Set8.schoof import (  # noqa: E402
    _polynomial_inverse_mod,
    _TorsionComponent,
    _TorsionRing,
)

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933


def lean_list(values: tuple[int, ...]) -> str:
    return "[" + ", ".join(map(str, values)) + "]"


def lean_pair(value: tuple) -> str:
    return f"⟨{lean_list(value[0])}, {lean_list(value[1])}⟩"


def lean_point(point: tuple) -> str:
    return "⟨" + ", ".join(lean_pair(value) for value in point) + "⟩"


@dataclass(frozen=True)
class Operation:
    name: str
    kind: str
    left: str
    right: str | None
    scalar: int
    family: str


class Circuit:
    def __init__(self, ell: int, trace: int, kernel_batch_size: int = 1) -> None:
        if kernel_batch_size < 1:
            raise ValueError("kernel_batch_size must be positive")
        self.ell, self.trace = ell, trace
        self.kernel_batch_size = kernel_batch_size
        self.prefix = f"SchoofPsi{ell}"
        self.j = f"Cryptopals.{self.prefix}JacobianSource"
        self.s = f"Cryptopals.{self.prefix}ScalarData"
        self.ring = _TorsionComponent(
            FIELD,
            -95051,
            11279326,
            division_polynomial(ell, -95051, 11279326, FIELD),
        )
        first, second = self.ring.frobenius_points(FIELD)
        self.points = {
            "origin": (self.ring.x, self.ring.y, self.ring.one),
            "first": first,
            "second": second,
        }
        self.operations: list[Operation] = []
        self.outputs: dict[str, str] = {}
        self.checks: list[str] = []
        self.batch_memory: dict[str, int] = {}
        self.p = self.scalar("origin", FIELD % ell, "p")
        self.f = self.scalar("first", trace, "f")
        total = _TorsionRing.add_points(self.ring, second, self.points[self.p])
        self.points["total"] = total
        self.operations.append(Operation("total", "add", "second", self.p, 0, ""))
        if not _TorsionRing.same_point(self.ring, total, self.points[self.f]):
            raise ArithmeticError("Proposed trace fails on the full division quotient")
        for operation in self.operations:
            norm = self.ring._norm(self.points[operation.name][2])
            if gcd(norm, self.ring.polys.modulus, FIELD) != (1,):
                raise ArithmeticError(
                    f"Nonunit Z at {operation.name}; split the branch"
                )

    def scalar(self, base: str, scalar: int, family: str) -> str:
        if scalar <= 0:
            raise ValueError("This finite circuit requires nonzero scalar residues")
        current, multiple = base, 1
        for bit in bin(scalar)[3:]:
            multiple *= 2
            name = f"{family}{multiple}"
            self.points[name] = _TorsionRing.double(self.ring, self.points[current])
            self.operations.append(
                Operation(name, "double", current, None, multiple, family)
            )
            current = name
            if bit == "1":
                multiple += 1
                name = f"{family}{multiple}"
                self.points[name] = _TorsionRing.add_points(
                    self.ring, self.points[base], self.points[current]
                )
                self.operations.append(
                    Operation(name, "add", base, current, multiple, family)
                )
                current = name
        reference = _TorsionRing.scale_point(self.ring, self.points[base], scalar)
        if not _TorsionRing.same_point(self.ring, reference, self.points[current]):
            raise ArithmeticError("Circuit differs from the manual scalar reference")
        return current

    def expr(self, name: str) -> str:
        namespace = self.j if name in ("origin", "first", "second", "total") else self.s
        return f"{namespace}.{name}"

    def emit(self, name: str, source: str) -> None:
        self.outputs[self.prefix + name] = source

    def module(self, name: str, imports: list[str], body: str) -> None:
        full = self.prefix + name
        self.outputs[full] = (
            "".join(f"import {item}\n" for item in imports)
            + f"\nnamespace Cryptopals.{full}\n"
            + "set_option maxRecDepth 32768\nset_option maxHeartbeats 0\n\n"
            + body
            + f"\nend Cryptopals.{full}\n"
        )

    def primitive_certificates(
        self, prefix: str, data: str, checks: list[tuple[str, str]], memory_mib: int
    ) -> tuple[list[str], list[str]]:
        """Keep every identity while sharing compiler/import cost in batches."""
        imports, rewrites = [], []
        if self.kernel_batch_size == 1:
            # Preserve the existing nineteen-torsion source and cached modules.
            for index, (name, expr) in enumerate(checks):
                module = prefix + f"Step{index}"
                self.module(
                    module,
                    [self.prefix + prefix + "Data"],
                    f"theorem checked : {expr} = {data}.{name} := by\n"
                    "  apply Cryptopals.SchoofTorsionRing.Pair.ext"
                    " <;> decide +kernel\n",
                )
                full = self.prefix + module
                self.checks.append(full)
                imports.append(full)
                rewrites.append(f"Cryptopals.{full}.checked")
            return imports, rewrites
        for start in range(0, len(checks), self.kernel_batch_size):
            chunk = checks[start : start + self.kernel_batch_size]
            module = prefix + f"Batch{start // self.kernel_batch_size}"
            fields = "\n".join(
                f"  step{start + offset} : {expr} = {data}.{name}"
                for offset, (name, expr) in enumerate(chunk)
            )
            proofs = "\n".join(
                "  · apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel"
                for _ in chunk
            )
            self.module(
                module,
                [self.prefix + prefix + "Data"],
                "structure Certificate : Prop where\n"
                + fields
                + "\n\ntheorem checked : Certificate := by\n  constructor\n"
                + proofs
                + "\n",
            )
            full = self.prefix + module
            self.batch_memory[full] = memory_mib
            self.checks.append(full)
            imports.append(full)
            rewrites.extend(
                f"Cryptopals.{full}.checked.step{start + offset}"
                for offset in range(len(chunk))
            )
        return imports, rewrites

    def primitives(self, operation: Operation) -> None:
        """Mirror the literal short-Weierstrass Jacobian source formulas."""
        title = operation.name[0].upper() + operation.name[1:]
        prefix = f"Circuit{title}"
        data = f"Cryptopals.{self.prefix}{prefix}Data"
        values: dict[str, tuple] = {}
        checks: list[tuple[str, str]] = []

        def primitive(
            name: str,
            kind: str,
            left: str,
            a: tuple,
            right: str = "",
            b: tuple = (),
            scalar: int = 0,
        ) -> tuple:
            if kind == "Scale":
                value = self.ring.scale(a, scalar)
                expression = f"{self.j}.pairScale {scalar} {left}"
            else:
                value = getattr(self.ring, kind.lower())(a, b)
                expression = f"{self.j}.pair{kind} {left} {right}"
            values[name] = value
            checks.append((name, expression))
            return value

        def mul(name: str, left: str, a: tuple, right: str, b: tuple) -> tuple:
            return primitive(name, "Mul", left, a, right, b)

        def sub(name: str, left: str, a: tuple, right: str, b: tuple) -> tuple:
            return primitive(name, "Sub", left, a, right, b)

        def scale(name: str, scalar: int, left: str, a: tuple) -> tuple:
            return primitive(name, "Scale", left, a, scalar=scalar)

        left, p = self.expr(operation.left), self.points[operation.left]
        if operation.kind == "double":
            xx = mul("xx", f"{left}.x", p[0], f"{left}.x", p[0])
            yy = mul("yy", f"{left}.y", p[1], f"{left}.y", p[1])
            yyyy = mul("yyyy", f"{data}.yy", yy, f"{data}.yy", yy)
            xyy = mul("xyy", f"{left}.x", p[0], f"{data}.yy", yy)
            s = scale("s", 4, f"{data}.xyy", xyy)
            z2 = mul("z2", f"{left}.z", p[2], f"{left}.z", p[2])
            z4 = mul("z4", f"{data}.z2", z2, f"{data}.z2", z2)
            az4 = mul("az4", f"{self.j}.curveA", self.ring.a, f"{data}.z4", z4)
            three = scale("threeXX", 3, f"{data}.xx", xx)
            m = primitive("m", "Add", f"{data}.threeXX", three, f"{data}.az4", az4)
            mm = mul("mm", f"{data}.m", m, f"{data}.m", m)
            twos = scale("twoS", 2, f"{data}.s", s)
            x3 = sub("x3", f"{data}.mm", mm, f"{data}.twoS", twos)
            sx3 = sub("sx3", f"{data}.s", s, f"{data}.x3", x3)
            mx = mul("mx", f"{data}.m", m, f"{data}.sx3", sx3)
            eight = scale("eightYYYY", 8, f"{data}.yyyy", yyyy)
            y3 = sub("y3", f"{data}.mx", mx, f"{data}.eightYYYY", eight)
            yz = mul("yz", f"{left}.y", p[1], f"{left}.z", p[2])
            z3 = scale("z3", 2, f"{data}.yz", yz)
            expression = f"sourceDouble curveA {left}"
            source = "sourceDouble"
        else:
            assert operation.right is not None
            right, q = self.expr(operation.right), self.points[operation.right]
            z1sq = mul("z1sq", f"{left}.z", p[2], f"{left}.z", p[2])
            z2sq = mul("z2sq", f"{right}.z", q[2], f"{right}.z", q[2])
            z1cube = mul("z1cube", f"{left}.z", p[2], f"{data}.z1sq", z1sq)
            z2cube = mul("z2cube", f"{right}.z", q[2], f"{data}.z2sq", z2sq)
            u1 = mul("u1", f"{left}.x", p[0], f"{data}.z2sq", z2sq)
            u2 = mul("u2", f"{right}.x", q[0], f"{data}.z1sq", z1sq)
            s1 = mul("s1", f"{left}.y", p[1], f"{data}.z2cube", z2cube)
            s2 = mul("s2", f"{right}.y", q[1], f"{data}.z1cube", z1cube)
            h = sub("h", f"{data}.u2", u2, f"{data}.u1", u1)
            r = sub("r", f"{data}.s2", s2, f"{data}.s1", s1)
            h2 = mul("h2", f"{data}.h", h, f"{data}.h", h)
            h3 = mul("h3", f"{data}.h", h, f"{data}.h2", h2)
            u1h2 = mul("u1h2", f"{data}.u1", u1, f"{data}.h2", h2)
            rr = mul("rr", f"{data}.r", r, f"{data}.r", r)
            rrh3 = sub("rrH3", f"{data}.rr", rr, f"{data}.h3", h3)
            twice = scale("twoU1H2", 2, f"{data}.u1h2", u1h2)
            x3 = sub("x3", f"{data}.rrH3", rrh3, f"{data}.twoU1H2", twice)
            ux = sub("u1h2X3", f"{data}.u1h2", u1h2, f"{data}.x3", x3)
            rx = mul("rtimes", f"{data}.r", r, f"{data}.u1h2X3", ux)
            sh = mul("s1h3", f"{data}.s1", s1, f"{data}.h3", h3)
            y3 = sub("y3", f"{data}.rtimes", rx, f"{data}.s1h3", sh)
            hz = mul("hz1", f"{data}.h", h, f"{left}.z", p[2])
            z3 = mul("z3", f"{data}.hz1", hz, f"{right}.z", q[2])
            expression = f"sourceAddDistinct {left} {right}"
            source = "sourceAddDistinct"
        if (x3, y3, z3) != self.points[operation.name]:
            raise ArithmeticError(f"Primitive formulas disagree at {operation.name}")
        self.module(
            prefix + "Data",
            [self.prefix + "ScalarData"],
            "\n".join(
                f"def {name} : Cryptopals.SchoofTorsionRing.Pair (List Int) := "
                f"{lean_pair(value)}"
                for name, value in values.items()
            ),
        )
        imports, certificates = self.primitive_certificates(
            prefix, data, checks, 4096 if operation.kind == "add" else 2048
        )
        rewrites = ",\n    ".join(certificates)
        self.module(
            prefix + "Final",
            imports,
            f"open {self.j}\n\ntheorem checked : {expression} =\n"
            f"    {self.expr(operation.name)} := by\n"
            f"  simp only [{source}, Id.run]\n  rw [{rewrites}]\n  rfl\n",
        )

    def data(self) -> None:
        scan_points = {
            name: self.points[name] for name in ("origin", "first", "second", "total")
        }
        scan_points["lhs"] = self.points[self.p]
        scan_points["rhs"] = self.points[self.f]
        body = "\n".join(
            f"def {name}{axis} : Cryptopals.SchoofTorsionRing.Pair (List Int) := "
            f"{lean_pair(value)}"
            for name, point in scan_points.items()
            for axis, value in zip("XYZ", point, strict=True)
        )
        total, rhs = self.points["total"], self.points[self.f]
        mul = self.ring.mul
        tz2, rz2 = mul(total[2], total[2]), mul(rhs[2], rhs[2])
        tz3, rz3 = mul(tz2, total[2]), mul(rz2, rhs[2])
        values = {
            "totalZSquared": tz2,
            "rhsZSquared": rz2,
            "totalZCubed": tz3,
            "rhsZCubed": rz3,
            "xLeft": mul(total[0], rz2),
            "xRight": mul(rhs[0], tz2),
            "yLeft": mul(total[1], rz3),
            "yRight": mul(rhs[1], tz3),
        }
        body += "\n\n" + "\n".join(
            f"def {name} : Cryptopals.SchoofTorsionRing.Pair (List Int) := "
            f"{lean_pair(value)}"
            for name, value in values.items()
        )
        self.module("ScanData", ["SchoofTorsionRing"], body)
        self.module(
            "ScalarData",
            [self.prefix + "JacobianSource"],
            "\n\n".join(
                f"def {op.name} : {self.j}.SourcePoint := "
                f"{lean_point(self.points[op.name])}"
                for op in self.operations
                if op.name != "total"
            ),
        )
        cross = [
            ("total_z_squared", "pairMul totalZ totalZ = totalZSquared"),
            ("rhs_z_squared", "pairMul rhsZ rhsZ = rhsZSquared"),
            ("total_z_cubed", "pairMul totalZSquared totalZ = totalZCubed"),
            ("rhs_z_cubed", "pairMul rhsZSquared rhsZ = rhsZCubed"),
            ("x_left", "pairMul totalX rhsZSquared = xLeft"),
            ("x_right", "pairMul rhsX totalZSquared = xRight"),
            ("y_left", "pairMul totalY rhsZCubed = yLeft"),
            ("y_right", "pairMul rhsY totalZCubed = yRight"),
            ("x_agrees", "xLeft = xRight"),
            ("y_agrees", "yLeft = yRight"),
        ]
        for index, (name, proposition) in enumerate(cross):
            module = f"ScanCross{index}"
            self.module(
                module,
                [self.prefix + "ScanData", self.prefix + "FastPair"],
                f"open Cryptopals.{self.prefix}ScanData\n"
                f"open Cryptopals.{self.prefix}FastPair (pairMul)\n\n"
                f"theorem {name} : {proposition} := by\n"
                "  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel\n",
            )

    def units(self) -> list[str]:
        modules = []
        values = {
            op.name: (self.points[op.name][2], f"{self.expr(op.name)}.z")
            for op in self.operations
        }
        values["rhs"] = (
            self.points[self.f][2],
            f"Cryptopals.{self.prefix}ScanData.rhsZ",
        )
        for name, (value, expression) in values.items():
            norm = self.ring._norm(value)
            norm_inverse = _polynomial_inverse_mod(norm, self.ring.polys.modulus, FIELD)
            inverse = self.ring.mul(
                (value[0], self.ring.polys.neg(value[1])), (norm_inverse, ())
            )
            if self.ring.mul(value, inverse) != self.ring.one:
                raise ArithmeticError(f"Incorrect proposed Z inverse at {name}")
            module = name[0].upper() + name[1:] + "ZUnit"
            self.module(
                module,
                [self.prefix + "ScalarData", self.prefix + "FastPair"],
                "def value : Cryptopals.SchoofTorsionRing.Pair (List Int) := "
                f"{expression}\n\n"
                "def inverse : Cryptopals.SchoofTorsionRing.Pair (List Int) := "
                f"{lean_pair(inverse)}\n\n"
                f"theorem checked : Cryptopals.{self.prefix}FastPair.pairMul "
                "value inverse = ⟨[1], []⟩ := by\n"
                "  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel\n",
            )
            modules.append(self.prefix + module)
            self.checks.append(self.prefix + module)
        return modules

    def semantics(self, units: list[str]) -> None:
        for suffix in (
            "JacobianSource",
            "JacobianMeaning",
            "SourceDoubleHost",
            "SourceAddHost",
            "PowerBridge",
            "SecondPowerBridge",
            "ScanBaseCross",
            "FirstPointMeaning",
            "SecondPointMeaning",
            "SourcePointBridge",
        ):
            source = (LEAN / f"SchoofPsi17{suffix}.lean").read_text(encoding="utf-8")
            source = source.replace("SchoofPsi17", self.prefix)
            source = source.replace("(17 : ℤ)", f"({self.ell} : ℤ)")
            source = source.replace(
                "seventeenth", "nineteenth" if self.ell == 19 else f"{self.ell}th"
            )
            source = source.replace("Psi-17", f"Psi-{self.ell}")
            self.emit(suffix, source)
        source = (LEAN / "SchoofPsi17UnitMeaning.lean").read_text(encoding="utf-8")
        body = source[source.index("namespace Cryptopals.SchoofPsi17UnitMeaning") :]
        self.emit(
            "UnitMeaning",
            "".join(f"import {name}\n" for name in units)
            + f"import {self.prefix}JacobianMeaning\n\n"
            + body.replace("SchoofPsi17", self.prefix),
        )
        source = (LEAN / "SchoofPsi17ScanMeaning.lean").read_text(encoding="utf-8")
        source = source.replace("SchoofPsi17", self.prefix)
        source = source.replace("FirstThirteen", "Rhs").replace("thirteen", "rhs")
        source = source.replace("Psi-17", f"Psi-{self.ell}")
        self.emit("ScanMeaning", source)
        self.checks.extend(self.prefix + f"ScanCross{i}" for i in range(10))

    def host_path(self) -> None:
        imports = [
            self.prefix + "SourceDoubleHost",
            self.prefix + "SourceAddHost",
            self.prefix + "UnitMeaning",
        ]
        imports += [
            self.prefix + "Circuit" + op.name[0].upper() + op.name[1:] + "Final"
            for op in self.operations
        ]
        lines = [
            f"open {self.j}",
            f"open Cryptopals.{self.prefix}JacobianMeaning",
            "",
            f"private abbrev field : ℕ := {FIELD}",
            "",
        ]
        for op in self.operations:
            title = op.name[0].upper() + op.name[1:]
            output, left = self.expr(op.name), self.expr(op.left)
            right = self.expr(op.right) if op.right else ""
            operation = (
                f"doubleHost (hom (-95051 : ZMod field))\n"
                f"        (denotePoint hom x y {left})"
                if op.kind == "double"
                else f"addHost (hom (-95051 : ZMod field))\n"
                f"        (denotePoint hom x y {left})\n"
                f"        (denotePoint hom x y {right})"
            )
            checker = "SourceDoubleHost" if op.kind == "double" else "SourceAddHost"
            arguments = (
                f"{left} {output}"
                if op.kind == "double"
                else f"{left} {right} {output}"
            )
            lines += [
                f"theorem {op.name}_is_host_{op.kind}",
                "    {K : Type*} [Field K] [DecidableEq K]",
                "    (hom : ZMod field →+* K) (x y : K)",
                f"    (root : Cryptopals.{self.prefix}FastProof.polynomial"
                ".eval₂ hom x = 0)",
                "    (curve : y * y =",
                "      (Cryptopals.SchoofTorsionRing.fromCoefficients",
                "        (Cryptopals.SchoofIntBridge.castCoefficients field",
                f"          Cryptopals.{self.prefix}FastPair.cubic)).eval₂ hom x) :",
                f"    denotePoint hom x y {output} =",
                f"      Cryptopals.SchoofProjective.{operation} := by",
                f"  have finite : (denotePoint hom x y {output}).z ≠ 0 := by",
                "    change Cryptopals.SchoofIntegerCertificate.integerPairAt "
                "field hom x y",
                f"      Cryptopals.{self.prefix}{title}ZUnit.value ≠ 0",
                f"    exact Cryptopals.{self.prefix}UnitMeaning."
                "nonzero_of_checked_inverse",
                f"      hom x y _ _ root curve Cryptopals.{self.prefix}{title}"
                "ZUnit.checked",
                f"  exact Cryptopals.{self.prefix}{checker}."
                f"checked_{op.kind}_is_host_at_root",
                f"    hom x y root curve {arguments}",
                f"    Cryptopals.{self.prefix}Circuit{title}Final.checked finite",
                "",
            ]
        self.module("HostPath", imports, "\n".join(lines))

    def geometric(self) -> None:
        """Compose the checked host operations as actual certified group points."""
        p = self.prefix
        lines = [
            "open Cryptopals.QuadraticTwistCount",
            "open Cryptopals.SchoofProjective",
            "open Cryptopals.SchoofProjectiveGroup",
            "open Cryptopals.SchoofProjectiveScale",
            f"open Cryptopals.{p}JacobianMeaning",
            "",
            f"private abbrev field : ℕ := {FIELD}",
            "private instance : Fact (Nat.Prime field) :=",
            "  ⟨by simpa [field] using "
            "Cryptopals.PrattField.published_field_prime_literal⟩",
            "private abbrev W : WeierstrassCurve (ZMod field) :=",
            "  Cryptopals.SchoofTorsionRing.shortCurve",
            "    (-95051 : ZMod field) (11279326 : ZMod field)",
            "",
            "theorem geometric_scan_on_classical_root",
            "    {K : Type*} [Field K] [DecidableEq K]",
            "    [Algebra (ZMod field) K] [CharP K field]",
            "    [(shortCurve ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]",
            "    (x y : K)",
            "    (point : (shortCurve ((-95051 : ℤ) : K)",
            "      ((11279326 : ℤ) : K)).Nonsingular x y)",
            f"    (root : ((W.preΨ ({self.ell} : ℤ)).map",
            "      (algebraMap (ZMod field) K)).eval x = 0)",
            "    (curve : y ^ 2 = x ^ 3 +",
            "      (algebraMap (ZMod field) K) (-95051 : ZMod field) * x +",
            "        (algebraMap (ZMod field) K) (11279326 : ZMod field)) :",
            "    ∃ first : (shortCurve ((-95051 : ℤ) : K)",
            "        ((11279326 : ℤ) : K)).Nonsingular (x ^ field) (y ^ field),",
            "      ∃ second : (shortCurve ((-95051 : ℤ) : K)",
            "        ((11279326 : ℤ) : K)).Nonsingular",
            "          (x ^ (field * field)) (y ^ (field * field)),",
            "        WeierstrassCurve.Affine.Point.some",
            "            (x ^ (field * field)) (y ^ (field * field)) second +",
            f"          {FIELD % self.ell} • "
            "WeierstrassCurve.Affine.Point.some x y point =",
            f"          {self.trace} • WeierstrassCurve.Affine.Point.some",
            "            (x ^ field) (y ^ field) first := by",
            "  let hom := algebraMap (ZMod field) K",
            "  let a : K := ((-95051 : ℤ) : K)",
            "  let b : K := ((11279326 : ℤ) : K)",
            "  have aEq : hom (-95051 : ZMod field) = a := by",
            "    simpa only [a, Int.cast_neg, Int.cast_ofNat] using",
            "      (map_intCast hom (-95051 : ℤ))",
            "  obtain ⟨first, _⟩ := "
            "Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some",
            "    (-95051) 11279326 field x y point",
            "  obtain ⟨secondRaw, _⟩ := "
            "Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some",
            "    (-95051) 11279326 field (x ^ field) (y ^ field) first",
            "  have second : (shortCurve a b).Nonsingular",
            "      (x ^ (field * field)) (y ^ (field * field)) := by",
            "    simpa only [pow_mul] using secondRaw",
            "  refine ⟨first, second, ?_⟩",
            f"  have fastRoot := Cryptopals.{p}RootBridge."
            "fast_root_of_classical hom x root",
            "  have curvePolynomial : y * y =",
            "      (Cryptopals.SchoofTorsionRing.fromCoefficients",
            "        (Cryptopals.SchoofIntBridge.castCoefficients field",
            f"          Cryptopals.{p}FastPair.cubic)).eval₂ hom x := by",
            f"    change y * y = Cryptopals.{p}PowerCompute.denote hom x",
            "      [11279326, -95051, 0, 1]",
            f"    rw [Cryptopals.{p}PowerBridge.cubic_denotation]",
            "    simpa only [pow_two] using curve",
            "  have twoNonzero : (2 : K) ≠ 0 := by",
            "    have mapped := (RingHom.injective hom).ne "
            "(by decide : (2 : ZMod field) ≠ 0)",
            "    simpa only [map_ofNat, map_zero] using mapped",
        ]
        coordinates = {
            "origin": ("x", "y", "point"),
            "first": ("(x ^ field)", "(y ^ field)", "first"),
            "second": ("(x ^ (field * field))", "(y ^ (field * field))", "second"),
        }
        group_expr = {}
        scalar = {"origin": 1, "first": 1}
        for name, (xv, yv, proof) in coordinates.items():
            group_expr[name] = f"WeierstrassCurve.Affine.Point.some {xv} {yv} {proof}"
            bridge = (
                f"Cryptopals.{p}SourcePointBridge.origin_at_root hom x y"
                if name == "origin"
                else f"Cryptopals.{p}SourcePointBridge.{name}_at_classical_root\n"
                "      hom x y root (by simpa only [pow_two] using curve)"
            )
            lines += [
                f"  let c_{name} := affineCertified a b {xv} {yv} {proof}",
                f"  have raw_{name} : c_{name}.raw = "
                f"denotePoint hom x y {self.expr(name)} := by",
                f"    change (⟨{xv}, {yv}, 1⟩ : Point K) = _",
                f"    exact ({bridge}).symm",
                f"  have d_{name} : decoded c_{name} = {group_expr[name]} :=",
                f"    decoded_affineCertified a b {xv} {yv} {proof}",
            ]
        for op in self.operations:
            if op.kind == "double":
                constructor = f"double twoNonzero c_{op.left}"
                raw = f"doubleHost a c_{op.left}.raw"
                rewrites = f"raw_{op.left}"
                decoded = f"decoded_double, d_{op.left}"
            else:
                constructor = f"add twoNonzero c_{op.left} c_{op.right}"
                raw = f"addHost a c_{op.left}.raw c_{op.right}.raw"
                rewrites = f"raw_{op.left}, raw_{op.right}"
                decoded = f"decoded_add, d_{op.left}, d_{op.right}"
            if op.name == "total":
                expression = (f"{group_expr['second']} + {FIELD % self.ell} • "
                              f"({group_expr['origin']})")
                finish = ""
            else:
                base = "origin" if op.family == "p" else "first"
                expression = f"{op.scalar} • ({group_expr[base]})"
                left_scalar = scalar[op.left]
                right_scalar = left_scalar if op.kind == "double" else scalar[op.right]
                finish = (
                    f"    all_goals simp only [show {op.scalar} = {left_scalar} + "
                    f"{right_scalar} by decide, add_nsmul, one_nsmul]\n"
                )
                scalar[op.name] = op.scalar
            lines += [
                f"  let c_{op.name} := {constructor}",
                f"  have raw_{op.name} : c_{op.name}.raw =",
                f"      denotePoint hom x y {self.expr(op.name)} := by",
                f"    change {raw} = _",
                f"    rw [{rewrites}]",
                "    simpa only [aEq] using",
                f"      (Cryptopals.{p}HostPath.{op.name}_is_host_{op.kind}",
                "        hom x y fastRoot curvePolynomial).symm",
                f"  have d_{op.name} : decoded c_{op.name} = {expression} := by",
                f"    rw [show c_{op.name} = {constructor} by rfl, {decoded}]",
                finish.rstrip(),
            ]
        lines += [
            f"  have equal : decoded c_total = decoded c_{self.f} := by",
            f"    apply (samePoint_iff_decode_eq a b c_total.raw c_{self.f}.raw",
            f"      c_total.onCurve c_{self.f}.onCurve).mp",
            f"    rw [raw_total, raw_{self.f}]",
            f"    exact Cryptopals.{p}ScanMeaning.scan_same_point_at_root",
            "      hom x y fastRoot curvePolynomial",
            f"  rw [d_total, d_{self.f}] at equal",
            "  exact equal",
            "",
        ]
        self.module(
            "GeometricScan",
            [
                p + "HostPath",
                p + "ScanMeaning",
                p + "SourcePointBridge",
                "SchoofFrobeniusPoint",
            ],
            "\n".join(lines),
        )
        replacements = {17: self.ell, 13: self.trace, 10: FIELD % self.ell}
        for suffix in (
            "FullScan",
            "MatrixIdentity",
            "FrobeniusConditional",
            "FrobeniusTrace",
            "TraceSelection",
        ):
            source = (LEAN / f"SchoofPsi17{suffix}.lean").read_text(encoding="utf-8")
            source = re.sub(
                r"(?<!\d)(17|13|10)(?!\d)",
                lambda match: str(replacements[int(match[0])]),
                source,
            )
            source = source.replace(
                "seventeen", "nineteen" if self.ell == 19 else f"prime{self.ell}"
            )
            source = source.replace("Ψ₁₇", f"Ψ_{self.ell}")
            source = source.replace("F₁₇", f"F_{self.ell}")
            if self.ell == 19:
                source = source.replace("Seventeen", "Nineteen")
            self.emit(suffix, source)

    def save(self, check: bool) -> None:
        lakefile = LEAN / "lakefile.toml"
        lake = lakefile.read_text(encoding="utf-8")
        for name, source in self.outputs.items():
            path = LEAN / f"{name}.lean"
            if check:
                if path.read_text(encoding="utf-8") != source:
                    raise SystemExit(f"Generated Lean source differs: {path}")
            elif not path.exists() or path.read_text(encoding="utf-8") != source:
                path.write_text(source, encoding="utf-8")
            block = f'[[lean_lib]]\nname = "{name}"\n'
            if block not in lake:
                if check:
                    raise SystemExit(f"Missing Lake target {name}")
                lake += "\n" + block
            if name in self.batch_memory:
                start = lake.index(block) + len(block)
                end = lake.find("[[lean_lib]]", start)
                end = len(lake) if end < 0 else end
                memory = f'weakLeanArgs = ["-M", "{self.batch_memory[name]}"]\n'
                if memory not in lake[start:end]:
                    if check:
                        raise SystemExit(f"Missing batch memory cap: {name}")
                    section = re.sub(
                        r"^weakLeanArgs = .*\n", "", lake[start:end], flags=re.M
                    )
                    lake = lake[:start] + memory + section + lake[end:]
        for index, name in enumerate(self.checks):
            dependency = (
                self.checks[index - 2] if index >= 2 else self.prefix + "PowerStages"
            )
            block = f'[[lean_lib]]\nname = "{name}"\n'
            needs = f'needs = ["{dependency}"]\n'
            start = lake.index(block) + len(block)
            end = lake.find("[[lean_lib]]", start)
            end = len(lake) if end < 0 else end
            section = lake[start:end]
            if needs not in section:
                if check:
                    raise SystemExit(f"Missing bounded build dependency: {name}")
                section = re.sub(r"^needs = .*\n", "", section, flags=re.M)
                lake = lake[:start] + needs + section + lake[end:]
        if not check:
            lakefile.write_text(lake.rstrip() + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ell", type=int)
    parser.add_argument("trace", type=int)
    parser.add_argument("--check-lean", action="store_true")
    parser.add_argument(
        "--kernel-batch-size",
        type=int,
        help=(
            "primitive identities per certificate module "
            "(default: 1 for 19, 4 for later primes)"
        ),
    )
    args = parser.parse_args()
    if (
        args.ell < 3
        or args.ell % 2 == 0
        or any(
            args.ell % divisor == 0 for divisor in range(3, int(args.ell**0.5) + 1, 2)
        )
    ):
        raise ValueError("ell must be an odd auxiliary prime")
    if args.ell < 19:
        raise ValueError("Use the existing reference generators for primes below 19")
    if not 0 < args.trace < args.ell or FIELD % args.ell == 0:
        raise ValueError("The finite circuit needs nonzero trace and field residues")
    if any((value * value - args.trace * value + FIELD) % args.ell == 0
           for value in range(args.ell)):
        raise ValueError(
            "The matrix template requires an irreducible characteristic polynomial; "
            "a split case needs a separate non-scalar certificate")
    for suffix in ("ClassicalFinal", "FastPair", "PowerStages", "TorsionCount"):
        if not (LEAN / f"SchoofPsi{args.ell}{suffix}.lean").exists():
            raise ValueError(f"Missing classical prerequisite: Psi-{args.ell} {suffix}")
    batch_size = args.kernel_batch_size
    if batch_size is None:
        batch_size = 1 if args.ell == 19 else 4
    circuit = Circuit(args.ell, args.trace, batch_size)
    circuit.data()
    for operation in circuit.operations:
        circuit.primitives(operation)
    units = circuit.units()
    circuit.semantics(units)
    circuit.host_path()
    circuit.geometric()
    circuit.save(args.check_lean)
    print(
        f"Proposed {len(circuit.outputs)} Psi-{args.ell} circuit modules, "
        f"{len(circuit.checks)} scheduled primitive/unit certificate modules, "
        f"trace {args.trace}, primitive batch size {batch_size}"
    )


if __name__ == "__main__":
    main()
