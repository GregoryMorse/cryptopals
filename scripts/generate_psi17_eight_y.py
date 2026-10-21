"""Prepare bounded Lean coefficient checks for the unreduced eighth Y coordinate."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import add, multiply, negate  # noqa: E402
from Python.Set8.schoof import _TorsionRing  # noqa: E402
from generate_psi13_classical_source import array  # noqa: E402
from generate_psi13_scan import lean_list  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi17EightY"
BOUND = 97
CHUNK = 3


def save(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    parser.add_argument("--stage-count", type=int, default=33)
    args = parser.parse_args()
    if not 1 <= args.stage_count <= (BOUND + CHUNK - 1) // CHUNK:
        raise SystemExit("stage-count must be between 1 and 33")
    p = FIELD
    ring = _TorsionRing(p, -95051, 11279326, (0,) * 256 + (1,))
    origin = (ring.x, ring.y, ring.one)
    four = ring.double(ring.double(origin))
    eight = ring.double(four)
    m = array("SchoofPsi17EightXData.lean", "m")
    x4y4sq = array("SchoofPsi17EightXData.lean", "x4Y4Sq")
    phi8 = array("SchoofPsi17EightXData.lean", "sourcePhi8")
    y4sq = array("SchoofPsi17EightXData.lean", "y4Sq")
    m4 = multiply((4,), x4y4sq, p)
    delta = add(m4, negate(phi8, p), p)
    source_y8 = add(multiply(m, delta, p),
                    negate(multiply((8,), multiply(y4sq, y4sq, p), p), p), p)
    if source_y8 != eight[1][0] or eight[1][1]:
        raise ArithmeticError("eighth Y source formula does not match raw doubling")
    data = (
        "import SchoofPsi17EightXFinal\n\n"
        "/-! The candidate Y8 list is untrusted until all coefficients build. -/\n"
        f"namespace Cryptopals.{PREFIX}Data\n\n"
        "open Cryptopals.SchoofPsi17EightXData\n"
        "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
        "open Cryptopals.SchoofTorsionRing\n"
        "open Polynomial\n\n"
        f"private abbrev field : Nat := {FIELD}\n\n"
        f"def sourceY8 : List Int := {lean_list(source_y8)}\n\n"
        "noncomputable def target : Polynomial (ZMod field) :=\n"
        "  denote m * (4 * denote x4Y4Sq - denote sourcePhi8) -\n"
        "    8 * (denote y4Sq * denote y4Sq)\n\n"
        f"end Cryptopals.{PREFIX}Data\n"
    )
    save(LEAN / f"{PREFIX}Data.lean", data, args.check_lean)
    for stage in range(args.stage_count):
        start = stage * CHUNK
        stop = min(start + CHUNK, BOUND)
        name = f"{PREFIX}CoeffStage{stage}"
        theorems = "\n".join(
            f"theorem coeff_{i} : target.coeff {i} = "
            f"(denote sourceY8).coeff {i} := by\n"
            "  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,\n"
            "    Cryptopals.SchoofPsi17EightXData.m,\n"
            "    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,\n"
            "    Cryptopals.SchoofPsi17EightXData.sourcePhi8,\n"
            "    Cryptopals.SchoofPsi17EightXData.y4Sq,\n"
            "    sourceY8, denote, castCoefficients]\n"
            "  decide\n" for i in range(start, stop))
        content = (
            f"import {PREFIX}Data\n\n"
            f"/-! Independently checked Y8 coefficients {start}–{stop - 1}. -/\n"
            f"namespace Cryptopals.{name}\n\n"
            f"open Cryptopals.{PREFIX}Data\n"
            "open Cryptopals.SchoofPsi17EightXData\n"
            "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
            "open Cryptopals.SchoofIntBridge\n"
            "open Cryptopals.SchoofTorsionRing\n"
            "open Polynomial\n\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            + theorems + "\n"
            f"end Cryptopals.{name}\n"
        )
        save(LEAN / f"{name}.lean", content, args.check_lean)
    if args.stage_count == 33:
        imports = "".join(f"import {PREFIX}CoeffStage{i}\n"
                          for i in range(33))
        cases = "".join(
            f"    · exact Cryptopals.{PREFIX}CoeffStage{i // CHUNK}.coeff_{i}\n"
            for i in range(BOUND))
        final = (
            imports + "\n"
            "/-! Assemble all 97 checked Y8 coefficients. -/\n"
            f"namespace Cryptopals.{PREFIX}Final\n\n"
            f"open Cryptopals.{PREFIX}Data\n"
            "open Cryptopals.SchoofPsi17EightXData\n"
            "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
            "open Cryptopals.SchoofIntBridge\n"
            "open Cryptopals.SchoofTorsionRing\n"
            "open Polynomial\n\n"
            f"private abbrev field : Nat := {FIELD}\n\n"
            "theorem target_natDegree_lt : target.natDegree < 97 := by\n"
            "  have hm := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field m) (by decide)\n"
            "  have hx := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field x4Y4Sq) (by decide)\n"
            "  have hp := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field sourcePhi8) (by decide)\n"
            "  have hy := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field y4Sq) (by decide)\n"
            "  simp only [castCoefficients_length] at hm hx hp hy\n"
            "  have lengths : m.length = 33 ∧ x4Y4Sq.length = 65 ∧\n"
            "      sourcePhi8.length = 65 ∧ y4Sq.length = 49 := by decide\n"
            "  rcases lengths with ⟨hmLen, hxLen, hpLen, hyLen⟩\n"
            "  rw [hmLen] at hm\n"
            "  rw [hxLen] at hx\n"
            "  rw [hpLen] at hp\n"
            "  rw [hyLen] at hy\n"
            "  have h4 : (4 * denote x4Y4Sq : Polynomial (ZMod field)).natDegree ≤\n"
            "      (denote x4Y4Sq).natDegree := by\n"
            "    simpa only [Polynomial.C_ofNat] using\n"
            "      (Polynomial.natDegree_C_mul_le (4 : ZMod field)\n"
            "        (denote x4Y4Sq))\n"
            "  have h8 : (8 * (denote y4Sq * denote y4Sq) :\n"
            "      Polynomial (ZMod field)).natDegree ≤\n"
            "      (denote y4Sq * denote y4Sq).natDegree := by\n"
            "    simpa only [Polynomial.C_ofNat] using\n"
            "      (Polynomial.natDegree_C_mul_le (8 : ZMod field)\n"
            "        (denote y4Sq * denote y4Sq))\n"
            "  have hdelta := Polynomial.natDegree_sub_le\n"
            "    (4 * denote x4Y4Sq) (denote sourcePhi8)\n"
            "  have hleft := Polynomial.natDegree_mul_le\n"
            "    (p := denote m)\n"
            "    (q := 4 * denote x4Y4Sq - denote sourcePhi8)\n"
            "  have hySq := Polynomial.natDegree_mul_le\n"
            "    (p := denote y4Sq) (q := denote y4Sq)\n"
            "  have htarget := Polynomial.natDegree_sub_le\n"
            "    (denote m * (4 * denote x4Y4Sq - denote sourcePhi8))\n"
            "    (8 * (denote y4Sq * denote y4Sq))\n"
            "  change (denote m).natDegree < 33 at hm\n"
            "  change (denote x4Y4Sq).natDegree < 65 at hx\n"
            "  change (denote sourcePhi8).natDegree < 65 at hp\n"
            "  change (denote y4Sq).natDegree < 49 at hy\n"
            "  unfold target\n"
            "  omega\n\n"
            "theorem sourceY8_natDegree_lt : (denote sourceY8).natDegree < 97 := by\n"
            "  have h := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field sourceY8) (by decide)\n"
            "  simp only [castCoefficients_length] at h\n"
            "  have length : sourceY8.length = 97 := by decide\n"
            "  rw [length] at h\n"
            "  exact h\n\n"
            "theorem eighth_y_polynomial : target = denote sourceY8 := by\n"
            "  apply Polynomial.ext\n"
            "  intro n\n"
            "  by_cases within : n < 97\n"
            "  · interval_cases n\n" + cases +
            "  · have outside : 97 ≤ n := by omega\n"
            "    rw [Polynomial.coeff_eq_zero_of_natDegree_lt\n"
            "      (by have h := target_natDegree_lt; omega),\n"
            "      Polynomial.coeff_eq_zero_of_natDegree_lt\n"
            "      (by have h := sourceY8_natDegree_lt; omega)]\n\n"
            f"end Cryptopals.{PREFIX}Final\n"
        )
        save(LEAN / f"{PREFIX}Final.lean", final, args.check_lean)
    lakefile = LEAN / "lakefile.toml"
    content = lakefile.read_text(encoding="utf-8")
    for name in (f"{PREFIX}Data",
                 *(f"{PREFIX}CoeffStage{i}" for i in range(args.stage_count)),
                 *((f"{PREFIX}Final",) if args.stage_count == 33 else ())):
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {name}")
            content += "\n" + block
        if "CoeffStage" in name:
            cap = 'moreLeanArgs = ["-M", "3072"]\n'
            section = content.split(block, 1)[1].split("[[lean_lib]]", 1)[0]
            if cap not in section:
                if args.check_lean:
                    raise SystemExit(f"Missing memory cap: {name}")
                content = content.replace(block, block + cap)
    if not args.check_lean:
        lakefile.write_text(content, encoding="utf-8")
    print(f"Generated {args.stage_count} of 33 eighth-Y coefficient stages")


if __name__ == "__main__":
    main()
