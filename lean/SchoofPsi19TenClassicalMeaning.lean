import SchoofPsi19TenAltReducedMeaning
import SchoofPsi19TenAltFractionAtCurve
import SchoofPsi19TenAltMeaning

/-! At a Ψ₁₉ root, the certified compact tenth-point source has the
classical tenth division-polynomial x-coordinate. -/
namespace Cryptopals.SchoofPsi19TenClassicalMeaning

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

set_option maxHeartbeats 0

theorem tenth_classical_x_at_root
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (yNonzero : y ≠ 0)
    (root : (W.preΨ (19 : ℤ)).eval₂ hom x = 0)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    xCoord (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))
      (10 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      (W.Φ (10 : ℤ)).eval₂ hom x /
        (W.ΨSq (10 : ℤ)).eval₂ hom x ∧
    10 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 := by
  have source :=
    Cryptopals.SchoofPsi19TenAltMeaning.tenth_source_data_at_root
      hom x y onCurve twoNonzero yNonzero root curve
  have sixNonzero :=
    Cryptopals.SchoofPsi19SixRoot.six_nonzero_at_root hom x root
  have eightNonzero :=
    (Cryptopals.SchoofPsi19SevenEightRoot.seventh_eighth_nonzero_at_root
      hom x root).2
  have tenNonzero :=
    (Cryptopals.SchoofPsi19LowerRoot.lower_factors_nonzero_at_root
      hom x root).2
  have sNonzero : W.Ψ₂Sq.eval₂ hom x ≠ 0 := by
    rw [← Cryptopals.SchoofPsi7PublishedBase.psi2_represents,
      Cryptopals.SchoofPsi17EightXMeaning.psi2_at_curve hom x y curve]
    rw [show (4 : K) * y ^ 2 = (2 * y) ^ 2 by ring]
    exact pow_ne_zero 2 (mul_ne_zero twoNonzero yNonzero)
  have qNonzero : (W.ΨSq (8 : ℤ)).eval₂ hom x ≠ 0 := by
    simp only [WeierstrassCurve.ΨSq,
      show Even (8 : ℤ) by decide, ↓reduceIte,
      eval₂_mul, eval₂_pow]
    exact mul_ne_zero (pow_ne_zero 2 eightNonzero) sNonzero
  have fraction :=
    Cryptopals.SchoofPsi19TenAltFractionAtCurve.source_tenth_classical_fraction
      hom x y curve sNonzero qNonzero sixNonzero tenNonzero
      (Cryptopals.SchoofPsi19TenAltReducedMeaning.reduced_at_curve
        hom x y curve)
  exact ⟨source.1.trans fraction, source.2⟩

end Cryptopals.SchoofPsi19TenClassicalMeaning
