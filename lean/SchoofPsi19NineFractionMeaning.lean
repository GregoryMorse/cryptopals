import SchoofPsi19SevenEightRoot
import SchoofPsi19LowerRoot
import SchoofPsi17NineXMeaning
import SchoofPsi17NineZSquare
import SchoofPsi17EightXMeaning
import SchoofPsi17EightZ

/-! The existing checked 8P + P Jacobian source evaluates to the
classical ninth x-coordinate fraction at a Ψ₁₉ root. -/
namespace Cryptopals.SchoofPsi19NineFractionMeaning

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem source_ninth_classical_fraction_at_root
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x)
    (root : (W.preΨ (19 : ℤ)).eval₂ hom x = 0)
    (twoNonzero : (2 : K) ≠ 0)
    (yNonzero : y ≠ 0) :
    let raw9 := denotePoint hom x y
      (sourceAddDistinct origin (sourceDouble curveA four))
    raw9.x / raw9.z ^ 2 =
      (W.Φ (9 : ℤ)).eval₂ hom x /
        (W.ΨSq (9 : ℤ)).eval₂ hom x := by
  let raw9 := denotePoint hom x y
    (sourceAddDistinct origin (sourceDouble curveA four))
  let a := (W.preΨ (7 : ℤ)).eval₂ hom x
  let b := (W.preΨ (9 : ℤ)).eval₂ hom x
  let c := (W.ΨSq (8 : ℤ)).eval₂ hom x
  let phi := (W.Φ (9 : ℤ)).eval₂ hom x
  have aNonzero : a ≠ 0 :=
    (Cryptopals.SchoofPsi19SevenEightRoot.seventh_eighth_nonzero_at_root
      hom x root).1
  have bNonzero : b ≠ 0 :=
    (Cryptopals.SchoofPsi19LowerRoot.lower_factors_nonzero_at_root
      hom x root).1
  have cNonzero : c ≠ 0 := by
    have eighth :=
      (Cryptopals.SchoofPsi19SevenEightRoot.seventh_eighth_nonzero_at_root
        hom x root).2
    have finite : (denotePoint hom x y (sourceDouble curveA four)).z ≠ 0 := by
      rw [Cryptopals.SchoofPsi17EightZ.source_eighth_z_at_curve]
      exact mul_ne_zero (mul_ne_zero twoNonzero eighth) yNonzero
    have squared :=
      Cryptopals.SchoofPsi17EightXMeaning.source_eighth_squared_z_at_curve
        hom x y curve
    change (W.ΨSq (8 : ℤ)).eval₂ hom x ≠ 0
    rw [← squared]
    exact pow_ne_zero 2 finite
  have p9 : (W.ΨSq (9 : ℤ)).eval₂ hom x = b ^ 2 := by
    simp only [WeierstrassCurve.ΨSq,
      show ¬ Even (9 : ℤ) by decide, ↓reduceIte,
      eval₂_pow, _root_.mul_one]
    rfl
  dsimp only
  rw [Cryptopals.SchoofPsi17NineXMeaning.source_ninth_x_at_curve
      hom x y curve twoNonzero,
    Cryptopals.SchoofPsi17NineZSquare.source_ninth_squared_z_at_curve
      hom x y curve, p9]
  change phi * a ^ 2 * c / (b ^ 2 * a ^ 2 * c) = phi / b ^ 2
  field_simp

end Cryptopals.SchoofPsi19NineFractionMeaning
