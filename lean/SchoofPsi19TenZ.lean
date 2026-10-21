import SchoofPsi17NineXMeaning
import SchoofPsi17NineZSquare
import SchoofPsi19NineGroup

/-! The unreduced 9P + P path has a finite tenth point at every classical
nineteenth-division root. Its Z-coordinate exposes the Ψ₁₀ factor. -/
namespace Cryptopals.SchoofPsi19TenZ

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem source_tenth_z_at_curve
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x)
    (twoNonzero : (2 : K) ≠ 0) :
    let raw9 := sourceAddDistinct origin (sourceDouble curveA four)
    (denotePoint hom x y (sourceAddDistinct origin raw9)).z =
      -((W.preΨ (10 : ℤ)).eval₂ hom x *
          (W.preΨ (8 : ℤ)).eval₂ hom x *
          W.Ψ₂Sq.eval₂ hom x *
          (W.preΨ (7 : ℤ)).eval₂ hom x ^ 2 *
          (W.ΨSq (8 : ℤ)).eval₂ hom x) *
        (denotePoint hom x y raw9).z := by
  let raw9 := denotePoint hom x y
    (sourceAddDistinct origin (sourceDouble curveA four))
  have source := congrArg Cryptopals.SchoofProjective.Point.z
    (Cryptopals.SchoofPsi13RawMeaning.source_add_distinct_at_curve
      hom x y curve origin
      (sourceAddDistinct origin (sourceDouble curveA four)))
  have original :=
    Cryptopals.SchoofPsi13SourcePointBridge.origin_at_root hom x y
  change denotePoint hom x y origin =
    (⟨x, y, 1⟩ : Cryptopals.SchoofProjective.Point K) at original
  rw [original] at source
  simp only [Cryptopals.SchoofProjective.addDistinct,
    Cryptopals.SchoofProjective.crossX,
    one_pow, _root_.mul_one] at source
  change _ = (raw9.x - x * raw9.z ^ 2) * raw9.z at source
  have x9 := Cryptopals.SchoofPsi17NineXMeaning.source_ninth_x_at_curve
    hom x y curve twoNonzero
  have z9sq :=
    Cryptopals.SchoofPsi17NineZSquare.source_ninth_squared_z_at_curve
      hom x y curve
  change raw9.x = _ at x9
  change raw9.z ^ 2 = _ at z9sq
  have phi9 : (W.Φ (9 : ℤ)).eval₂ hom x =
      x * (W.preΨ (9 : ℤ)).eval₂ hom x ^ 2 -
        (W.preΨ (10 : ℤ)).eval₂ hom x *
          (W.preΨ (8 : ℤ)).eval₂ hom x * W.Ψ₂Sq.eval₂ hom x := by
    simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
      show ¬Even (9 : ℤ) by decide, ↓reduceIte,
      Int.reduceAdd, Int.reduceSub, _root_.mul_one,
      Polynomial.eval₂_sub, Polynomial.eval₂_mul,
      Polynomial.eval₂_pow, Polynomial.eval₂_X]
  rw [x9, z9sq, phi9] at source
  convert source using 1
  ring

theorem source_tenth_z_nonzero_at_root
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (root : (W.preΨ (19 : ℤ)).eval₂ hom x = 0) :
    (denotePoint hom x y
      (sourceAddDistinct origin
        (sourceAddDistinct origin (sourceDouble curveA four)))).z ≠ 0 := by
  let raw9 := sourceAddDistinct origin (sourceDouble curveA four)
  have seventh :=
    (Cryptopals.SchoofPsi19SevenEightRoot.seventh_eighth_nonzero_at_root
      hom x root).1
  have eighth :=
    (Cryptopals.SchoofPsi19SevenEightRoot.seventh_eighth_nonzero_at_root
      hom x root).2
  have ninth :=
    (Cryptopals.SchoofPsi19LowerRoot.lower_factors_nonzero_at_root
      hom x root).1
  have tenth :=
    (Cryptopals.SchoofPsi19LowerRoot.lower_factors_nonzero_at_root
      hom x root).2
  have squaredEight : (W.ΨSq (8 : ℤ)).eval₂ hom x ≠ 0 := by
    have h := Cryptopals.SchoofPsi17EightXMeaning.source_eighth_squared_z_at_curve
      hom x y curve
    rw [← h]
    have z8 := Cryptopals.SchoofPsi17EightZ.source_eighth_z_at_curve
      hom x y
    rw [z8]
    exact pow_ne_zero 2
      (mul_ne_zero (mul_ne_zero twoNonzero eighth) yNonzero)
  have psi2 : W.Ψ₂Sq.eval₂ hom x ≠ 0 := by
    rw [WeierstrassCurve.ΨSq] at squaredEight
    simp only [show Even (8 : ℤ) by decide, ↓reduceIte,
      Polynomial.eval₂_mul, Polynomial.eval₂_pow] at squaredEight
    exact (mul_ne_zero_iff.mp squaredEight).2
  have z9 : (denotePoint hom x y raw9).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi17NineZ.source_ninth_z_at_curve hom x y curve]
    exact mul_ne_zero (mul_ne_zero (neg_ne_zero.mpr ninth) seventh)
      (mul_ne_zero (mul_ne_zero twoNonzero eighth) yNonzero)
  rw [source_tenth_z_at_curve hom x y curve twoNonzero]
  exact mul_ne_zero
    (neg_ne_zero.mpr
      (mul_ne_zero (mul_ne_zero (mul_ne_zero
        (mul_ne_zero tenth eighth) psi2) (pow_ne_zero 2 seventh))
        squaredEight)) z9

end Cryptopals.SchoofPsi19TenZ
