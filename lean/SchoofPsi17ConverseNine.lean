import SchoofPsi17ConverseEight
import SchoofPsi17NineXMeaning
import SchoofPsi17NineZSquare
import SchoofPsi17NineZ

/-! A genuine 17-torsion point makes the checked source addition 8P + P
finite. The distinct-addition branch follows from its group order. -/
namespace Cryptopals.SchoofPsi17ConverseNine

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (two four)
open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveScale
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofTorsionFibers
open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem ninth_source_data_of_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 17 • WeierstrassCurve.Affine.Point.some x y onCurve = 0)
    (curve : y * y = (denote [11279326, -95051, 0, 1]).eval₂ hom x)
    (psi4Nonzero : W.preΨ₄.eval₂ hom x ≠ 0) :
    let raw9 := denotePoint hom x y
      (sourceAddDistinct origin (sourceDouble curveA four))
    raw9.z ≠ 0 ∧
      xCoord (hom (-95051 : ZMod field))
        (hom (11279326 : ZMod field))
        (9 • WeierstrassCurve.Affine.Point.some x y onCurve) =
        raw9.x / raw9.z ^ 2 := by
  let a := hom (-95051 : ZMod field)
  let b := hom (11279326 : ZMod field)
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  let q := affineCertified a b x y onCurve
  let q2 := double twoNonzero q
  let q4 := double twoNonzero q2
  let q8 := double twoNonzero q4
  let q9 := add twoNonzero q q8
  let raw8 := sourceDouble curveA four
  let raw9 := sourceAddDistinct origin raw8
  have eight := Cryptopals.SchoofPsi17ConverseEight.eighth_source_data_of_torsion
    hom x y onCurve twoNonzero killed curve psi4Nonzero
  have z8 : (denotePoint hom x y raw8).z ≠ 0 := eight.1
  have x8 : xCoord a b (8 • P) =
      (denotePoint hom x y raw8).x /
        (denotePoint hom x y raw8).z ^ 2 := eight.2.1
  have q8raw : q8.raw = denotePoint hom x y raw8 := eight.2.2
  have q0raw : q.raw = denotePoint hom x y origin := by
    change (⟨x, y, 1⟩ : Point K) = denotePoint hom x y origin
    exact (Cryptopals.SchoofPsi13SourcePointBridge.origin_at_root
      hom x y).symm
  have d0 : decoded q = P := decoded_affineCertified a b x y onCurve
  have d8 : decoded q8 = 8 • P := by
    rw [show q8 = double twoNonzero (double twoNonzero (double twoNonzero q)) by rfl,
      decoded_double, decoded_double, decoded_double, d0]
    simp only [show 8 = 2 * (2 * 2) by decide, mul_nsmul, two_nsmul]
  have d9 : decoded q9 = 9 • P := by
    rw [show q9 = add twoNonzero q q8 by rfl, decoded_add, d0, d8]
    simp only [show 9 = 1 + 8 by decide, add_nsmul, one_nsmul]
  have qFinite : q.raw.z ≠ 0 := by simp [q, affineCertified]
  have q8Finite : q8.raw.z ≠ 0 := by rw [q8raw]; exact z8
  have different : crossX q.raw q8.raw ≠ 0 := by
    intro cross
    have sameAffine := (crossX_zero_iff_affine_x_eq q.raw q8.raw
      qFinite q8Finite).mp cross
    have xP : xCoord a b P = x := by
      simp [xCoord, pointX, P, groupAffine]
    have equalX : xCoord a b P = xCoord a b (8 • P) := by
      rw [xP, x8]
      simpa [q, affineCertified, q8raw, raw8] using sameAffine
    exact (Cryptopals.SchoofPsi17ConverseLower.seventeen_torsion_first_eighth_distinct_x
      a b P (WeierstrassCurve.Affine.Point.some_ne_zero onCurve)
      killed) equalX
  have q9raw : q9.raw = denotePoint hom x y raw9 := by
    have source := Cryptopals.SchoofPsi13RawMeaning.source_add_distinct_at_curve
      hom x y curve origin raw8
    change denotePoint hom x y raw9 = _ at source
    rw [← q0raw, ← q8raw] at source
    change addHost a q.raw q8.raw = _
    rw [source]
    simp [addHost, qFinite, q8Finite, different]
  have nonzero9 : 9 • P ≠ 0 :=
    Cryptopals.SchoofPsi17ConverseLower.seventeen_torsion_small_multiples_nonzero
      P (WeierstrassCurve.Affine.Point.some_ne_zero onCurve)
      killed 9 (by decide) (by decide)
  have z9 : (denotePoint hom x y raw9).z ≠ 0 := by
    rw [← q9raw]
    intro zeroZ
    apply nonzero9
    rw [← d9]
    simp [decoded, decode, zeroZ]
  have x9 : xCoord a b (decoded q9) =
      q9.raw.x / q9.raw.z ^ 2 := by
    simp only [xCoord, pointX, decoded, groupAffine_decode]
    simp [affine, show q9.raw.z ≠ 0 by rw [q9raw]; exact z9]
  refine ⟨z9, ?_⟩
  rw [← d9, x9, q9raw]

theorem ninth_classical_x_of_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 17 • WeierstrassCurve.Affine.Point.some x y onCurve = 0)
    (curve : y * y = (denote [11279326, -95051, 0, 1]).eval₂ hom x)
    (psi4Nonzero : W.preΨ₄.eval₂ hom x ≠ 0) :
    xCoord (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))
      (9 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      (W.Φ (9 : ℤ)).eval₂ hom x /
        (W.ΨSq (9 : ℤ)).eval₂ hom x := by
  let raw9 := denotePoint hom x y
    (sourceAddDistinct origin (sourceDouble curveA four))
  let a := (W.preΨ (7 : ℤ)).eval₂ hom x
  let b := (W.preΨ (9 : ℤ)).eval₂ hom x
  let c := (W.ΨSq (8 : ℤ)).eval₂ hom x
  let phi := (W.Φ (9 : ℤ)).eval₂ hom x
  have data := ninth_source_data_of_torsion hom x y onCurve
    twoNonzero killed curve psi4Nonzero
  have z9 : raw9.z ≠ 0 := data.1
  have z9Factor := Cryptopals.SchoofPsi17NineZ.source_ninth_z_at_curve
    hom x y curve
  have aNonzero : a ≠ 0 := by
    intro zero
    apply z9
    rw [z9Factor]
    change -(b) * a * _ = 0
    rw [zero]
    ring
  have bNonzero : b ≠ 0 := by
    intro zero
    apply z9
    rw [z9Factor]
    change -b * a * _ = 0
    rw [zero]
    ring
  have eight := Cryptopals.SchoofPsi17ConverseEight.eighth_source_data_of_torsion
    hom x y onCurve twoNonzero killed curve psi4Nonzero
  have cNonzero : c ≠ 0 := by
    have squared :=
      Cryptopals.SchoofPsi17EightXMeaning.source_eighth_squared_z_at_curve
        hom x y curve
    have cEq : c = (denotePoint hom x y (sourceDouble curveA four)).z ^ 2 :=
      squared.symm
    rw [cEq]
    exact pow_ne_zero 2 eight.1
  have p9 : (W.ΨSq (9 : ℤ)).eval₂ hom x = b ^ 2 := by
    simp only [WeierstrassCurve.ΨSq,
      show ¬ Even (9 : ℤ) by decide, ↓reduceIte,
      eval₂_pow, _root_.mul_one]
    rfl
  rw [data.2]
  change raw9.x / raw9.z ^ 2 = phi / _
  rw [Cryptopals.SchoofPsi17NineXMeaning.source_ninth_x_at_curve
      hom x y curve twoNonzero,
    Cryptopals.SchoofPsi17NineZSquare.source_ninth_squared_z_at_curve
      hom x y curve, p9]
  change phi * a ^ 2 * c / (b ^ 2 * a ^ 2 * c) = phi / b ^ 2
  field_simp

end Cryptopals.SchoofPsi17ConverseNine
