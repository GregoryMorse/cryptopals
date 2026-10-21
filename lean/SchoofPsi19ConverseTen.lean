import SchoofPsi19ConverseEight
import SchoofPsi19TenAltFractionAtCurve
import SchoofPsi19TenAltReducedMeaning

/-! The compact 2P + 8P source is finite at every nonidentity point of
order nineteen. Its classical fraction follows without a Ψ₁₉ premise. -/
namespace Cryptopals.SchoofPsi19ConverseTen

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

set_option maxHeartbeats 0

theorem tenth_source_data_of_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 19 • WeierstrassCurve.Affine.Point.some x y onCurve = 0)
    (curve : y * y = (denote [11279326, -95051, 0, 1]).eval₂ hom x)
    (psi4Nonzero : W.preΨ₄.eval₂ hom x ≠ 0) :
    let raw10 := denotePoint hom x y
      (sourceAddDistinct two (sourceDouble curveA four))
    raw10.z ≠ 0 ∧
      xCoord (hom (-95051 : ZMod field))
        (hom (11279326 : ZMod field))
        (10 • WeierstrassCurve.Affine.Point.some x y onCurve) =
        raw10.x / raw10.z ^ 2 := by
  let a := hom (-95051 : ZMod field)
  let b := hom (11279326 : ZMod field)
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  let q := affineCertified a b x y onCurve
  let q2 := double twoNonzero q
  let q4 := double twoNonzero q2
  let q8 := double twoNonzero q4
  let q10 := add twoNonzero q2 q8
  let raw8 := sourceDouble curveA four
  let raw10 := sourceAddDistinct two raw8
  have eight := Cryptopals.SchoofPsi19ConverseEight.eighth_source_data_of_torsion
    hom x y onCurve twoNonzero killed curve psi4Nonzero
  have q8raw : q8.raw = denotePoint hom x y raw8 := eight.2.2
  have yNonzero := Cryptopals.SchoofPsi19ConverseLower.nineteen_torsion_nonvertical
    a b x y onCurve killed
  have z2 : (denotePoint hom x y two).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawScalarDenominators.two_z_at_curve]
    exact mul_ne_zero twoNonzero yNonzero
  have q0raw : q.raw = denotePoint hom x y origin := by
    change (⟨x, y, 1⟩ : Point K) = denotePoint hom x y origin
    exact (Cryptopals.SchoofPsi13SourcePointBridge.origin_at_root hom x y).symm
  have q2raw : q2.raw = denotePoint hom x y two := by
    change doubleHost a q.raw = _
    rw [q0raw]
    exact (Cryptopals.SchoofPsi13RawScalarHost.checked_double_is_host
      hom x y curve origin two
      Cryptopals.SchoofPsi13RawScalarTwo.checked z2).symm
  have d0 : decoded q = P := decoded_affineCertified a b x y onCurve
  have d2 : decoded q2 = 2 • P := by
    rw [show q2 = double twoNonzero q by rfl, decoded_double, d0]
    simp only [two_nsmul]
  have d8 : decoded q8 = 8 • P := by
    rw [show q8 = double twoNonzero (double twoNonzero (double twoNonzero q)) by rfl,
      decoded_double, decoded_double, decoded_double, d0]
    simp only [show 8 = 2 * (2 * 2) by decide, mul_nsmul, two_nsmul]
  have d10 : decoded q10 = 10 • P := by
    rw [show q10 = add twoNonzero q2 q8 by rfl, decoded_add, d2, d8]
    simp only [show 10 = 2 + 8 by decide, add_nsmul]
  have q2Finite : q2.raw.z ≠ 0 := by rw [q2raw]; exact z2
  have q8Finite : q8.raw.z ≠ 0 := by rw [q8raw]; exact eight.1
  have x2 : xCoord a b (2 • P) = q2.raw.x / q2.raw.z ^ 2 := by
    rw [← d2]
    simp only [xCoord, pointX, decoded, groupAffine_decode]
    simp [affine, q2Finite]
  have different : crossX q2.raw q8.raw ≠ 0 := by
    intro cross
    have sameAffine := (crossX_zero_iff_affine_x_eq q2.raw q8.raw
      q2Finite q8Finite).mp cross
    have equalX : xCoord a b (2 • P) = xCoord a b (8 • P) := by
      rw [x2, eight.2.1, ← q8raw]
      exact sameAffine
    exact (Cryptopals.SchoofPsi19ConverseLower.nineteen_torsion_second_eighth_distinct_x
      a b P (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) killed) equalX
  have q10raw : q10.raw = denotePoint hom x y raw10 := by
    have source := Cryptopals.SchoofPsi13RawMeaning.source_add_distinct_at_curve
      hom x y curve two raw8
    change denotePoint hom x y raw10 = _ at source
    rw [← q2raw, ← q8raw] at source
    change addHost a q2.raw q8.raw = _
    rw [source]
    simp [addHost, q2Finite, q8Finite, different]
  have nonzero10 : 10 • P ≠ 0 :=
    Cryptopals.SchoofPrimeTorsion.nineteen_torsion_small_multiples_nonzero
      P (WeierstrassCurve.Affine.Point.some_ne_zero onCurve)
      killed 10 (by decide) (by decide)
  have z10 : (denotePoint hom x y raw10).z ≠ 0 := by
    rw [← q10raw]
    intro zeroZ
    apply nonzero10
    rw [← d10]
    simp [decoded, decode, zeroZ]
  have x10 : xCoord a b (decoded q10) = q10.raw.x / q10.raw.z ^ 2 := by
    simp only [xCoord, pointX, decoded, groupAffine_decode]
    simp [affine, show q10.raw.z ≠ 0 by rw [q10raw]; exact z10]
  refine ⟨z10, ?_⟩
  rw [← d10, x10, q10raw]

theorem tenth_classical_x_of_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 19 • WeierstrassCurve.Affine.Point.some x y onCurve = 0)
    (curve : y * y = (denote [11279326, -95051, 0, 1]).eval₂ hom x)
    (psi4Nonzero : W.preΨ₄.eval₂ hom x ≠ 0) :
    xCoord (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))
      (10 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      (W.Φ (10 : ℤ)).eval₂ hom x / (W.ΨSq (10 : ℤ)).eval₂ hom x ∧
    (W.ΨSq (10 : ℤ)).eval₂ hom x ≠ 0 := by
  let raw10 := denotePoint hom x y
    (sourceAddDistinct two (sourceDouble curveA four))
  have data := tenth_source_data_of_torsion hom x y onCurve
    twoNonzero killed curve psi4Nonzero
  have zFormula := Cryptopals.SchoofPsi19TenAltZ.source_tenth_z_at_curve hom x y curve
  have sixNonzero : (W.preΨ (6 : ℤ)).eval₂ hom x ≠ 0 := by
    intro zero
    apply data.1
    rw [zFormula, zero]
    ring
  have tenNonzero : (W.preΨ (10 : ℤ)).eval₂ hom x ≠ 0 := by
    intro zero
    apply data.1
    rw [zFormula, zero]
    ring
  have yNonzero := Cryptopals.SchoofPsi19ConverseLower.nineteen_torsion_nonvertical
    (hom (-95051 : ZMod field)) (hom (11279326 : ZMod field)) x y onCurve killed
  have sNonzero : W.Ψ₂Sq.eval₂ hom x ≠ 0 := by
    rw [← Cryptopals.SchoofPsi7PublishedBase.psi2_represents,
      Cryptopals.SchoofPsi17EightXMeaning.psi2_at_curve hom x y curve]
    rw [show (4 : K) * y ^ 2 = (2 * y) ^ 2 by ring]
    exact pow_ne_zero 2 (mul_ne_zero twoNonzero yNonzero)
  have eight := Cryptopals.SchoofPsi19ConverseEight.eighth_source_data_of_torsion
    hom x y onCurve twoNonzero killed curve psi4Nonzero
  have qNonzero : (W.ΨSq (8 : ℤ)).eval₂ hom x ≠ 0 := by
    rw [← Cryptopals.SchoofPsi17EightXMeaning.source_eighth_squared_z_at_curve
      hom x y curve]
    exact pow_ne_zero 2 eight.1
  have fraction :=
    Cryptopals.SchoofPsi19TenAltFractionAtCurve.source_tenth_classical_fraction
      hom x y curve sNonzero qNonzero sixNonzero tenNonzero
      (Cryptopals.SchoofPsi19TenAltReducedMeaning.reduced_at_curve hom x y curve)
  refine ⟨data.2.trans fraction, ?_⟩
  simp only [WeierstrassCurve.ΨSq, show Even (10 : ℤ) by decide,
    ↓reduceIte, eval₂_mul, eval₂_pow]
  exact mul_ne_zero (pow_ne_zero 2 tenNonzero) sNonzero

end Cryptopals.SchoofPsi19ConverseTen
