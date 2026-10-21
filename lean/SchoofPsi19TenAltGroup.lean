import SchoofPsi19TenAltZ
import SchoofPsi19NineGroup

/-! The compact unreduced 2P + 8P source is genuine 10P whenever its
remaining Ψ₆ factor is nonzero at a Ψ₁₉ root. -/
namespace Cryptopals.SchoofPsi19TenAltGroup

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

theorem tenth_source_data_at_root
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
    (sixNonzero : (W.preΨ (6 : ℤ)).eval₂ hom x ≠ 0)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    let raw10 := denotePoint hom x y
      (sourceAddDistinct two (sourceDouble curveA four))
    xCoord (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))
      (10 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      raw10.x / raw10.z ^ 2 ∧
    10 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 := by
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
  let raw10 := denotePoint hom x y (sourceAddDistinct two raw8)
  have psi4Nonzero :=
    Cryptopals.SchoofPsi19SevenEightRoot.fourth_nonzero_at_root hom x root
  have eightNonzero :=
    (Cryptopals.SchoofPsi19SevenEightRoot.seventh_eighth_nonzero_at_root
      hom x root).2
  have tenNonzero :=
    (Cryptopals.SchoofPsi19LowerRoot.lower_factors_nonzero_at_root
      hom x root).2
  have z2 : (denotePoint hom x y two).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawScalarDenominators.two_z_at_curve]
    exact mul_ne_zero twoNonzero yNonzero
  have z4 : (denotePoint hom x y four).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawScalarDenominators.four_z_at_curve]
    exact mul_ne_zero (mul_ne_zero twoNonzero psi4Nonzero) yNonzero
  have z8 : (denotePoint hom x y raw8).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi17EightZ.source_eighth_z_at_curve]
    exact mul_ne_zero (mul_ne_zero twoNonzero eightNonzero) yNonzero
  have psi2Value : W.Ψ₂Sq.eval₂ hom x = 4 * y ^ 2 := by
    rw [← Cryptopals.SchoofPsi7PublishedBase.psi2_represents]
    exact Cryptopals.SchoofPsi17EightXMeaning.psi2_at_curve
      hom x y curve
  have psi2Nonzero : W.Ψ₂Sq.eval₂ hom x ≠ 0 := by
    rw [psi2Value, show (4 : K) * y ^ 2 = (2 * y) ^ 2 by ring]
    exact pow_ne_zero 2 (mul_ne_zero twoNonzero yNonzero)
  have z10 : raw10.z ≠ 0 := by
    rw [Cryptopals.SchoofPsi19TenAltZ.source_tenth_z_at_curve
      hom x y curve]
    exact mul_ne_zero
      (mul_ne_zero
        (neg_ne_zero.mpr
          (mul_ne_zero (mul_ne_zero tenNonzero sixNonzero)
            psi2Nonzero))
        (mul_ne_zero twoNonzero yNonzero))
      (mul_ne_zero
        (mul_ne_zero twoNonzero eightNonzero) yNonzero)
  have q0raw : q.raw = denotePoint hom x y origin := by
    change (⟨x, y, 1⟩ : Point K) = denotePoint hom x y origin
    exact (Cryptopals.SchoofPsi13SourcePointBridge.origin_at_root
      hom x y).symm
  have q2raw : q2.raw = denotePoint hom x y two := by
    change doubleHost a q.raw = _
    rw [q0raw]
    exact (Cryptopals.SchoofPsi13RawScalarHost.checked_double_is_host
      hom x y curve origin two
      Cryptopals.SchoofPsi13RawScalarTwo.checked z2).symm
  have q4raw : q4.raw = denotePoint hom x y four := by
    change doubleHost a q2.raw = _
    rw [q2raw]
    exact (Cryptopals.SchoofPsi13RawScalarHost.checked_double_is_host
      hom x y curve two four
      Cryptopals.SchoofPsi13RawScalarFour.checked z4).symm
  have q8raw : q8.raw = denotePoint hom x y raw8 := by
    change doubleHost a q4.raw = _
    rw [q4raw]
    exact (Cryptopals.SchoofPsi13RawScalarHost.checked_double_is_host
      hom x y curve four raw8 rfl z8).symm
  have q10raw : q10.raw = raw10 := by
    change addHost a q2.raw q8.raw = _
    rw [q2raw, q8raw]
    exact (Cryptopals.SchoofPsi13RawScalarHost.checked_add_is_host
      hom x y curve two raw8 (sourceAddDistinct two raw8) rfl z10).symm
  have d0 : decoded q = P := decoded_affineCertified a b x y onCurve
  have d2 : decoded q2 = 2 • P := by
    rw [show q2 = double twoNonzero q by rfl, decoded_double, d0]
    simp only [two_nsmul]
  have d4 : decoded q4 = 4 • P := by
    rw [show q4 = double twoNonzero q2 by rfl, decoded_double, d2]
    simp only [show 4 = 2 + 2 by decide, add_nsmul]
  have d8 : decoded q8 = 8 • P := by
    rw [show q8 = double twoNonzero q4 by rfl, decoded_double, d4]
    simp only [show 8 = 4 + 4 by decide, add_nsmul]
  have d10 : decoded q10 = 10 • P := by
    rw [show q10 = add twoNonzero q2 q8 by rfl,
      decoded_add, d2, d8]
    simp only [show 10 = 2 + 8 by decide, add_nsmul]
  have x10 : xCoord a b (decoded q10) =
      q10.raw.x / q10.raw.z ^ 2 := by
    simp only [xCoord, pointX, decoded, groupAffine_decode]
    simp [affine, show q10.raw.z ≠ 0 by rw [q10raw]; exact z10]
  have finite10 : q10.raw.z ≠ 0 := by rw [q10raw]; exact z10
  have nonzero10 : decoded q10 ≠ 0 := by
    simp [decoded, decode, finite10]
  constructor
  · rw [← d10, x10, q10raw]
  · exact d10 ▸ nonzero10

end Cryptopals.SchoofPsi19TenAltGroup
