import SchoofPsi19SevenEightRoot
import SchoofPsi19LowerRoot
import SchoofPsi17EightGroup
import SchoofPsi17NineZ
import SchoofPsi13RawScalarHost
import SchoofPsi13SourcePointBridge
import SchoofProjectiveScale

/-! The finite unreduced source path 8P + P represents the genuine 9P
    group multiple at every Ψ₁₉ root. Its classical Φ₉ identity is separate. -/
namespace Cryptopals.SchoofPsi19NineGroup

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

theorem ninth_source_data_at_root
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
    let raw9 := denotePoint hom x y
      (sourceAddDistinct origin (sourceDouble curveA four))
    xCoord (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))
      (9 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      raw9.x / raw9.z ^ 2 ∧
    8 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 ∧
    9 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 ∧
    ∃ q9 : Certified (hom (-95051 : ZMod field))
        (hom (11279326 : ZMod field)),
      q9.raw = raw9 ∧
        decoded q9 =
          9 • WeierstrassCurve.Affine.Point.some x y onCurve := by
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
  have psi4Nonzero :=
    Cryptopals.SchoofPsi19SevenEightRoot.fourth_nonzero_at_root hom x root
  have z2 : (denotePoint hom x y two).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawScalarDenominators.two_z_at_curve]
    exact mul_ne_zero twoNonzero yNonzero
  have z4 : (denotePoint hom x y four).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawScalarDenominators.four_z_at_curve]
    exact mul_ne_zero (mul_ne_zero twoNonzero psi4Nonzero) yNonzero
  have eighth :=
    (Cryptopals.SchoofPsi19SevenEightRoot.seventh_eighth_nonzero_at_root
      hom x root).2
  have z8 : (denotePoint hom x y raw8).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi17EightZ.source_eighth_z_at_curve]
    exact mul_ne_zero (mul_ne_zero twoNonzero eighth) yNonzero
  have seventh :=
    (Cryptopals.SchoofPsi19SevenEightRoot.seventh_eighth_nonzero_at_root
      hom x root).1
  have ninth :=
    (Cryptopals.SchoofPsi19LowerRoot.lower_factors_nonzero_at_root
      hom x root).1
  have z9 : (denotePoint hom x y raw9).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi17NineZ.source_ninth_z_at_curve hom x y curve]
    exact mul_ne_zero
      (mul_ne_zero (neg_ne_zero.mpr ninth) seventh)
      (mul_ne_zero (mul_ne_zero twoNonzero eighth) yNonzero)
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
  have q9raw : q9.raw = denotePoint hom x y raw9 := by
    change addHost a q.raw q8.raw = _
    rw [q0raw, q8raw]
    exact (Cryptopals.SchoofPsi13RawScalarHost.checked_add_is_host
      hom x y curve origin raw8 raw9 rfl z9).symm
  have d0 : decoded q = P := decoded_affineCertified a b x y onCurve
  have d2 : decoded q2 = 2 • P := by
    rw [show q2 = double twoNonzero q by rfl, decoded_double, d0]
    simp only [two_nsmul]
  have d4 : decoded q4 = 4 • P := by
    rw [show q4 = double twoNonzero q2 by rfl,
      decoded_double, d2]
    simp only [show 4 = 2 + 2 by decide, add_nsmul]
  have d8 : decoded q8 = 8 • P := by
    rw [show q8 = double twoNonzero q4 by rfl,
      decoded_double, d4]
    simp only [show 8 = 4 + 4 by decide, add_nsmul]
  have d9 : decoded q9 = 9 • P := by
    rw [show q9 = add twoNonzero q q8 by rfl,
      decoded_add, d0, d8]
    simp only [show 9 = 1 + 8 by decide, add_nsmul, one_nsmul]
  have x9 : xCoord a b (decoded q9) =
      q9.raw.x / q9.raw.z ^ 2 := by
    simp only [xCoord, pointX, decoded, groupAffine_decode]
    simp [affine, show q9.raw.z ≠ 0 by rw [q9raw]; exact z9]
  have finite8 : q8.raw.z ≠ 0 := by rw [q8raw]; exact z8
  have finite9 : q9.raw.z ≠ 0 := by rw [q9raw]; exact z9
  have nonzero8 : decoded q8 ≠ 0 := by
    simp [decoded, decode, finite8]
  have nonzero9 : decoded q9 ≠ 0 := by
    simp [decoded, decode, finite9]
  refine ⟨?_, ?_, ?_, q9, q9raw, d9⟩
  · rw [← d9, x9, q9raw]
  · exact d8 ▸ nonzero8
  · exact d9 ▸ nonzero9

theorem ninth_source_x_at_root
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
    let raw9 := denotePoint hom x y
      (sourceAddDistinct origin (sourceDouble curveA four))
    xCoord (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))
      (9 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      raw9.x / raw9.z ^ 2 :=
  (ninth_source_data_at_root hom x y onCurve twoNonzero yNonzero
    root curve).1

end Cryptopals.SchoofPsi19NineGroup
