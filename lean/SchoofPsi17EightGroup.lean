import SchoofPsi17EightXMeaning
import SchoofPsi13RawScalarHost
import SchoofPsi13RawScalarDenominators
import SchoofPsi13SourcePointBridge
import SchoofProjectiveScale

/-! The certified unreduced source path to 8P represents the actual
    elliptic-curve group multiple at every classical Ψ₁₇ root. -/
namespace Cryptopals.SchoofPsi17EightGroup

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint denotePair)
open Cryptopals.SchoofPsi13ScalarData (two four)
open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveScale
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofTorsionFibers
open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem psi4_nonzero_at_root
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x : K)
    (root : (W.preΨ (17 : ℤ)).eval₂ hom x = 0) :
    W.preΨ₄.eval₂ hom x ≠ 0 := by
  have eightNonzero :=
    (Cryptopals.SchoofPsi17LowerRoot.lower_factors_nonzero_at_root
      hom x root).1
  have recurrence := shortCurve_prePsi_even_host
    (-95051 : ZMod field) (11279326 : ZMod field) 4
  have factor : W.preΨ (8 : ℤ) = W.preΨ₄ *
      (W.Ψ₃ ^ 2 * W.preΨ (6 : ℤ) -
        W.preΨ (5 : ℤ) ^ 2) := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      WeierstrassCurve.preΨ_two, WeierstrassCurve.preΨ_three,
      WeierstrassCurve.preΨ_four, _root_.one_mul] using recurrence
  have h := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x) factor
  simp only [Polynomial.eval₂_mul] at h
  intro zero
  apply eightNonzero
  rw [h, zero, zero_mul]

theorem eighth_classical_x_at_root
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
    (root : (W.preΨ (17 : ℤ)).eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofPsi7PublishedBase.denote
        [11279326, -95051, 0, 1]).eval₂ hom x) :
    xCoord (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))
      (8 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      (W.Φ (8 : ℤ)).eval₂ hom x /
        (W.ΨSq (8 : ℤ)).eval₂ hom x := by
  let a := hom (-95051 : ZMod field)
  let b := hom (11279326 : ZMod field)
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  let q := affineCertified a b x y onCurve
  let q2 := double twoNonzero q
  let q4 := double twoNonzero q2
  let q8 := double twoNonzero q4
  have psi4Nonzero := psi4_nonzero_at_root hom x root
  have z2 : (denotePoint hom x y two).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawScalarDenominators.two_z_at_curve]
    exact mul_ne_zero twoNonzero yNonzero
  have z4 : (denotePoint hom x y four).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawScalarDenominators.four_z_at_curve]
    exact mul_ne_zero (mul_ne_zero twoNonzero psi4Nonzero) yNonzero
  let raw8 := sourceDouble curveA four
  have z8 : (denotePoint hom x y raw8).z ≠ 0 :=
    Cryptopals.SchoofPsi17EightZ.source_eighth_finite_at_root
      hom x y root twoNonzero yNonzero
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
  have x8 : xCoord a b (decoded q8) =
      q8.raw.x / q8.raw.z ^ 2 := by
    simp only [xCoord, pointX, decoded, groupAffine_decode]
    simp [affine, show q8.raw.z ≠ 0 by rw [q8raw]; exact z8]
  rw [← d8, x8, q8raw]
  exact Cryptopals.SchoofPsi17EightXMeaning.source_eighth_fraction_at_curve
    hom x y curve

end Cryptopals.SchoofPsi17EightGroup
