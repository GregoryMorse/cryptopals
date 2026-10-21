import SchoofPsi17ConverseLower
import SchoofPsi17EightXMeaning
import SchoofPsi13RawScalarHost
import SchoofPsi13RawScalarDenominators
import SchoofPsi13SourcePointBridge
import SchoofProjectiveScale

/-! The source doubling to 8P is finite for every nonidentity point of
order 17. This direction derives finiteness from the group order, rather
than assuming the Ψ₁₇ root condition. -/
namespace Cryptopals.SchoofPsi17ConverseEight

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint denotePair)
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

theorem eighth_source_data_of_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 17 • WeierstrassCurve.Affine.Point.some x y onCurve = 0)
    (curve : y * y = (denote [11279326, -95051, 0, 1]).eval₂ hom x)
    (psi4Nonzero : W.preΨ₄.eval₂ hom x ≠ 0) :
    let raw8 := denotePoint hom x y (sourceDouble curveA four)
    raw8.z ≠ 0 ∧
      xCoord (hom (-95051 : ZMod field))
        (hom (11279326 : ZMod field))
        (8 • WeierstrassCurve.Affine.Point.some x y onCurve) =
        raw8.x / raw8.z ^ 2 ∧
      (double twoNonzero
        (double twoNonzero
          (double twoNonzero
            (affineCertified (hom (-95051 : ZMod field))
              (hom (11279326 : ZMod field)) x y onCurve)))).raw = raw8 := by
  let a := hom (-95051 : ZMod field)
  let b := hom (11279326 : ZMod field)
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  let q := affineCertified a b x y onCurve
  let q2 := double twoNonzero q
  let q4 := double twoNonzero q2
  let q8 := double twoNonzero q4
  let raw8 := sourceDouble curveA four
  have yNonzero :=
    Cryptopals.SchoofPsi17ConverseLower.seventeen_torsion_nonvertical
      a b x y onCurve killed
  have z2 : (denotePoint hom x y two).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawScalarDenominators.two_z_at_curve]
    exact mul_ne_zero twoNonzero yNonzero
  have z4 : (denotePoint hom x y four).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawScalarDenominators.four_z_at_curve]
    exact mul_ne_zero (mul_ne_zero twoNonzero psi4Nonzero) yNonzero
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
  have nonzero8 : 8 • P ≠ 0 :=
    Cryptopals.SchoofPsi17ConverseLower.seventeen_torsion_small_multiples_nonzero
      P (WeierstrassCurve.Affine.Point.some_ne_zero onCurve)
      killed 8 (by decide) (by decide)
  have q4Finite : q4.raw.z ≠ 0 := by rw [q4raw]; exact z4
  have q4YNonzero : q4.raw.y ≠ 0 := by
    intro zeroY
    have q8Infinite : q8.raw.z = 0 := by
      change (doubleHost a q4.raw).z = 0
      simp [doubleHost, q4Finite, zeroY, infinity]
    apply nonzero8
    rw [← d8]
    simp [decoded, decode, q8Infinite]
  have q8raw : q8.raw = denotePoint hom x y raw8 := by
    have source :=
      Cryptopals.SchoofPsi13RawMeaning.source_double_at_curve
        hom x y curve curveA four
    have coefficient : denotePair hom x y curveA = a := by
      simpa [a, curveA] using
        Cryptopals.SchoofPsi13JacobianMeaning.scalar_at_root hom x y (-95051)
    rw [coefficient, ← q4raw] at source
    change doubleHost a q4.raw = _
    rw [source]
    simp [doubleHost, q4Finite, q4YNonzero]
  have z8 : (denotePoint hom x y raw8).z ≠ 0 := by
    rw [← q8raw]
    intro zeroZ
    apply nonzero8
    rw [← d8]
    simp [decoded, decode, zeroZ]
  have x8 : xCoord a b (decoded q8) =
      q8.raw.x / q8.raw.z ^ 2 := by
    simp only [xCoord, pointX, decoded, groupAffine_decode]
    simp [affine, show q8.raw.z ≠ 0 by rw [q8raw]; exact z8]
  refine ⟨z8, ?_, q8raw⟩
  rw [← d8, x8, q8raw]

theorem eighth_classical_x_of_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 17 • WeierstrassCurve.Affine.Point.some x y onCurve = 0)
    (curve : y * y = (denote [11279326, -95051, 0, 1]).eval₂ hom x)
    (psi4Nonzero : W.preΨ₄.eval₂ hom x ≠ 0) :
    xCoord (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))
      (8 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      (W.Φ (8 : ℤ)).eval₂ hom x /
        (W.ΨSq (8 : ℤ)).eval₂ hom x := by
  have data := eighth_source_data_of_torsion hom x y onCurve
    twoNonzero killed curve psi4Nonzero
  rw [data.2.1]
  exact Cryptopals.SchoofPsi17EightXMeaning.source_eighth_fraction_at_curve
    hom x y curve

end Cryptopals.SchoofPsi17ConverseEight
