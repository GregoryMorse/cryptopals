import SchoofPsi13RawScalarHost
import SchoofPsi13RawScalarDenominators
import SchoofPsi13RawSevenXZFinal
import SchoofPsi13SourcePointBridge
import SchoofProjectiveScale
import SchoofPsi13ConverseGate

/-! The unreduced source computation of 7P is the actual group multiple,
    with its classical seventh division-polynomial x coordinate. -/
namespace Cryptopals.SchoofPsi13RawScalarGroup

open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveScale
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofTorsionFibers
open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint denotePair)
open Cryptopals.SchoofPsi13ScalarData (origin two three four seven)
open Cryptopals.SchoofPsi7PublishedBase (denote)

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem seventh_classical_x
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    [(shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic]
    (onCurve : (shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (yNonzero : y ≠ 0)
    (psi3Nonzero : (W.Ψ₃).eval₂ hom x ≠ 0)
    (psi4Nonzero : (W.preΨ₄).eval₂ hom x ≠ 0)
    (psi7Nonzero : (W.preΨ (7 : ℤ)).eval₂ hom x ≠ 0)
    (curve : y * y =
      (denote Cryptopals.SchoofPsi13FastPair.cubic).eval₂ hom x) :
    xCoord (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))
      (7 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      (W.Φ (7 : ℤ)).eval₂ hom x /
        (W.ΨSq (7 : ℤ)).eval₂ hom x := by
  let a := hom (-95051 : ZMod field)
  let b := hom (11279326 : ZMod field)
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  let q := affineCertified a b x y onCurve
  let q2 := double twoNonzero q
  let q3 := add twoNonzero q q2
  let q4 := double twoNonzero q2
  let q7 := add twoNonzero q3 q4
  have z2 : (denotePoint hom x y two).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawScalarDenominators.two_z_at_curve]
    exact mul_ne_zero twoNonzero yNonzero
  have z3 : (denotePoint hom x y three).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawScalarDenominators.three_z_at_curve]
    exact mul_ne_zero (neg_ne_zero.mpr
      (mul_ne_zero twoNonzero psi3Nonzero)) yNonzero
  have z4 : (denotePoint hom x y four).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawScalarDenominators.four_z_at_curve]
    exact mul_ne_zero (mul_ne_zero twoNonzero psi4Nonzero) yNonzero
  have qNonzero :=
    Cryptopals.SchoofPsi13RawSevenFractionMeaning.q_nonzero_at_curve
      hom x y curve psi3Nonzero psi4Nonzero yNonzero
  have z7 : (denotePoint hom x y seven).z ≠ 0 := by
    rw [Cryptopals.SchoofPsi13RawSevenFractionMeaning.seventh_z_at_curve]
    exact mul_ne_zero psi7Nonzero qNonzero
  let raw7 := Cryptopals.SchoofPsi13RawSource.sourceAddDistinct three four
  have z7raw : (denotePoint hom x y raw7).z ≠ 0 := by
    change denotePair hom x y raw7.z ≠ 0
    rw [Cryptopals.SchoofPsi13RawSevenXZFinal.seventh_z]
    exact z7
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
  have q3raw : q3.raw = denotePoint hom x y three := by
    change addHost a q.raw q2.raw = _
    rw [q0raw, q2raw]
    exact (Cryptopals.SchoofPsi13RawScalarHost.checked_add_is_host
      hom x y curve origin two three
      Cryptopals.SchoofPsi13RawScalarThree.checked z3).symm
  have q4raw : q4.raw = denotePoint hom x y four := by
    change doubleHost a q2.raw = _
    rw [q2raw]
    exact (Cryptopals.SchoofPsi13RawScalarHost.checked_double_is_host
      hom x y curve two four
      Cryptopals.SchoofPsi13RawScalarFour.checked z4).symm
  have q7raw : q7.raw = denotePoint hom x y raw7 := by
    change addHost a q3.raw q4.raw = _
    rw [q3raw, q4raw]
    exact (Cryptopals.SchoofPsi13RawScalarHost.checked_add_is_host
      hom x y curve three four raw7 rfl z7raw).symm
  have d0 : decoded q = P := decoded_affineCertified a b x y onCurve
  have d2 : decoded q2 = 2 • P := by
    rw [show q2 = double twoNonzero q by rfl, decoded_double, d0]
    simp only [two_nsmul]
  have d3 : decoded q3 = 3 • P := by
    rw [show q3 = add twoNonzero q q2 by rfl,
      decoded_add, d0, d2]
    simp only [show 3 = 1 + 2 by decide, add_nsmul, one_nsmul]
  have d4 : decoded q4 = 4 • P := by
    rw [show q4 = double twoNonzero q2 by rfl,
      decoded_double, d2]
    simp only [show 4 = 2 + 2 by decide, add_nsmul]
  have d7 : decoded q7 = 7 • P := by
    rw [show q7 = add twoNonzero q3 q4 by rfl,
      decoded_add, d3, d4]
    simp only [show 7 = 3 + 4 by decide, add_nsmul]
  have x7 : xCoord a b (decoded q7) =
      q7.raw.x / q7.raw.z ^ 2 := by
    simp only [xCoord, pointX, decoded, groupAffine_decode]
    simp [affine, show q7.raw.z ≠ 0 by rw [q7raw]; exact z7raw]
  rw [← d7, x7, q7raw]
  have xRaw : (denotePoint hom x y raw7).x =
      (denotePoint hom x y seven).x := by
    change denotePair hom x y raw7.x = denotePair hom x y seven.x
    rw [Cryptopals.SchoofPsi13RawSevenXZFinal.seventh_x]
  have zRaw : (denotePoint hom x y raw7).z =
      (denotePoint hom x y seven).z := by
    change denotePair hom x y raw7.z = denotePair hom x y seven.z
    rw [Cryptopals.SchoofPsi13RawSevenXZFinal.seventh_z]
  rw [xRaw, zRaw]
  exact Cryptopals.SchoofPsi13RawSevenFractionMeaning.seventh_fraction_of_finite
    hom x y z7

end Cryptopals.SchoofPsi13RawScalarGroup
