import SchoofPsi13ScalarHostPath
import SchoofPsi13ScalarCrossMeaning
import SchoofPsi13SourcePointBridge
import SchoofProjectiveScale
import SchoofConsecutiveTorsion

/-! Transport the checked 6P/7P identity into the actual elliptic-curve
    group and conclude that every published Psi-13 root is 13-torsion. -/
namespace Cryptopals.SchoofPsi13ScalarGroup

open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveScale
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofTorsionFibers
open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofPsi13JacobianMeaning

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem fast_root_implies_thirteen_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    [(shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic]
    (onCurve : (shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x) :
    13 • WeierstrassCurve.Affine.Point.some x y onCurve = 0 := by
  let a := hom (-95051 : ZMod field)
  let b := hom (11279326 : ZMod field)
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  let q := affineCertified a b x y onCurve
  let q2 := double twoNonzero q
  let q3 := add twoNonzero q q2
  let q4 := double twoNonzero q2
  let q6 := double twoNonzero q3
  let q7 := add twoNonzero q3 q4
  have q0raw : q.raw = denotePoint hom x y
      Cryptopals.SchoofPsi13ScalarData.origin := by
    change (⟨x, y, 1⟩ : Point K) =
      denotePoint hom x y Cryptopals.SchoofPsi13ScalarData.origin
    exact (Cryptopals.SchoofPsi13SourcePointBridge.origin_at_root
      hom x y).symm
  have q2raw : q2.raw = denotePoint hom x y
      Cryptopals.SchoofPsi13ScalarData.two := by
    change doubleHost a q.raw = _
    rw [q0raw]
    exact (Cryptopals.SchoofPsi13ScalarHostPath.two_is_host_double
      hom x y root curve).symm
  have q3raw : q3.raw = denotePoint hom x y
      Cryptopals.SchoofPsi13ScalarData.three := by
    change addHost a q.raw q2.raw = _
    rw [q0raw, q2raw]
    exact (Cryptopals.SchoofPsi13ScalarHostPath.three_is_host_add
      hom x y root curve).symm
  have q4raw : q4.raw = denotePoint hom x y
      Cryptopals.SchoofPsi13ScalarData.four := by
    change doubleHost a q2.raw = _
    rw [q2raw]
    exact (Cryptopals.SchoofPsi13ScalarHostPath.four_is_host_double
      hom x y root curve).symm
  have q6raw : q6.raw = denotePoint hom x y
      Cryptopals.SchoofPsi13ScalarData.six := by
    change doubleHost a q3.raw = _
    rw [q3raw]
    exact (Cryptopals.SchoofPsi13ScalarHostPath.six_is_host_double
      hom x y root curve).symm
  have q7raw : q7.raw = denotePoint hom x y
      Cryptopals.SchoofPsi13ScalarData.seven := by
    change addHost a q3.raw q4.raw = _
    rw [q3raw, q4raw]
    exact (Cryptopals.SchoofPsi13ScalarHostPath.seven_is_host_add
      hom x y root curve).symm
  have dq : decoded q = P := by
    exact decoded_affineCertified a b x y onCurve
  have d2 : decoded q2 = 2 • P := by
    rw [show q2 = double twoNonzero q by rfl,
      decoded_double, dq]
    simp only [two_nsmul]
  have d3 : decoded q3 = 3 • P := by
    rw [show q3 = add twoNonzero q q2 by rfl,
      decoded_add, dq, d2]
    simp only [show 3 = 1 + 2 by decide, add_nsmul, one_nsmul]
  have d4 : decoded q4 = 4 • P := by
    rw [show q4 = double twoNonzero q2 by rfl,
      decoded_double, d2]
    simp only [show 4 = 2 + 2 by decide, add_nsmul]
  have d6 : decoded q6 = 6 • P := by
    rw [show q6 = double twoNonzero q3 by rfl,
      decoded_double, d3]
    simp only [show 6 = 3 + 3 by decide, add_nsmul]
  have d7 : decoded q7 = 7 • P := by
    rw [show q7 = add twoNonzero q3 q4 by rfl,
      decoded_add, d3, d4]
    simp only [show 7 = 3 + 4 by decide, add_nsmul]
  have z6 : q6.raw.z ≠ 0 := by
    rw [q6raw]
    exact Cryptopals.SchoofPsi13ScalarUnitMeaning.six_z_nonzero
      hom x y root curve
  have z7 : q7.raw.z ≠ 0 := by
    rw [q7raw]
    exact Cryptopals.SchoofPsi13ScalarUnitMeaning.seven_z_nonzero
      hom x y root
  have pNonzero : P ≠ 0 := by simp [P]
  have sixNonzero : 6 • P ≠ 0 := by
    rw [← d6]
    simp [decoded, decode, z6]
  have sevenNonzero : 7 • P ≠ 0 := by
    rw [← d7]
    simp [decoded, decode, z7]
  have x6 : xCoord a b (decoded q6) =
      q6.raw.x / q6.raw.z ^ 2 := by
    simp only [xCoord, pointX, decoded, groupAffine_decode]
    simp [affine, z6]
  have x7 : xCoord a b (decoded q7) =
      q7.raw.x / q7.raw.z ^ 2 := by
    simp only [xCoord, pointX, decoded, groupAffine_decode]
    simp [affine, z7]
  have same : xCoord a b (6 • P) = xCoord a b (7 • P) := by
    rw [← d6, ← d7, x6, x7, q6raw, q7raw]
    exact Cryptopals.SchoofPsi13ScalarCrossMeaning.sixth_seventh_same_x_at_root
      hom x y root curve
  have killed :=
    Cryptopals.SchoofConsecutiveTorsion.consecutive_same_x_implies_odd_torsion
      a b 6 P pNonzero sixNonzero sevenNonzero
      (by simpa using same)
  simpa [P] using killed

end Cryptopals.SchoofPsi13ScalarGroup
