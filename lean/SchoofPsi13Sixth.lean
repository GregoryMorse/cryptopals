import SchoofPsi13TriplePoint

/-! Sixth multiple at a thirteenth-division root: doubling the certified
    nonvertical third multiple gives a finite nonidentity point. -/
namespace Cryptopals.SchoofPsi13Sixth

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofTorsionFibers

theorem psi13_root_sixth_affine
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (13 : ℤ)).eval x = 0) :
    ∃ u v : K,
      u = ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ
        (3 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq
          (3 : ℤ)).eval x ∧
      v = y * ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (6 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ^ 4 ∧
      v ≠ 0 ∧
      6 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 ∧
      xCoord a b (6 • WeierstrassCurve.Affine.Point.some x y onCurve) =
        ((3 * u ^ 2 + a) / (2 * v)) ^ 2 - 2 * u := by
  obtain ⟨u, v, tripleOnCurve, triplePoint, uEq, vEq, vNonzero⟩ :=
    Cryptopals.SchoofPsi13TriplePoint.psi13_root_triple_affine
      a b x y onCurve twoNonzero root
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  let u6 := ((3 * u ^ 2 + a) / (2 * v)) ^ 2 - 2 * u
  let v6 := (3 * u ^ 2 + a) / (2 * v) * (u - u6) - v
  have sixthAffine : groupAffine a b (6 • P) = some (u6, v6) := by
    have six : 6 • P = (3 • P) + (3 • P) := by
      rw [show (6 : ℕ) = 3 + 3 by decide, add_nsmul]
    rw [six, triplePoint]
    exact group_double_nonvertical a b u v tripleOnCurve
      twoNonzero vNonzero
  have sixthNonzero : 6 • P ≠ 0 := by
    intro zero
    rw [zero] at sixthAffine
    simp [groupAffine] at sixthAffine
  have sixthX : xCoord a b (6 • P) = u6 := by
    simp [xCoord, pointX, sixthAffine]
  exact ⟨u, v, uEq, vEq, vNonzero,
    sixthNonzero, sixthX⟩

end Cryptopals.SchoofPsi13Sixth
