import SchoofPsi13Exceptional
import SchoofPsi11TripleY

/-! The actual third multiple at a Ψ₁₁ root is affine, with both
    division-polynomial coordinates and a nonzero ordinate. -/
namespace Cryptopals.SchoofPsi13TriplePoint

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofTorsionFibers

private theorem point_of_groupAffine_some
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) (point : (shortCurve a b).Point)
    (u v : K) (coordinate : groupAffine a b point = some (u, v)) :
    ∃ proof : (shortCurve a b).Nonsingular u v,
      point = WeierstrassCurve.Affine.Point.some u v proof := by
  cases point with
  | zero => simp [groupAffine] at coordinate
  | some x y proof =>
      simp only [groupAffine, Option.some.injEq,
        Prod.mk.injEq] at coordinate
      rcases coordinate with ⟨rfl, rfl⟩
      exact ⟨proof, rfl⟩

theorem psi13_root_triple_affine
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (13 : ℤ)).eval x = 0) :
    ∃ (u v : K) (proof : (shortCurve a b).Nonsingular u v),
      3 • WeierstrassCurve.Affine.Point.some x y onCurve =
        WeierstrassCurve.Affine.Point.some u v proof ∧
      u = ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ
        (3 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq
          (3 : ℤ)).eval x ∧
      v = y * ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (6 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ^ 4 ∧
      v ≠ 0 := by
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  let slope2 := (3 * x ^ 2 + a) / (2 * y)
  let u2 := slope2 ^ 2 - 2 * x
  let v2 := slope2 * (x - u2) - y
  let slope3 := (y - v2) / (x - u2)
  let u3 := slope3 ^ 2 - u2 - x
  let v3 := slope3 * (u2 - u3) - v2
  have yNonzero :=
    Cryptopals.SchoofPsi13Exceptional.psi13_root_nonvertical
      a b x y onCurve root
  have psi3Nonzero :=
    Cryptopals.SchoofPsi13Exceptional.psi13_root_psi3_nonzero
      a b x y onCurve twoNonzero root
  have psi6Nonzero :=
    Cryptopals.SchoofPsi13Exceptional.psi13_root_psi6_nonzero
      a b x y onCurve twoNonzero root
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := onCurve.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have twiceAffine : groupAffine a b (2 • P) = some (u2, v2) := by
    change groupAffine a b (P + P) = _
    exact group_double_nonvertical a b x y onCurve twoNonzero yNonzero
  obtain ⟨doubleOnCurve, twicePoint⟩ :=
    point_of_groupAffine_some a b (2 • P) u2 v2 twiceAffine
  have distinct2 : u2 ≠ x :=
    Cryptopals.SchoofPsi5Double.double_x_ne_original_of_psi3_nonzero
      a b x y curve twoNonzero yNonzero psi3Nonzero
  have thriceAffine : groupAffine a b (3 • P) = some (u3, v3) := by
    have three : 3 • P = (2 • P) + P := by
      rw [show (3 : ℕ) = 2 + 1 by decide, add_nsmul]
      simp
    rw [three, twicePoint]
    exact group_add_distinct a b u2 v2 x y
      doubleOnCurve onCurve distinct2
  obtain ⟨tripleOnCurve, thricePoint⟩ :=
    point_of_groupAffine_some a b (3 • P) u3 v3 thriceAffine
  have u3Eq : u3 =
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ
        (3 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq
          (3 : ℤ)).eval x := by
    have h := Cryptopals.SchoofPsi7GroupLaw.triple_x_eq_actual_division_formula
      a b x y onCurve twoNonzero yNonzero psi3Nonzero
    rw [thricePoint] at h
    simpa [xCoord, pointX, groupAffine,
      Cryptopals.QuadraticTwistCount.shortCurve,
      Cryptopals.SchoofTorsionRing.shortCurve] using h
  have v3Eq : v3 = y *
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (6 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ^ 4 := by
    exact Cryptopals.SchoofPsi11TripleY.triple_y_eq_division_formula
      a b x y curve twoNonzero yNonzero psi3Nonzero
  have v3Nonzero : v3 ≠ 0 := by
    rw [v3Eq]
    exact div_ne_zero (mul_ne_zero yNonzero psi6Nonzero)
      (pow_ne_zero 4 psi3Nonzero)
  exact ⟨u3, v3, tripleOnCurve, thricePoint,
    u3Eq, v3Eq, v3Nonzero⟩

end Cryptopals.SchoofPsi13TriplePoint
