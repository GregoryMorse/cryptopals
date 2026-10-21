import SchoofPsi11ConverseLower

/-! The third ordinate formula without assuming an eleventh-division root.
    It excludes Ψ₆ = 0 at every nonzero eleven-torsion point. -/
namespace Cryptopals.SchoofPsi11ConverseTriple

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup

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

theorem triple_ordinate_of_lower_denominators
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3Nonzero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0) :
    ∃ (u v : K) (proof : (shortCurve a b).Nonsingular u v),
      3 • WeierstrassCurve.Affine.Point.some x y onCurve =
        WeierstrassCurve.Affine.Point.some u v proof ∧
      u = ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ
        (3 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq
          (3 : ℤ)).eval x ∧
      v = y * ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (6 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ^ 4 := by
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  let slope2 := (3 * x ^ 2 + a) / (2 * y)
  let u2 := slope2 ^ 2 - 2 * x
  let v2 := slope2 * (x - u2) - y
  let slope3 := (y - v2) / (x - u2)
  let u3 := slope3 ^ 2 - u2 - x
  let v3 := slope3 * (u2 - u3) - v2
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
    simpa [Cryptopals.SchoofTorsionFibers.xCoord,
      Cryptopals.SchoofTorsionFibers.pointX, groupAffine,
      Cryptopals.QuadraticTwistCount.shortCurve,
      Cryptopals.SchoofTorsionRing.shortCurve] using h
  have v3Eq : v3 = y *
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (6 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ^ 4 :=
    Cryptopals.SchoofPsi11TripleY.triple_y_eq_division_formula
      a b x y curve twoNonzero yNonzero psi3Nonzero
  exact ⟨u3, v3, tripleOnCurve, thricePoint, u3Eq, v3Eq⟩

theorem eleven_torsion_psi6_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      11 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (6 : ℤ)).eval x ≠ 0 := by
  intro zero
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  obtain ⟨u, v, onTriple, triplePoint, _, ordinate⟩ :=
    triple_ordinate_of_lower_denominators a b x y onCurve
      twoNonzero
      (Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_nonvertical
        a b x y onCurve torsion)
      (Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_psi3_nonzero
        a b x y onCurve twoNonzero torsion)
  have vZero : v = 0 := by
    rw [ordinate, zero]
    simp
  clear ordinate
  subst v
  have sixZero : 6 • P = 0 := by
    have six : 6 • P = (3 • P) + (3 • P) := by
      rw [show (6 : ℕ) = 3 + 3 by decide, add_nsmul]
    rw [six, triplePoint]
    apply groupAffine_injective a b
    rw [group_double_vertical a b u onTriple]
    rfl
  exact (Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_small_multiples_nonzero P
      (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) torsion).2.2.2.2
        sixZero

end Cryptopals.SchoofPsi11ConverseTriple
