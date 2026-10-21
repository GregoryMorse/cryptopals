import SchoofPsi11ConverseTriple

/-! The fifth chord formula at a nonzero eleven-torsion point, with
    exceptional denominators excluded by coprimality. -/
namespace Cryptopals.SchoofPsi11ConverseFifth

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

theorem eleven_torsion_fifth_chord_x
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      11 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    let slope2 := (3 * x ^ 2 + a) / (2 * y)
    let u2 := slope2 ^ 2 - 2 * x
    let v2 := slope2 * (x - u2) - y
    let slope3 := (y - v2) / (x - u2)
    let u3 := slope3 ^ 2 - u2 - x
    let v3 := slope3 * (u2 - u3) - v2
    xCoord a b (5 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      ((v3 - v2) / (u3 - u2)) ^ 2 - u2 - u3 := by
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  let slope2 := (3 * x ^ 2 + a) / (2 * y)
  let u2 := slope2 ^ 2 - 2 * x
  let v2 := slope2 * (x - u2) - y
  let slope3 := (y - v2) / (x - u2)
  let u3 := slope3 ^ 2 - u2 - x
  let v3 := slope3 * (u2 - u3) - v2
  have yNonzero :=
    Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_nonvertical
      a b x y onCurve torsion
  have twiceAffine : groupAffine a b (2 • P) = some (u2, v2) := by
    change groupAffine a b (P + P) = _
    exact group_double_nonvertical a b x y onCurve twoNonzero yNonzero
  obtain ⟨doubleOnCurve, twicePoint⟩ :=
    point_of_groupAffine_some a b (2 • P) u2 v2 twiceAffine
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := onCurve.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have psi3Nonzero :=
    Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_psi3_nonzero
      a b x y onCurve twoNonzero torsion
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
  have distinct23 : u2 ≠ u3 := by
    have lower := Cryptopals.SchoofPsi11ConverseLower.eleven_torsion_small_multiples_nonzero P
        (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) torsion
    intro equal
    have same : xCoord a b (2 • P) = xCoord a b (3 • P) := by
      simpa [xCoord, pointX, twiceAffine, thriceAffine] using equal
    have fifthZero :=
      Cryptopals.SchoofConsecutiveTorsion.consecutive_same_x_implies_odd_torsion
        a b 2 P (WeierstrassCurve.Affine.Point.some_ne_zero onCurve)
        lower.1 lower.2.1 same
    exact lower.2.2.2.1 (by simpa using fifthZero)
  have fifthAffine : groupAffine a b (5 • P) =
      some (((v3 - v2) / (u3 - u2)) ^ 2 - u2 - u3,
        (v3 - v2) / (u3 - u2) *
          (u2 - (((v3 - v2) / (u3 - u2)) ^ 2 - u2 - u3)) - v2) := by
    have five : 5 • P = (2 • P) + (3 • P) := by
      rw [show (5 : ℕ) = 2 + 3 by decide, add_nsmul]
    rw [five, twicePoint, thricePoint]
    exact group_add_distinct a b u2 v2 u3 v3
      doubleOnCurve tripleOnCurve distinct23
  change xCoord a b (5 • P) =
    ((v3 - v2) / (u3 - u2)) ^ 2 - u2 - u3
  simp [xCoord, pointX, fifthAffine]

end Cryptopals.SchoofPsi11ConverseFifth
