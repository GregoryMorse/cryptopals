import SchoofPsi13ConverseLower

/-! A nonidentity point killed by 17 has no smaller zero multiple.  In
particular the initial doublings in the checked Ψ₁₇ source path stay finite. -/
namespace Cryptopals.SchoofPsi17ConverseLower

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofTorsionFibers

theorem seventeen_torsion_small_multiples_nonzero
    {G : Type*} [AddCommGroup G] (P : G)
    (nonzero : P ≠ 0) (killed : 17 • P = 0)
    (n : ℕ) (positive : 0 < n) (small : n < 17) : n • P ≠ 0 := by
  have orderDvd : addOrderOf P ∣ 17 :=
    (addOrderOf_dvd_iff_nsmul_eq_zero).2 killed
  have prime : Nat.Prime 17 := by decide
  have orderEq : addOrderOf P = 17 := by
    rcases (Nat.dvd_prime prime).1 orderDvd with one | seventeen
    · have pZero : P = 0 := by
        have h : 1 • P = 0 :=
          (addOrderOf_dvd_iff_nsmul_eq_zero).1 (by rw [one])
        simpa using h
      exact False.elim (nonzero pZero)
    · exact seventeen
  intro zero
  have divides : 17 ∣ n := by
    rw [← orderEq]
    exact (addOrderOf_dvd_iff_nsmul_eq_zero).2 zero
  omega

theorem seventeen_torsion_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (killed : 17 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    y ≠ 0 := by
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have doubleNonzero := seventeen_torsion_small_multiples_nonzero
    P (WeierstrassCurve.Affine.Point.some_ne_zero onCurve)
    killed 2 (by decide) (by decide)
  intro zeroY
  subst y
  have doubleZero : 2 • P = 0 := by
    apply groupAffine_injective a b
    simp only [two_nsmul]
    rw [group_double_vertical a b x onCurve]
    rfl
  exact doubleNonzero doubleZero

theorem seventeen_torsion_psi4_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 17 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ₄).eval x ≠ 0 := by
  intro zero
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have fourthZero : 4 • P = 0 :=
    Cryptopals.SchoofPsi7GroupLaw.psi4_zero_implies_four_torsion
      a b x y onCurve twoNonzero
      (seventeen_torsion_nonvertical a b x y onCurve killed) zero
  exact (seventeen_torsion_small_multiples_nonzero P
    (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) killed
    4 (by decide) (by decide)) fourthZero

theorem seventeen_torsion_first_eighth_distinct_x
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (P : (shortCurve a b).Point)
    (nonzero : P ≠ 0) (killed : 17 • P = 0) :
    xCoord a b P ≠ xCoord a b (8 • P) := by
  intro equalX
  have eightNonzero := seventeen_torsion_small_multiples_nonzero
    P nonzero killed 8 (by decide) (by decide)
  rcases xCoord_fiber_eq_or_neg a b P (8 • P)
      nonzero eightNonzero equalX with same | opposite
  · have sevenZero : 7 • P = 0 := by
      apply add_right_cancel (b := P)
      calc
        7 • P + P = 8 • P := by
          rw [show (8 : ℕ) = 7 + 1 by decide, add_nsmul, one_nsmul]
        _ = P := same.symm
        _ = 0 + P := (zero_add P).symm
    exact (seventeen_torsion_small_multiples_nonzero
      P nonzero killed 7 (by decide) (by decide)) sevenZero
  · have nineZero : 9 • P = 0 := by
      calc
        9 • P = P + 8 • P := by
          rw [show (9 : ℕ) = 1 + 8 by decide, add_nsmul, one_nsmul]
        _ = 0 :=
          (congrArg (fun Q => Q + 8 • P) opposite).trans
            (neg_add_cancel (8 • P))
    exact (seventeen_torsion_small_multiples_nonzero
      P nonzero killed 9 (by decide) (by decide)) nineZero

end Cryptopals.SchoofPsi17ConverseLower
