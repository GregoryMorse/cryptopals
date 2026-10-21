import SchoofPsi19ConverseInitial
import SchoofPsi7GroupLaw
import SchoofProjectiveGroup

/-! Early scalar and division-polynomial nonvanishing for a point of
exact order nineteen, without assuming it is a Ψ₁₉ root. -/
namespace Cryptopals.SchoofPsi19ConverseLower

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofTorsionFibers

theorem nineteen_torsion_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (killed : 19 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    y ≠ 0 := by
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have doubleNonzero :=
    Cryptopals.SchoofPrimeTorsion.nineteen_torsion_small_multiples_nonzero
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

theorem nineteen_torsion_psi4_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 19 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ₄).eval x ≠ 0 := by
  intro zero
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have fourthZero : 4 • P = 0 :=
    Cryptopals.SchoofPsi7GroupLaw.psi4_zero_implies_four_torsion
      a b x y onCurve twoNonzero
      (nineteen_torsion_nonvertical a b x y onCurve killed) zero
  exact
    (Cryptopals.SchoofPrimeTorsion.nineteen_torsion_small_multiples_nonzero
      P (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) killed
      4 (by decide) (by decide)) fourthZero

theorem nineteen_torsion_second_eighth_distinct_x
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (P : (shortCurve a b).Point)
    (nonzero : P ≠ 0) (killed : 19 • P = 0) :
    xCoord a b (2 • P) ≠ xCoord a b (8 • P) := by
  intro equalX
  have secondNonzero :=
    Cryptopals.SchoofPrimeTorsion.nineteen_torsion_small_multiples_nonzero
      P nonzero killed 2 (by decide) (by decide)
  have eighthNonzero :=
    Cryptopals.SchoofPrimeTorsion.nineteen_torsion_small_multiples_nonzero
      P nonzero killed 8 (by decide) (by decide)
  rcases xCoord_fiber_eq_or_neg a b (2 • P) (8 • P)
      secondNonzero eighthNonzero equalX with same | opposite
  · have sixthZero : 6 • P = 0 := by
      apply add_right_cancel (b := 2 • P)
      calc
        6 • P + 2 • P = 8 • P := by
          rw [← add_nsmul]
        _ = 2 • P := same.symm
        _ = 0 + 2 • P := (zero_add _).symm
    exact
      (Cryptopals.SchoofPrimeTorsion.nineteen_torsion_small_multiples_nonzero
        P nonzero killed 6 (by decide) (by decide)) sixthZero
  · have tenthZero : 10 • P = 0 := by
      calc
        10 • P = 2 • P + 8 • P := by
          rw [show (10 : ℕ) = 2 + 8 by decide, add_nsmul]
        _ = 0 := (congrArg (fun Q => Q + 8 • P) opposite).trans
          (neg_add_cancel (8 • P))
    exact
      (Cryptopals.SchoofPrimeTorsion.nineteen_torsion_small_multiples_nonzero
        P nonzero killed 10 (by decide) (by decide)) tenthZero

theorem nineteen_torsion_first_eighth_distinct_x
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (P : (shortCurve a b).Point)
    (nonzero : P ≠ 0) (killed : 19 • P = 0) :
    xCoord a b P ≠ xCoord a b (8 • P) := by
  intro equalX
  have eighthNonzero :=
    Cryptopals.SchoofPrimeTorsion.nineteen_torsion_small_multiples_nonzero
      P nonzero killed 8 (by decide) (by decide)
  rcases xCoord_fiber_eq_or_neg a b P (8 • P)
      nonzero eighthNonzero equalX with same | opposite
  · have sevenZero : 7 • P = 0 := by
      apply add_right_cancel (b := P)
      calc
        7 • P + P = 8 • P := by
          rw [show (8 : ℕ) = 7 + 1 by decide, add_nsmul, one_nsmul]
        _ = P := same.symm
        _ = 0 + P := (zero_add P).symm
    exact
      (Cryptopals.SchoofPrimeTorsion.nineteen_torsion_small_multiples_nonzero
        P nonzero killed 7 (by decide) (by decide)) sevenZero
  · have nineZero : 9 • P = 0 := by
      calc
        9 • P = P + 8 • P := by
          rw [show (9 : ℕ) = 1 + 8 by decide, add_nsmul, one_nsmul]
        _ = 0 := (congrArg (fun Q => Q + 8 • P) opposite).trans
          (neg_add_cancel (8 • P))
    exact
      (Cryptopals.SchoofPrimeTorsion.nineteen_torsion_small_multiples_nonzero
        P nonzero killed 9 (by decide) (by decide)) nineZero

end Cryptopals.SchoofPsi19ConverseLower
