import SchoofPsi13ConverseLower
import SchoofPsi11ConverseTriple

/-! A 13-torsion point cannot have a vanishing sixth division
    polynomial: that would make its genuine triple vertical. -/
namespace Cryptopals.SchoofPsi13ConverseTriple

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup

theorem thirteen_torsion_psi6_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 13 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (6 : ℤ)).eval x ≠ 0 := by
  intro zero
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  obtain ⟨u, v, onTriple, triplePoint, _, ordinate⟩ :=
    Cryptopals.SchoofPsi11ConverseTriple.triple_ordinate_of_lower_denominators
      a b x y onCurve twoNonzero
      (Cryptopals.SchoofPsi13ConverseLower.thirteen_torsion_nonvertical
        a b x y onCurve killed)
      (Cryptopals.SchoofPsi13ConverseLower.thirteen_torsion_psi3_nonzero
        a b x y onCurve twoNonzero killed)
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
  exact (Cryptopals.SchoofPsi13ConverseLower.thirteen_torsion_small_multiples_nonzero
    P (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) killed
    6 (by decide) (by decide)) sixZero

end Cryptopals.SchoofPsi13ConverseTriple
