import SchoofPsi5Initial
import SchoofConsecutiveTorsion

/-! The next odd Schoof branch: the seventh division polynomial is the
    cross-product of the classical x-coordinate formulas for `[3]P` and
    `[4]P`. This is a universal polynomial identity, before specializing
    a field or assuming that the denominators are nonzero. -/

namespace Cryptopals.SchoofPsi7Initial

open Polynomial Cryptopals.SchoofTorsionRing

theorem classical_psi7_identity
    {K : Type*} [CommRing K] (a b : K) :
    (shortCurve a b).preΨ (7 : ℤ) =
      (shortCurve a b).preΨ (5 : ℤ) *
          (shortCurve a b).Ψ₃ ^ 3 -
        (shortCurve a b).preΨ₄ ^ 3 *
          (shortCurve a b).Ψ₂Sq ^ 2 := by
  simpa [show ¬ Even (3 : ℤ) by decide] using
    (WeierstrassCurve.preΨ_odd
    (W := shortCurve a b) (m := 3))

theorem classical_psi7_triple_quadruple_cross
    {K : Type*} [CommRing K] (a b : K) :
    (shortCurve a b).Φ (3 : ℤ) *
        (shortCurve a b).ΨSq (4 : ℤ) -
      (shortCurve a b).Φ (4 : ℤ) *
        (shortCurve a b).ΨSq (3 : ℤ) =
      (shortCurve a b).preΨ (7 : ℤ) := by
  rw [WeierstrassCurve.Φ_three, WeierstrassCurve.Φ_four,
    WeierstrassCurve.ΨSq_three, WeierstrassCurve.ΨSq_four,
    classical_psi7_identity,
    Cryptopals.SchoofPsi5Initial.classical_psi5_identity]
  ring

theorem classical_psi7_root_iff_triple_quadruple_x
    {K : Type*} [Field K] (a b x : K)
    (tripleDenominator :
      ((shortCurve a b).ΨSq (3 : ℤ)).eval x ≠ 0)
    (quadrupleDenominator :
      ((shortCurve a b).ΨSq (4 : ℤ)).eval x ≠ 0) :
    ((shortCurve a b).preΨ (7 : ℤ)).eval x = 0 ↔
      ((shortCurve a b).Φ (3 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (3 : ℤ)).eval x =
        ((shortCurve a b).Φ (4 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (4 : ℤ)).eval x := by
  rw [div_eq_div_iff tripleDenominator quadrupleDenominator]
  have cross := congrArg (fun f : Polynomial K => f.eval x)
    (classical_psi7_triple_quadruple_cross a b)
  simp only [Polynomial.eval_sub, Polynomial.eval_mul] at cross ⊢
  rw [← cross, sub_eq_zero]

/-- Once the division-polynomial coordinate formulas for `[3]P` and
    `[4]P` have been identified with the actual group law, a seventh
    division root annihilates the actual point. The coordinate formulas
    and nonexceptional denominators remain explicit premises here. -/
theorem psi7_root_implies_seven_torsion_of_coordinate_formulas
    {K : Type*} [Field K] [DecidableEq K]
    (a b x : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (point : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point)
    (nonzero : point ≠ 0)
    (threeNonzero : 3 • point ≠ 0)
    (fourNonzero : 4 • point ≠ 0)
    (tripleDenominator :
      ((shortCurve a b).ΨSq (3 : ℤ)).eval x ≠ 0)
    (quadrupleDenominator :
      ((shortCurve a b).ΨSq (4 : ℤ)).eval x ≠ 0)
    (tripleX : Cryptopals.SchoofTorsionFibers.xCoord a b
        (3 • point) =
      ((shortCurve a b).Φ (3 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (3 : ℤ)).eval x)
    (quadrupleX : Cryptopals.SchoofTorsionFibers.xCoord a b
        (4 • point) =
      ((shortCurve a b).Φ (4 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (4 : ℤ)).eval x)
    (root : ((shortCurve a b).preΨ (7 : ℤ)).eval x = 0) :
    7 • point = 0 := by
  have equalFractions :=
    (classical_psi7_root_iff_triple_quadruple_x
      a b x tripleDenominator quadrupleDenominator).mp root
  have sameX : Cryptopals.SchoofTorsionFibers.xCoord a b
        (3 • point) =
      Cryptopals.SchoofTorsionFibers.xCoord a b (4 • point) := by
    rw [tripleX, quadrupleX]
    exact equalFractions
  exact Cryptopals.SchoofConsecutiveTorsion.consecutive_same_x_implies_odd_torsion
    a b 3 point nonzero threeNonzero fourNonzero sameX

end Cryptopals.SchoofPsi7Initial
