import ConcreteCurvePointCount
import Mathlib.FieldTheory.IsAlgClosed.AlgebraicClosure
import Mathlib.Algebra.Polynomial.Degree.SmallDegree
import Mathlib.Algebra.Polynomial.FieldDivision

/-! Algebraic hypotheses of the published cubic Stepanov point-count bound.
    A monic cubic stays degree three over an algebraic closure, and therefore
    cannot be a square there. The analytic estimate itself is not imported. -/
namespace Cryptopals.StepanovPremises

open Cryptopals.ConcreteCurve Cryptopals.ConcreteCurvePointCount

theorem short_polynomial_nat_degree (b : F) :
    (shortPolynomial b).natDegree = 3 := by
  have hform : shortPolynomial b =
      Polynomial.C (1 : F) * Polynomial.X ^ 3 +
      Polynomial.C (0 : F) * Polynomial.X ^ 2 +
      Polynomial.C (-95051 : F) * Polynomial.X + Polynomial.C b := by
    simp [shortPolynomial, sub_eq_add_neg]
  rw [hform]
  exact Polynomial.natDegree_cubic (one_ne_zero : (1 : F) ≠ 0)

theorem field_card : Fintype.card F =
    233970423115425145524320034830162017933 := by
  change Fintype.card (ZMod 233970423115425145524320034830162017933) = _
  simp

theorem field_characteristic_ne_two : ringChar F ≠ 2 := by
  change ringChar (ZMod 233970423115425145524320034830162017933) ≠ 2
  rw [ZMod.ringChar_zmod_n]
  decide

theorem field_exceeds_six_degrees (b : F) :
    6 * (shortPolynomial b).natDegree < Fintype.card F := by
  rw [short_polynomial_nat_degree, field_card]
  decide

theorem degree_three_not_square
    {K : Type*} [Field K] (f : Polynomial K)
    (hdeg : f.natDegree = 3) : ¬∃ g : Polynomial K, g * g = f := by
  rintro ⟨g, hg⟩
  have hf : f ≠ 0 := by
    intro hz
    simp [hz] at hdeg
  have hgne : g ≠ 0 := by
    intro hz
    apply hf
    simpa [hz] using hg.symm
  have hdegree := congrArg Polynomial.natDegree hg
  rw [Polynomial.natDegree_mul hgne hgne, hdeg] at hdegree
  omega

theorem short_polynomial_not_square_over_closure (b : F) :
    ¬∃ g : Polynomial (AlgebraicClosure F), g * g =
      Polynomial.map (algebraMap F (AlgebraicClosure F)) (shortPolynomial b) := by
  apply degree_three_not_square
  simpa using short_polynomial_nat_degree b

end Cryptopals.StepanovPremises
