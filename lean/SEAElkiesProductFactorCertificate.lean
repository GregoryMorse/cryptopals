import SchoofIntBridge
import SchoofDivisionSource

set_option autoImplicit false

/-! An accepted SEA kernel is checked against the full odd division
polynomial by both Euclidean remainder and an independent schoolbook
quotient reconstruction. The product equality alone certifies divisibility;
the division loop is needed only to find the quotient. -/
namespace Cryptopals.SEAElkiesProductFactorCertificate

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofDivisionSource

theorem exact_product_certifies_factor (p : Nat)
    [Fact (Nat.Prime p)]
    (kernel quotient polynomial : List Int)
    (reconstructed :
      normalizeFieldArray p
        (multiplyIntegerLoops p quotient kernel) =
      normalizeFieldArray p polynomial) :
    fromCoefficients (castCoefficients p kernel) ∣
      fromCoefficients (castCoefficients p polynomial) := by
  have equality := congrArg
    (fun values => fromCoefficients (castCoefficients p values))
    reconstructed
  rw [normalizeFieldArray_polynomial,
    normalizeFieldArray_polynomial,
    multiplyIntegerLoops_correct] at equality
  exact ⟨fromCoefficients (castCoefficients p quotient),
    by rw [_root_.mul_comm]; exact equality.symm⟩

/-- Every genuine monic factor passes the independent reconstruction check
with the quotient returned by the source-shaped Euclidean divider. -/
theorem source_factor_reconstructs_of_dvd (p : Nat)
    [Fact (Nat.Prime p)] (initial polynomial : List Int)
    (divides :
      fromCoefficients (castCoefficients p (initial ++ [1])) ∣
        fromCoefficients (castCoefficients p polynomial)) :
    normalizeFieldArray p
      (multiplyIntegerLoops p
        (sourceDivisionResult p initial polynomial 1 1 (by simp)).1
        (initial ++ [1])) =
      normalizeFieldArray p polynomial := by
  have remainderZero := sourceDivisionResult_remainder_nil_of_dvd
    p initial polynomial 1 1 (by simp) divides
  have certificate :=
    (sourceDivisionResult_certificate p initial polynomial 1 1
      (by simp)).1
  rw [remainderZero] at certificate
  have product :
      fromCoefficients (castCoefficients p (initial ++ [1])) *
        fromCoefficients (castCoefficients p
          (sourceDivisionResult p initial polynomial 1 1
            (by simp)).1) =
        fromCoefficients (castCoefficients p polynomial) := by
    simpa [castCoefficients, fromCoefficients_empty] using certificate
  apply normalizeFieldArray_eq_of_polynomial_eq p
  rw [multiplyIntegerLoops_correct, _root_.mul_comm]
  exact product

theorem exact_product_guard_iff_factor (p : Nat)
    [Fact (Nat.Prime p)] (initial polynomial : List Int) :
    (∃ quotient : List Int,
      normalizeFieldArray p
        (multiplyIntegerLoops p quotient (initial ++ [1])) =
          normalizeFieldArray p polynomial) ↔
      fromCoefficients (castCoefficients p (initial ++ [1])) ∣
        fromCoefficients (castCoefficients p polynomial) := by
  constructor
  · rintro ⟨quotient, reconstructed⟩
    exact exact_product_certifies_factor p (initial ++ [1])
      quotient polynomial reconstructed
  · intro divides
    exact ⟨(sourceDivisionResult p initial polynomial 1 1 (by simp)).1,
      source_factor_reconstructs_of_dvd p initial polynomial divides⟩

theorem odd_product_certifies_division_factor (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (largeField : 3 < p) (positive : 0 < ell)
    (odd : ell % 2 = 1)
    (kernel quotient coefficients : List Int)
    (returned : divisionPolynomial p a b ell = some coefficients)
    (reconstructed :
      normalizeFieldArray p
        (multiplyIntegerLoops p quotient kernel) =
      normalizeFieldArray p coefficients) :
    fromCoefficients (castCoefficients p kernel) ∣
      (SchoofTorsionRing.shortCurve
        (a : ZMod p) (b : ZMod p)).preΨ (ell : Int) := by
  rw [← divisionPolynomial_returned_meaning p a b ell largeField
    positive odd coefficients returned]
  exact exact_product_certifies_factor p kernel quotient coefficients
    reconstructed

end Cryptopals.SEAElkiesProductFactorCertificate
