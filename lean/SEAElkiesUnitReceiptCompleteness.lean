import SEAElkiesUnitProductCertificate
import SchoofInverseBridge

set_option autoImplicit false

/-! A genuine unit of a positive-degree canonical kernel has a checked
schoolbook Bézout receipt. This shows that the added reconstruction guard
does not exclude genuine units in the formal source model. -/
namespace Cryptopals.SEAElkiesUnitReceiptCompleteness

open Polynomial SchoofTorsionRing SchoofIntBridge SchoofInverseBridge
open SEAElkiesUnitProductCertificate

private theorem schoolbook_comm (p : Nat) [Fact (Nat.Prime p)]
    (left right : List Int) :
    multiplyIntegerLoops p left right =
      multiplyIntegerLoops p right left := by
  have polynomial :
      fromCoefficients (castCoefficients p
        (multiplyIntegerLoops p left right)) =
      fromCoefficients (castCoefficients p
        (multiplyIntegerLoops p right left)) := by
    rw [multiplyIntegerLoops_correct, multiplyIntegerLoops_correct]
    exact _root_.mul_comm _ _
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p
    (multiplyIntegerLoops p left right)
    (multiplyIntegerLoops p right left) polynomial
  rwa [normalizeFieldArray_multiplyIntegerLoops,
    normalizeFieldArray_multiplyIntegerLoops] at arrays

theorem source_unit_has_product_receipt (p : Nat)
    [Fact (Nat.Prime p)] (initial value : List Int)
    (positive : 0 < initial.length)
    (modulusCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (valueCanonical : normalizeFieldArray p value = value)
    (unit : sourceMonicGcd p value (initial ++ [1]) = [1]) :
    ∃ inverse quotient : List Int,
      normalizeFieldArray p
        (multiplyIntegerLoops p value inverse) =
      normalizeFieldArray p
        (sourceIntegerAdd p
          (multiplyIntegerLoops p (initial ++ [1]) quotient) [1]) := by
  obtain ⟨finalC, lead, inverseLead, _, remainderOne, reconstruction⟩ :=
    source_inverse_mod_checked p initial value positive
      modulusCanonical valueCanonical unit
  let scaled := multiplyIntegerLoops p finalC [inverseLead]
  let inverse := (sourceDivisionResult p initial scaled 1 1 (by simp)).2
  let product := multiplyIntegerLoops p value inverse
  let check := sourceDivisionResult p initial product 1 1 (by simp)
  refine ⟨inverse, check.1, ?_⟩
  have restored :
      sourceIntegerAdd p
        (multiplyIntegerLoops p check.1 (initial ++ [1])) [1] =
      product := by
    simpa only [remainderOne] using reconstruction
  rw [schoolbook_comm] at restored
  exact congrArg (normalizeFieldArray p) restored.symm

theorem unit_product_receipt_iff_gcd_one (p : Nat)
    [Fact (Nat.Prime p)] (initial value : List Int)
    (positive : 0 < initial.length)
    (modulusCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (valueCanonical : normalizeFieldArray p value = value) :
    (∃ inverse quotient : List Int,
      normalizeFieldArray p
        (multiplyIntegerLoops p value inverse) =
      normalizeFieldArray p
        (sourceIntegerAdd p
          (multiplyIntegerLoops p (initial ++ [1]) quotient) [1])) ↔
    sourceMonicGcd p value (initial ++ [1]) = [1] := by
  constructor
  · rintro ⟨inverse, quotient, reconstructed⟩
    exact unit_product_certifies_gcd_one p value (initial ++ [1])
      inverse quotient reconstructed
  · exact source_unit_has_product_receipt p initial value positive
      modulusCanonical valueCanonical

end Cryptopals.SEAElkiesUnitReceiptCompleteness
