import PolynomialCertificateNoDivision63
import PolynomialReconstructionWidth63

set_option autoImplicit false
set_option Elab.async false

/-! Manual coefficient-list equality for the public postcondition and its
source-shaped list/word comparison charge. -/
namespace Cryptopals.PolynomialCertificateEqualityWork63

open GF128WordPolynomial GF128WordDivision
open PolynomialCertificateNoDivision63

abbrev Word := GF128Bit.Word
abbrev Result := PolynomialNormalization63.Result

def equalWordsWithWork : List Word → List Word → Bool × Nat
  | [], [] => (true, 1)
  | [], _ :: _ => (false, 1)
  | _ :: _, [] => (false, 1)
  | left :: leftRest, right :: rightRest =>
      if left = right then
        let tail := equalWordsWithWork leftRest rightRest
        (tail.1, 130 + tail.2)
      else (false, 130)

theorem equal_words_with_work_result (left right : List Word) :
    (equalWordsWithWork left right).1 = decide (left = right) := by
  induction left generalizing right with
  | nil => cases right <;> simp [equalWordsWithWork]
  | cons head tail ih =>
      cases right with
      | nil => simp [equalWordsWithWork]
      | cons other rest =>
          by_cases same : head = other
          · subst other
            simp [equalWordsWithWork, ih]
          · simp [equalWordsWithWork, same]

theorem equal_words_with_work_le (left right : List Word) :
    (equalWordsWithWork left right).2 ≤ 130 * left.length + 1 := by
  induction left generalizing right with
  | nil => cases right <;> simp [equalWordsWithWork]
  | cons head tail ih =>
      cases right with
      | nil => simp [equalWordsWithWork]
      | cons other rest =>
          by_cases same : head = other
          · subst other
            have later := ih rest
            simp only [equalWordsWithWork, ↓reduceIte,
              List.length_cons]
            omega
          · simp only [equalWordsWithWork, same, ↓reduceIte,
              List.length_cons]
            omega

def certificateManualEq (value : List Word) (result : Result) : Bool :=
  if nonempty : trimWords value ≠ [] then
    decide (result.leading = (trimWords value).getLast nonempty) &&
      budgetCheckNoDiv result.entries ((trimWords value).length - 1) &&
        (equalWordsWithWork
          (PolynomialNormalization63.reconstruct result)
          (trimWords value)).1
  else false

theorem certificate_manual_eq_eq (value : List Word) (result : Result) :
    certificateManualEq value result = certificateNoDiv value result := by
  simp only [certificateManualEq, certificateNoDiv,
    equal_words_with_work_result]

def factorManualEq (value : List Word) : Option Result :=
  (PolynomialFinalSort63.checked value).bind fun result =>
    if certificateManualEq value result then some result else none

theorem factor_manual_eq_eq_public (value : List Word) :
    factorManualEq value = PolynomialPostcondition63.factor value := by
  simp only [factorManualEq, PolynomialPostcondition63.factor,
    certificate_manual_eq_eq, certificate_no_div_eq]

def acceptedEqualityWork (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  let result := PolynomialFinalSort63.factorNonzero value nonempty
  (equalWordsWithWork (PolynomialNormalization63.reconstruct result)
    (trimWords value)).2

theorem accepted_equality_work_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    acceptedEqualityWork value nonempty ≤
      130 * ((denote value).natDegree + 1) + 1 := by
  let result := PolynomialFinalSort63.factorNonzero value nonempty
  have width := PolynomialReconstructionWidth63.accepted_reconstruct_width
    (denote value).natDegree result
    (PolynomialCertificateBudgetBridge63.accepted_result_degree_budget
      value nonempty)
  have cost := equal_words_with_work_le
    (PolynomialNormalization63.reconstruct result) (trimWords value)
  unfold acceptedEqualityWork
  exact cost.trans (Nat.add_le_add_right (Nat.mul_le_mul_left 130 width) 1)

noncomputable def publicManualEqCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  publicNoDivCharge value nonempty + acceptedEqualityWork value nonempty

def publicManualEqCap (length degree : Nat) : Nat :=
  publicNoDivCap length degree + (130 * (degree + 1) + 1)

theorem public_manual_eq_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    publicManualEqCharge value nonempty ≤
      publicManualEqCap value.length (denote value).natDegree := by
  unfold publicManualEqCharge publicManualEqCap
  exact Nat.add_le_add
    (public_no_div_charge_le value nonempty)
    (accepted_equality_work_le value nonempty)

end Cryptopals.PolynomialCertificateEqualityWork63
