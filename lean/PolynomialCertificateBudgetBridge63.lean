import PolynomialPostcondition63
import GF128HostCertificate63

set_option autoImplicit false
set_option Elab.async false

/-! The executable postcondition's stricter factor-degree budget check
implies the host reconstruction loop's degree-budget guard. -/
namespace Cryptopals.PolynomialCertificateBudgetBridge63

open PolynomialPostcondition63 GF128HostCertificate63

abbrev Entry := PolynomialNormalization63.Entry

theorem budget_check_implies_degree_budget (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    degreeBudget remaining entries = true := by
  induction entries generalizing remaining with
  | nil =>
      simpa [budgetCheck, degreeBudget] using accepted
  | cons entry rest ih =>
      simp only [budgetCheck] at accepted
      split at accepted
      · rename_i checked
        have properties := checked
        rw [entryCheck, Bool.and_eq_true, decide_eq_true_eq] at properties
        obtain ⟨⟨multiplicity, positiveDegree, within, _, _⟩, _⟩ := properties
        have tail := ih _ accepted
        simp only [degreeBudget, Bool.and_eq_true, decide_eq_true_eq]
        exact ⟨⟨⟨multiplicity, positiveDegree⟩, within⟩, tail⟩
      · cases accepted

theorem accepted_result_budget_check (value : List GF128Bit.Word)
    (nonempty : GF128WordPolynomial.trimWords value ≠ []) :
    budgetCheck
      (PolynomialFinalSort63.factorNonzero value nonempty).entries
      (GF128WordPolynomial.denote value).natDegree = true := by
  have accepted := computed_certificate value nonempty
  rw [certificate] at accepted
  simp only [dite_eq_left nonempty, Bool.and_eq_true] at accepted
  rw [← input_degree value nonempty]
  exact accepted.1.2

theorem accepted_result_degree_budget (value : List GF128Bit.Word)
    (nonempty : GF128WordPolynomial.trimWords value ≠ []) :
    degreeBudget (GF128WordPolynomial.denote value).natDegree
      (PolynomialFinalSort63.factorNonzero value nonempty).entries = true := by
  exact budget_check_implies_degree_budget _ _
    (accepted_result_budget_check value nonempty)

end Cryptopals.PolynomialCertificateBudgetBridge63
