import PolynomialCertificateOuterWork63
import PolynomialCertificateEntryNormalizeWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! A result-preserving execution trace for the checked route's final
certificate. The trace follows the actual early-exit entry list and uses
the manual outer trim, last-word walk and coefficient comparator. Field
operations inside the Rabin predicate and reconstruction have their
separate existing charges. -/
namespace Cryptopals.PolynomialCertificateTraceWork63

open GF128WordPolynomial PolynomialPostcondition63
open PolynomialCertificateOuterWork63
open PolynomialCertificateEqualityWork63
open PolynomialCertificateNoDivision63
open PolynomialCertificateEntryNormalizeWork63

abbrev Word := GF128Bit.Word
abbrev Result := PolynomialNormalization63.Result

def certificateTrace (value : List Word) (result : Result) : Bool × Nat :=
  let trimmed := (outerTrimWithWork value).result
  match (lastWithWork trimmed).1 with
  | none => (false, outerCertificateCharge value)
  | some leading =>
      let budget := budgetCheckWithNormalization result.entries
        (trimmed.length - 1)
      let equal := equalWordsWithWork
        (PolynomialNormalization63.reconstruct result) trimmed
      (decide (result.leading = leading) && budget.1 && equal.1,
        outerCertificateCharge value + budget.2 + equal.2)

theorem certificate_trace_result (value : List Word) (result : Result) :
    (certificateTrace value result).1 = certificateManualOuter value result := by
  unfold certificateTrace certificateManualOuter
  simp only [budget_check_with_normalization_result,
    budget_check_no_div_eq, equal_words_with_work_result]
  cases (lastWithWork (outerTrimWithWork value).result).1 <;> rfl

def factorWithCertificateTrace (value : List Word) : Option Result × Nat :=
  match PolynomialFinalSort63.checked value with
  | none => (none, 0)
  | some result =>
      let checked := certificateTrace value result
      (if checked.1 then some result else none, checked.2)

theorem factor_with_certificate_trace_result (value : List Word) :
    (factorWithCertificateTrace value).1 = factorManualOuter value := by
  unfold factorWithCertificateTrace factorManualOuter
  cases checked : PolynomialFinalSort63.checked value with
  | none => rfl
  | some result =>
    simp only [certificate_trace_result, Option.bind_some]

theorem accepted_certificate_trace_charge (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (certificateTrace value
      (PolynomialFinalSort63.factorNonzero value nonempty)).2 =
      outerCertificateCharge value +
      (budgetCheckWithNormalization
        (PolynomialFinalSort63.factorNonzero value nonempty).entries
        ((trimWords value).length - 1)).2 +
      PolynomialCertificateEqualityWork63.acceptedEqualityWork value nonempty := by
  unfold certificateTrace
  simp only [outerTrimWithWork,
    last_with_work_result (trimWords value) nonempty]
  rfl

theorem accepted_certificate_trace_cap (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (certificateTrace value
      (PolynomialFinalSort63.factorNonzero value nonempty)).2 ≤
      (131 * value.length + 130) +
      ((denote value).natDegree *
        entryNormalizationCap (denote value).natDegree + 1) +
      (130 * ((denote value).natDegree + 1) + 1) := by
  have budget :=
    PolynomialCertificateBudgetBridge63.accepted_result_budget_check
      value nonempty
  have inputDegree := input_degree value nonempty
  have trace := accepted_budget_check_trace_cap
    (PolynomialFinalSort63.factorNonzero value nonempty).entries
    (denote value).natDegree budget
  have outer := outer_certificate_charge_le value
  have equal := accepted_equality_work_le value nonempty
  rw [accepted_certificate_trace_charge]
  rw [inputDegree]
  exact Nat.add_le_add (Nat.add_le_add outer trace) equal

theorem accepted_factor_trace_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    factorWithCertificateTrace value =
      (some (PolynomialFinalSort63.factorNonzero value nonempty),
        (certificateTrace value
          (PolynomialFinalSort63.factorNonzero value nonempty)).2) := by
  have accepted :
      (certificateTrace value
        (PolynomialFinalSort63.factorNonzero value nonempty)).1 = true := by
    rw [certificate_trace_result, certificate_manual_outer_eq,
      certificate_manual_eq_eq, certificate_no_div_eq]
    exact computed_certificate value nonempty
  simp [factorWithCertificateTrace,
    PolynomialFinalSort63.checked_accepts value nonempty, accepted]

end Cryptopals.PolynomialCertificateTraceWork63
