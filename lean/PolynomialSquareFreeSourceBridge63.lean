import PolynomialFactorCertificateBitEntry63
import SquareFreeSource63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

namespace Cryptopals.PolynomialSquareFreeSourceBridge63

open GF128WordPolynomial GF128WordSquareFree
open SquareFreeSource63
open PolynomialEvenCoefficients63
open PolynomialSquareFreeCertificateBitWork63

/-- The same source recursion as `SquareFreeSource63.run`, before its final
stable multiplicity sort. The checked implementation also emits this order. -/
def unsortedRun (input : Input) : List Entry :=
  let current := extraction input
  if _unit : remaining input = [1] then
    current.entries
  else
    current.entries ++ double (unsortedRun (rootInput input))
  termination_by input.value.length
  decreasing_by exact root_strict input _unit

theorem checked_eq_unsorted (input : Input) :
    squareFreeChecked input.value input.nonempty input.monic =
      some (unsortedRun input) := by
  have derivativeEmpty : derivativeWords (remaining input) = [] :=
    (derivativeWords_empty_iff_oddCoefficientsZero _).2
      ((odd_check_exact _).mp (remaining_check input))
  rw [squareFreeChecked, unsortedRun]
  by_cases unit : (yunLoop (yunInitial input.value input.nonempty)).2.repeated = [1]
  · have sourceUnit : remaining input = [1] := by
      rw [remaining_eq]
      exact unit
    simp only [unit, sourceUnit, dite_true, extraction_entries_eq]
  · have recursive := checked_eq_unsorted (rootInput input)
    have sourceNonunit : remaining input ≠ [1] := by
      rw [remaining_eq]
      exact unit
    have derivativeHost : derivativeWords
        (yunLoop (yunInitial input.value input.nonempty)).2.repeated = [] := by
      rw [← remaining_eq input]
      exact derivativeEmpty
    have rootEq : trimWords (squareRootWords
        (yunLoop (yunInitial input.value input.nonempty)).2.repeated) =
        (rootInput input).value := by
      rw [← remaining_eq input]
      exact (indexed_root_exact _).symm
    simp only [unit, sourceNonunit, derivativeHost, dite_false, dite_true,
      extraction_entries_eq]
    simp only [rootEq, recursive, Option.map_some, double]
  termination_by input.value.length
  decreasing_by
    apply root_strict input
    rw [remaining_eq]
    exact unit

theorem checked_certified_eq_unsorted (input : Input) :
    squareFreeCheckedCertified input.value input.nonempty input.monic =
      some (unsortedRun input) := by
  obtain ⟨layers, accepted⟩ := squareFreeCheckedCertified_complete
    input.value input.nonempty input.monic
  have raw := accepted_raw_layers input.value input.nonempty input.monic
    layers accepted
  rw [checked_eq_unsorted input] at raw
  have same := Option.some.inj raw
  subst layers
  exact accepted

theorem bit_checked_eq_unsorted (input : Input) :
    (checkedCertifiedWithBitWork input.value input.nonempty input.monic).1 =
      some (unsortedRun input) := by
  rw [checked_certified_bit_result]
  exact checked_certified_eq_unsorted input

end Cryptopals.PolynomialSquareFreeSourceBridge63
