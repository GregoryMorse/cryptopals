import PolynomialEdfTerminalCells63

set_option autoImplicit false
set_option Elab.async false

/-! All explicit output-list construction charges on the checked,
output-equivalent cached-DDF/EDF factorization route. -/
namespace Cryptopals.PolynomialFactorOutputTotalCells63

open GF128WordPolynomial GF128WordDivision
open PolynomialEDFCheckedBucketLift63

noncomputable def checkedOutputListCells (input : SquareFreeSource63.Input) : Nat :=
  PolynomialEdfTerminalCells63.edfTerminalLeafCells (checkedBuckets input) +
    PolynomialEdfSplitAppend63.edfSplitAppendCells (checkedBuckets input) +
    PolynomialFactorOutputCells63.checkedOutputCells input

theorem checked_output_list_cells_le (input : SquareFreeSource63.Input) :
    checkedOutputListCells input ≤
      (denote input.value).natDegree *
        (2 * (denote input.value).natDegree - 1) +
      4 * (denote input.value).natDegree := by
  have terminals :=
    PolynomialEdfTerminalCells63.checked_edf_terminal_leaf_cells_le input
  have splits :=
    PolynomialEdfSplitAppend63.checked_edf_split_append_cells_le input
  have outer := PolynomialFactorOutputCells63.checked_output_cells_le input
  unfold checkedOutputListCells
  omega

theorem output_list_cap_closed (degree : Nat) :
    degree * (2 * degree - 1) + 4 * degree =
      2 * degree * degree + 3 * degree := by
  cases degree with
  | zero => simp
  | succ d =>
      have h : 2 * (d + 1) - 1 + 1 = 2 * (d + 1) := by omega
      have hm := congrArg (fun x : Nat => (d + 1) * x) h
      simp only [Nat.mul_add, Nat.mul_one] at hm
      nlinarith

noncomputable def factorWordsOutputListCells
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) : Nat :=
  checkedOutputListCells
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)

theorem factor_words_output_list_cells_le
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) :
    factorWordsOutputListCells value nonempty ≤
      2 * (denote value).natDegree * (denote value).natDegree +
        3 * (denote value).natDegree := by
  have bound := checked_output_list_cells_le
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)
  rw [PolynomialEdfPublicFactorWords63.normalized_degree_eq value nonempty] at bound
  rw [output_list_cap_closed] at bound
  exact bound

theorem covered_cached_factor_decomposes
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) :
    PolynomialEdfTerminalCells63.coveredCachedFactorWithTerminals value nonempty =
      PolynomialFactorCachedDdfCovered63.coveredCachedFactorCharge value nonempty +
        factorWordsOutputListCells value nonempty := by
  simp only [PolynomialEdfTerminalCells63.coveredCachedFactorWithTerminals,
    PolynomialEdfSplitAppend63.coveredCachedFactorWithAppends,
    PolynomialFactorOutputCells63.coveredCachedFactorWithOutput,
    PolynomialEdfTerminalCells63.factorWordsTerminalLeafCells,
    PolynomialEdfSplitAppend63.factorWordsSplitAppendCells,
    PolynomialFactorOutputCells63.factorWordsOutputCells,
    factorWordsOutputListCells, checkedOutputListCells]
  omega

theorem covered_cached_factor_closed_cap
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) :
    PolynomialEdfTerminalCells63.coveredCachedFactorWithTerminals value nonempty ≤
      PolynomialFactorCoveredComponents63.coveredFactorComponentsCap
        value.length (denote value).natDegree +
      PolynomialFactorCachedDdfCovered63.cachedDdfCoveredCap
        (denote value).natDegree +
      2 * (denote value).natDegree * (denote value).natDegree +
      3 * (denote value).natDegree := by
  rw [covered_cached_factor_decomposes]
  have base := PolynomialFactorCachedDdfCovered63.covered_cached_factor_charge_le
    value nonempty
  have output := factor_words_output_list_cells_le value nonempty
  omega

end Cryptopals.PolynomialFactorOutputTotalCells63
