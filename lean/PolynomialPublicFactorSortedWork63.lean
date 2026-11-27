import PolynomialPublicFactorCombinedWork63
import PolynomialManualLexWork63

set_option autoImplicit false
set_option Elab.async false

/-! Add the checked final insertion-sort and manual lexicographic key
charges to the public factorization accounting bound. -/
namespace Cryptopals.PolynomialPublicFactorSortedWork63

open GF128WordPolynomial GF128WordDivision
open PolynomialPublicFactorCombinedWork63
open PolynomialFinalSortWork63 PolynomialManualLexWork63

abbrev Word := GF128Bit.Word

def finalSortCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  (factorSortWork value nonempty).comparisons +
    (factorSortWork value nonempty).consCells +
    (sortScan (PolynomialNormalization63.factors value nonempty) +
      sortBuildWork (PolynomialNormalization63.factors value nonempty))

def finalSortCap (degree : Nat) : Nat :=
  degree * degree + (degree * degree + degree) +
    (5 * (degree + 2)) * (degree * degree)

theorem final_sort_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    finalSortCharge value nonempty ≤
      finalSortCap (denote value).natDegree := by
  unfold finalSortCharge finalSortCap
  exact Nat.add_le_add
    (Nat.add_le_add
      (factor_sort_comparisons_le_degree_square value nonempty)
      (factor_sort_cons_le_degree_square_add_degree value nonempty))
    (factor_sort_scan_and_build_le_degree_bound value nonempty)

noncomputable def factorAndSortCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  combinedCharge value nonempty + finalSortCharge value nonempty

def factorAndSortCap (length degree : Nat) : Nat :=
  combinedCap length degree + finalSortCap degree

theorem factor_and_sort_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    factorAndSortCharge value nonempty ≤
      factorAndSortCap value.length (denote value).natDegree := by
  unfold factorAndSortCharge factorAndSortCap
  exact Nat.add_le_add
    (combined_charge_le value nonempty)
    (final_sort_charge_le value nonempty)

theorem sorted_result_eq_public (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorSortWork value nonempty).entries =
      (PolynomialFinalSort63.factorNonzero value nonempty).entries :=
  factor_sort_work_result value nonempty

theorem manual_sorted_result_eq_public (value : List Word)
    (nonempty : trimWords value ≠ []) :
    manualSort (PolynomialNormalization63.factors value nonempty) =
      (PolynomialFinalSort63.factorNonzero value nonempty).entries :=
  manual_factor_sort_eq_source value nonempty

end Cryptopals.PolynomialPublicFactorSortedWork63
