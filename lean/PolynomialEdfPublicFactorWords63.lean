import PolynomialEdfPublicFactorEntry63

set_option autoImplicit false

namespace Cryptopals.PolynomialEdfPublicFactorWords63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordFullFactorization PolynomialEdfPublicFactorEntry63

def normalizedInput (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) : SquareFreeSource63.Input :=
  let monic := monicWords_is_monic value nonempty
  { value := monicWords value
    nonempty := trimWords_nonempty_of_denote_nonzero _ monic.ne_zero
    canonical := monicWords_canonical value
    monic := monic }

/-- Monic normalization preserves the degree of every nonzero input. -/
theorem normalized_degree_eq (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    (denote (normalizedInput value nonempty).value).natDegree =
      (denote value).natDegree := by
  have associated := monicWords_associated value nonempty
  have originalNonzero := denote_nonzero_of_trim_nonempty value nonempty
  have normalizedNonzero := (monicWords_is_monic value nonempty).ne_zero
  apply Nat.le_antisymm
  · exact Polynomial.natDegree_le_of_dvd associated.2 originalNonzero
  · exact Polynomial.natDegree_le_of_dvd associated.1 normalizedNonzero

/-- The executable public entry uses exactly this normalized monic input. -/
theorem factor_words_uses_normalized_input (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    factorWords value nonempty =
      factorMonicWords (normalizedInput value nonempty).value
        (normalizedInput value nonempty).nonempty
        (normalizedInput value nonempty).monic := by
  rfl

/-- Covered EDF tree charge for the monic factorization invoked by the
    executable `factorWords` path. -/
noncomputable def factorWordsCoveredEdfWork (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  factorMonicCoveredEdfWork (normalizedInput value nonempty)

theorem factor_words_covered_edf_work_le (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    factorWordsCoveredEdfWork value nonempty ≤
      2 * PolynomialEDFCoveredTotalWork63.coveredEDFNodeWorkCap
        (denote value).natDegree * (denote value).natDegree := by
  have bound := factor_monic_covered_edf_work_le (normalizedInput value nonempty)
  rw [normalized_degree_eq value nonempty] at bound
  exact bound

end Cryptopals.PolynomialEdfPublicFactorWords63
