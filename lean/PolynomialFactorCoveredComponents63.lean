import PolynomialEdfPublicFactorWords63
import PolynomialFactorCertificateBitEntry63
import SquareFreeCoveredWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialFactorCoveredComponents63

open GF128WordPolynomial GF128WordDivision
open PolynomialEdfPublicFactorWords63

/-- A conservative sum of three already checked charges along the public
    factorization path: normalized square-free work, entry/certificate bit
    work, and the covered EDF recursion trees. -/
noncomputable def coveredFactorComponents (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  SquareFreeCoveredWork63.coveredSquareFreeCharge (normalizedInput value nonempty) +
    (PolynomialFactorCertificateBitEntry63.factorWordsWithEntryAndCheckBits
      value nonempty).2 +
    factorWordsCoveredEdfWork value nonempty

def coveredFactorComponentsCap (length degree : Nat) : Nat :=
  SquareFreeCoveredWork63.coveredSquareFreeCap degree +
    ((length + 256) * (770 * 128) +
      degree * SquareFreeBitWork63.monicGcdBitCap (degree + 1)) +
    2 * PolynomialEDFCoveredTotalWork63.coveredEDFNodeWorkCap degree * degree

theorem covered_factor_components_le (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    coveredFactorComponents value nonempty ≤
      coveredFactorComponentsCap value.length (denote value).natDegree := by
  have squarefree := SquareFreeCoveredWork63.covered_square_free_charge_le
    (normalizedInput value nonempty)
  rw [normalized_degree_eq value nonempty] at squarefree
  have entry :=
    PolynomialFactorCertificateBitEntry63.factor_words_with_entry_and_check_bits_charge_le
      value nonempty
  have edf := factor_words_covered_edf_work_le value nonempty
  unfold coveredFactorComponents coveredFactorComponentsCap
  exact Nat.add_le_add (Nat.add_le_add squarefree entry) edf

/-- The independently costed entry/certificate branch returns the same
    executable factorization result as the public `factorWords` call. -/
theorem covered_components_result (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    (PolynomialFactorCertificateBitEntry63.factorWordsWithEntryAndCheckBits
      value nonempty).1 = GF128WordFullFactorization.factorWords value nonempty :=
  PolynomialFactorCertificateBitEntry63.factor_words_with_entry_and_check_bits_result
    value nonempty

end Cryptopals.PolynomialFactorCoveredComponents63
