import PolynomialPublicDdfControllerWork63
import PolynomialFactorCoveredComponents63

set_option autoImplicit false
set_option Elab.async false

/-! Combine the already checked source-shaped charges for the public
factorization route. This is an accounting theorem, not a machine-time bound:
each component charge retains its own stated primitive-operation model. -/
namespace Cryptopals.PolynomialPublicFactorCombinedWork63

open GF128WordPolynomial GF128WordDivision
open PolynomialPublicDdfControllerWork63
open PolynomialFactorCoveredComponents63

abbrev Word := GF128Bit.Word

noncomputable def combinedCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  coveredFactorComponents value nonempty +
    publicDdfChargedWork value nonempty

def combinedCap (length degree : Nat) : Nat :=
  coveredFactorComponentsCap length degree + publicDdfChargedCap degree

theorem combined_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    combinedCharge value nonempty ≤
      combinedCap value.length (denote value).natDegree := by
  unfold combinedCharge combinedCap
  exact Nat.add_le_add
    (covered_factor_components_le value nonempty)
    (public_ddf_charged_work_le value nonempty)

noncomputable def factorWordsWithCombinedCharge (value : List Word)
    (nonempty : trimWords value ≠ []) :
    List (GF128WordEDF.EDFBucket × Nat) × Nat :=
  ((factorWordsWithPublicDdfChargedWork value nonempty).leaves,
    combinedCharge value nonempty)

theorem factor_words_with_combined_charge_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithCombinedCharge value nonempty).1 =
      GF128WordFullFactorization.factorWords value nonempty :=
  factor_words_with_public_ddf_charged_work_result value nonempty

theorem factor_words_with_combined_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithCombinedCharge value nonempty).2 ≤
      combinedCap value.length (denote value).natDegree :=
  combined_charge_le value nonempty

theorem combined_entry_route_same_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithCombinedCharge value nonempty).1 =
      (PolynomialFactorCertificateBitEntry63.factorWordsWithEntryAndCheckBits
        value nonempty).1 := by
  rw [factor_words_with_combined_charge_result,
    covered_components_result]

end Cryptopals.PolynomialPublicFactorCombinedWork63
