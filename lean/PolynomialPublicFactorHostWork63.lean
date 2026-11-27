import PolynomialPublicFactorSortedWork63
import PolynomialWordRootReadout63

set_option autoImplicit false
set_option Elab.async false

/-! Compose the checked public factorization/sort charge with the
accepted-result candidate-block word-reversal charge. -/
namespace Cryptopals.PolynomialPublicFactorHostWork63

open GF128WordPolynomial GF128WordDivision
open PolynomialPublicFactorSortedWork63 PolynomialWordRootReadout63

abbrev Word := GF128Bit.Word

def acceptedHostSteps (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  encodedCandidateStepsWord
    (PolynomialFinalSort63.factorNonzero value nonempty)

theorem accepted_host_steps_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    acceptedHostSteps value nonempty ≤
      144 * (denote value).natDegree := by
  unfold acceptedHostSteps
  exact accepted_candidate_steps_word_le_degree
    (PolynomialPostcondition63.factor_accepts value nonempty)

noncomputable def factorSortHostCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  factorAndSortCharge value nonempty + acceptedHostSteps value nonempty

def factorSortHostCap (length degree : Nat) : Nat :=
  factorAndSortCap length degree + 144 * degree

theorem factor_sort_host_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    factorSortHostCharge value nonempty ≤
      factorSortHostCap value.length (denote value).natDegree := by
  unfold factorSortHostCharge factorSortHostCap
  exact Nat.add_le_add
    (factor_and_sort_charge_le value nonempty)
    (accepted_host_steps_le value nonempty)

theorem computed_host_blocks_eq_accepted (value : List Word)
    (nonempty : trimWords value ≠ []) :
    computedHostBlocks value = some
      (encodedCandidateBlocksWord
        (PolynomialFinalSort63.factorNonzero value nonempty)) :=
  computed_host_blocks_nonzero value nonempty

end Cryptopals.PolynomialPublicFactorHostWork63
