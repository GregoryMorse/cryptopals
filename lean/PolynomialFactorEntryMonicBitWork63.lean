import GF128WordFullFactorization
import GF128WordMonicBitWork63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialFactorEntryMonicBitWork63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordFullFactorization
open GF128WordMonicBitWork63

abbrev Word := GF128Bit.Word

/-- Replace the executable entry-point normalization with its source-shaped
bit-costed implementation, then run the same complete monic factorization. -/
def factorWordsWithMonicBits (value : List Word)
    (nonempty : trimWords value ≠ []) :
    List (GF128WordEDF.EDFBucket × Nat) × Nat := by
  let normalized := monicWordsWithBitWork value
  have same : normalized.result = monicWords value := monic_bit_result value
  have monic : (denote normalized.result).Monic := by
    rw [same]
    exact monicWords_is_monic value nonempty
  have normalizedNonempty : trimWords normalized.result ≠ [] := by
    exact trimWords_nonempty_of_denote_nonzero normalized.result monic.ne_zero
  exact (factorMonicWords normalized.result normalizedNonempty monic,
    normalized.bitCharge)

theorem factor_words_with_monic_bits_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithMonicBits value nonempty).1 = factorWords value nonempty := by
  simp [factorWordsWithMonicBits, factorWords, monic_bit_result]

theorem factor_words_with_monic_bits_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithMonicBits value nonempty).2 ≤
      (value.length + 256) * (770 * 128) := by
  simpa [factorWordsWithMonicBits] using monic_bit_charge_le_length value

theorem factor_words_with_monic_bits_correct (value : List Word)
    (nonempty : trimWords value ≠ []) :
    C (GF128Rabin.wordToField ((trimWords value).getLast nonempty)) *
        factorProduct (factorWordsWithMonicBits value nonempty).1 = denote value ∧
      ∀ entry ∈ (factorWordsWithMonicBits value nonempty).1,
        Irreducible (denote entry.1.value) ∧ 0 < entry.2 := by
  rw [factor_words_with_monic_bits_result]
  exact factorWords_correct value nonempty

end Cryptopals.PolynomialFactorEntryMonicBitWork63
