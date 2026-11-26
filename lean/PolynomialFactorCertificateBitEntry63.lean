import PolynomialSquareFreeLayerWidth63
import GF128WordMonicBitWork63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialFactorCertificateBitEntry63

open Polynomial GF128WordPolynomial GF128WordSquareFree
open GF128WordFullFactorization
open PolynomialSquareFreeCertificateBitWork63
open PolynomialSquareFreeLayerWidth63
open GF128WordDivision GF128WordGCD GF128WordMonicBitWork63

abbrev Word := GF128Bit.Word

/-- Select accepted layers from the bit-costed certificate result itself.
The proof of acceptance erases at runtime. -/
def certifiedLayersWithCheckBits (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    { layers : List (List Word × Nat) //
      squareFreeCheckedCertified value nonempty monic = some layers } × Nat :=
  let checked := checkedCertifiedWithBitWork value nonempty monic
  let certified : { layers : List (List Word × Nat) //
      squareFreeCheckedCertified value nonempty monic = some layers } := by
    have accepted : checked.1 ≠ none := by
      intro rejected
      have existing := (certifiedSquareFreeLayers value nonempty monic).2
      rw [checked_certified_bit_result value nonempty monic,
        existing] at rejected
      contradiction
    cases result : checked.1 with
    | none => exact False.elim (accepted result)
    | some layers =>
        have original : squareFreeCheckedCertified value nonempty monic =
            some layers := by
          rw [← checked_certified_bit_result value nonempty monic]
          exact result
        exact ⟨layers, original⟩
  (certified, checked.2)

theorem certified_layers_with_check_bits_result (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    (certifiedLayersWithCheckBits value nonempty monic).1 =
      certifiedSquareFreeLayers value nonempty monic := by
  apply Subtype.ext
  exact Option.some.inj
    ((certifiedLayersWithCheckBits value nonempty monic).1.2.symm.trans
      (certifiedSquareFreeLayers value nonempty monic).2)

theorem certified_layers_with_check_bits_charge (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    (certifiedLayersWithCheckBits value nonempty monic).2 =
      (checkedCertifiedWithBitWork value nonempty monic).2 := by
  rfl

/-- Feed the bit-costed checker's accepted layers into the existing DDF/EDF
factorization, retaining the checker's exact Euclidean GCD bit charge. -/
def factorMonicWordsWithCheckBits (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    List (GF128WordEDF.EDFBucket × Nat) × Nat :=
  let certified := certifiedLayersWithCheckBits value nonempty monic
  let quality := squareFreeCheckedCertified_sound value nonempty monic
    certified.1.1 certified.1.2
  (certifiedLayersRun certified.1.1 quality.2.1 quality.2.2,
    certified.2)

theorem factor_monic_words_with_check_bits_result (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    (factorMonicWordsWithCheckBits value nonempty monic).1 =
      factorMonicWords value nonempty monic := by
  let run : { layers : List (List Word × Nat) //
      squareFreeCheckedCertified value nonempty monic = some layers } →
      List (GF128WordEDF.EDFBucket × Nat) := fun certified =>
    let quality := squareFreeCheckedCertified_sound value nonempty monic
      certified.1 certified.2
    certifiedLayersRun certified.1 quality.2.1 quality.2.2
  change run (certifiedLayersWithCheckBits value nonempty monic).1 =
    run (certifiedSquareFreeLayers value nonempty monic)
  exact congrArg run (certified_layers_with_check_bits_result value nonempty monic)

theorem factor_monic_words_with_check_bits_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    (factorMonicWordsWithCheckBits value nonempty monic).2 ≤
      (denote value).natDegree *
        SquareFreeBitWork63.monicGcdBitCap ((denote value).natDegree + 1) := by
  change (certifiedLayersWithCheckBits value nonempty monic).2 ≤ _
  rw [certified_layers_with_check_bits_charge]
  exact factor_monic_checker_bit_charge_le_input_degree value nonempty monic

theorem factor_monic_words_with_check_bits_correct (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    factorProduct (factorMonicWordsWithCheckBits value nonempty monic).1 =
        denote value ∧
      ∀ entry ∈ (factorMonicWordsWithCheckBits value nonempty monic).1,
        Irreducible (denote entry.1.value) ∧ 0 < entry.2 := by
  rw [factor_monic_words_with_check_bits_result]
  exact factorMonicWords_correct value nonempty monic

theorem monic_words_degree_eq (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (denote (monicWords value)).natDegree = (denote value).natDegree := by
  let scalar := GF128Rabin.wordToField
    (GF128Power.inverseWord ((trimWords value).getLast nonempty))
  have scalarNonzero : (C scalar : Polynomial GF128Rabin.GCMField) ≠ 0 := by
    intro zero
    have normalizedMonic := monicWords_is_monic value nonempty
    rw [monicWords_refines value nonempty] at normalizedMonic
    change (C scalar * denote value).Monic at normalizedMonic
    rw [zero, zero_mul] at normalizedMonic
    exact normalizedMonic.ne_zero rfl
  have originalNonzero := denote_nonzero_of_trim_nonempty value nonempty
  rw [monicWords_refines value nonempty,
    Polynomial.natDegree_mul scalarNonzero originalNonzero]
  simp

/-- The public nonmonic entry uses bit-costed normalization and feeds its
result through the bit-costed square-free certificate selection. -/
def factorWordsWithEntryAndCheckBits (value : List Word)
    (nonempty : trimWords value ≠ []) :
    List (GF128WordEDF.EDFBucket × Nat) × Nat := by
  let normalized := monicWordsWithBitWork value
  have same : normalized.result = monicWords value := monic_bit_result value
  have monic : (denote normalized.result).Monic := by
    rw [same]
    exact monicWords_is_monic value nonempty
  have normalizedNonempty : trimWords normalized.result ≠ [] :=
    trimWords_nonempty_of_denote_nonzero normalized.result monic.ne_zero
  let factored := factorMonicWordsWithCheckBits normalized.result
    normalizedNonempty monic
  exact (factored.1, normalized.bitCharge + factored.2)

theorem factor_words_with_entry_and_check_bits_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithEntryAndCheckBits value nonempty).1 =
      factorWords value nonempty := by
  simp [factorWordsWithEntryAndCheckBits, factorWords,
    monic_bit_result, factor_monic_words_with_check_bits_result]

theorem factor_words_with_entry_and_check_bits_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithEntryAndCheckBits value nonempty).2 ≤
      (value.length + 256) * (770 * 128) +
        (denote value).natDegree *
          SquareFreeBitWork63.monicGcdBitCap ((denote value).natDegree + 1) := by
  have normalizedCharge := monic_bit_charge_le_length value
  have checkCharge := factor_monic_words_with_check_bits_charge_le
    (monicWords value)
    (trimWords_nonempty_of_denote_nonzero (monicWords value)
      (monicWords_is_monic value nonempty).ne_zero)
    (monicWords_is_monic value nonempty)
  rw [monic_words_degree_eq value nonempty] at checkCharge
  simpa [factorWordsWithEntryAndCheckBits, monic_bit_result] using
    Nat.add_le_add normalizedCharge checkCharge

theorem factor_words_with_entry_and_check_bits_correct (value : List Word)
    (nonempty : trimWords value ≠ []) :
    C (GF128Rabin.wordToField ((trimWords value).getLast nonempty)) *
        factorProduct (factorWordsWithEntryAndCheckBits value nonempty).1 =
          denote value ∧
      ∀ entry ∈ (factorWordsWithEntryAndCheckBits value nonempty).1,
        Irreducible (denote entry.1.value) ∧ 0 < entry.2 := by
  rw [factor_words_with_entry_and_check_bits_result]
  exact factorWords_correct value nonempty

end Cryptopals.PolynomialFactorCertificateBitEntry63
