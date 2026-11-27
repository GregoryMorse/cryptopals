import GF128CanonicalCoordinates63

set_option autoImplicit false
set_option Elab.async false

/-! A computable finite-polynomial-to-word encoder. It reads the first
128 coefficients of a polynomial over F₂ in least-significant-bit order. -/
namespace Cryptopals.GF128PolynomialWordEncoder63

open Polynomial

abbrev Word := GF128Bit.Word

def polynomialBit (value : Polynomial (ZMod 2)) (index : Nat) : Bool :=
  decide (value.coeff index = 1)

def polynomialWord (value : Polynomial (ZMod 2)) : Word :=
  (BitVec.ofBoolListLE
    (List.ofFn fun index : Fin 128 => polynomialBit value index)).setWidth 128

theorem polynomial_word_bit (value : Polynomial (ZMod 2)) (index : Nat)
    (inside : index < 128) :
    (polynomialWord value).getLsbD index = polynomialBit value index := by
  simp only [polynomialWord, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_ofBoolListLE, inside, decide_true, Bool.true_and]
  simp only [List.getD_eq_getElem?_getD, List.getElem?_ofFn]
  simp [inside]

theorem polynomial_word_denote (word : Word) :
    polynomialWord (GF128Polynomial.denote (GF128Polynomial.widen word)) =
      word := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index inside
  rw [polynomial_word_bit _ index inside, polynomialBit,
    GF128Polynomial.coeff_denote]
  have wide : (GF128Polynomial.widen word).getLsbD index =
      word.getLsbD index := by
    simp [GF128Polynomial.widen, show index < 256 by omega]
  simp only [show index < 256 by omega, ↓reduceIte]
  rw [wide]
  cases bit : word.getLsbD index <;>
    simp [GF128Polynomial.bitCoeff]

theorem polynomial_word_canonical_eq_coefficient_word
    (value : GF128Rabin.GCMField) :
    polynomialWord (GF128CanonicalCoordinates63.canonicalPolynomial value) =
      GF128CanonicalCoordinates63.coefficientWord value := by
  rfl

theorem polynomial_word_reduced_representation
    (value : Polynomial (ZMod 2))
    (small : value.degree < GF128Polynomial.modulus.degree) :
    GF128Rabin.wordToField (polynomialWord value) =
      AdjoinRoot.mk GF128Polynomial.modulus value := by
  have canonical : GF128CanonicalCoordinates63.canonicalPolynomial
      (AdjoinRoot.mk GF128Polynomial.modulus value) = value := by
    rw [GF128CanonicalCoordinates63.canonicalPolynomial,
      AdjoinRoot.modByMonicHom_mk]
    exact (Polynomial.modByMonic_eq_self_iff
      GF128Polynomial.modulus_monic).mpr small
  calc
    GF128Rabin.wordToField (polynomialWord value) =
        GF128Rabin.wordToField (polynomialWord
          (GF128CanonicalCoordinates63.canonicalPolynomial
            (AdjoinRoot.mk GF128Polynomial.modulus value))) := by
      rw [canonical]
    _ = AdjoinRoot.mk GF128Polynomial.modulus value := by
      rw [polynomial_word_canonical_eq_coefficient_word]
      exact GF128CanonicalCoordinates63.coefficient_word_decodes _

theorem encoded_candidate_blocks_eq_polynomial_word_map
    (result : PolynomialComputedRoots.Result) :
    PolynomialRootHostEncoding63.encodedCandidateBlocks result =
      (PolynomialComputedRoots.rootsOfResult result).map
        (fun entry => GF128Bytes.reverseByCSharpByteLoop
          (polynomialWord
            (GF128CanonicalCoordinates63.canonicalPolynomial entry.1))) := by
  rw [PolynomialRootHostEncoding63.encoded_candidate_blocks_eq_map]
  apply List.map_congr_left
  intro entry _
  simp only [PolynomialRootHostEncoding63.hostBlock,
    polynomial_word_canonical_eq_coefficient_word,
    GF128CanonicalCoordinates63.coefficient_word_eq_field_to_word]

end Cryptopals.GF128PolynomialWordEncoder63
