import PolynomialRootHostEncoding63

set_option autoImplicit false
set_option Elab.async false

/-! Canonical polynomial coordinates of a field element. This identifies
the bits to be emitted by a future executable field-to-word encoder. -/
namespace Cryptopals.GF128CanonicalCoordinates63

open Polynomial

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

noncomputable def canonicalPolynomial (value : Field) : Polynomial (ZMod 2) :=
  AdjoinRoot.modByMonicHom GF128Polynomial.modulus_monic value

theorem canonical_polynomial_word (word : Word) :
    canonicalPolynomial (GF128Rabin.wordToField word) =
      GF128Polynomial.denote (GF128Polynomial.widen word) := by
  rw [canonicalPolynomial, GF128Rabin.wordToField,
    AdjoinRoot.modByMonicHom_mk]
  apply (Polynomial.modByMonic_eq_self_iff
    GF128Polynomial.modulus_monic).mpr
  have modulusDegree : GF128Polynomial.modulus.degree = 128 := by
    rw [Polynomial.degree_eq_natDegree GF128Polynomial.modulus_ne_zero,
      GF128Polynomial.modulus_natDegree]
    rfl
  rw [modulusDegree]
  exact GF128Rabin.word_polynomial_degree_lt word

theorem canonical_polynomial_injective :
    Function.Injective canonicalPolynomial := by
  intro left right equal
  have inverse := AdjoinRoot.mk_leftInverse GF128Polynomial.modulus_monic
  exact inverse.injective equal

theorem canonical_coefficient_word (word : Word) (index : Nat)
    (inside : index < 128) :
    (canonicalPolynomial (GF128Rabin.wordToField word)).coeff index =
      GF128Polynomial.bitCoeff (word.getLsbD index) := by
  rw [canonical_polynomial_word, GF128Polynomial.coeff_denote]
  have wide : (GF128Polynomial.widen word).getLsbD index =
      word.getLsbD index := by
    simp [GF128Polynomial.widen, show index < 256 by omega]
  simp only [show index < 256 by omega, ↓reduceIte]
  exact congrArg GF128Polynomial.bitCoeff wide

noncomputable def coefficientBit (value : Field) (index : Nat) : Bool :=
  decide ((canonicalPolynomial value).coeff index = 1)

theorem coefficient_bit_word (word : Word) (index : Nat)
    (inside : index < 128) :
    coefficientBit (GF128Rabin.wordToField word) index =
      word.getLsbD index := by
  rw [coefficientBit, canonical_coefficient_word word index inside]
  cases bit : word.getLsbD index <;>
    simp [GF128Polynomial.bitCoeff]

noncomputable def coefficientWord (value : Field) : Word :=
  (BitVec.ofBoolListLE
    (List.ofFn fun index : Fin 128 => coefficientBit value index)).setWidth 128

theorem coefficient_word_bit (value : Field) (index : Nat)
    (inside : index < 128) :
    (coefficientWord value).getLsbD index = coefficientBit value index := by
  simp only [coefficientWord, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_ofBoolListLE, inside, decide_true, Bool.true_and]
  simp only [List.getD_eq_getElem?_getD, List.getElem?_ofFn]
  simp [inside]

theorem coefficient_word_roundtrip (word : Word) :
    coefficientWord (GF128Rabin.wordToField word) = word := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index inside
  rw [coefficient_word_bit _ index inside,
    coefficient_bit_word word index inside]

theorem coefficient_word_eq_field_to_word (value : Field) :
    coefficientWord value =
      PolynomialRootHostEncoding63.fieldToWord value := by
  have roundtrip := coefficient_word_roundtrip
    (PolynomialRootHostEncoding63.fieldToWord value)
  rw [PolynomialRootHostEncoding63.field_to_word_roundtrip] at roundtrip
  exact roundtrip

theorem coefficient_word_decodes (value : Field) :
    GF128Rabin.wordToField (coefficientWord value) = value := by
  rw [coefficient_word_eq_field_to_word]
  exact PolynomialRootHostEncoding63.field_to_word_roundtrip value

end Cryptopals.GF128CanonicalCoordinates63
