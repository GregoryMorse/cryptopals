import Mathlib.Algebra.Polynomial.FieldDivision
import Mathlib.Data.FinEnum
import Mathlib.FieldTheory.Finite.Extension
import Mathlib.FieldTheory.Finite.Trace
import Mathlib.RingTheory.Polynomial.UniqueFactorization
import Mathlib.Tactic.LinearCombination
import GF128Polynomial

/-! The finite-field factor-degree argument used by Rabin's criterion at degree 128. -/
namespace Cryptopals.GF128Rabin

open Polynomial

set_option maxRecDepth 10000 in
set_option maxHeartbeats 1000000 in
theorem irreducible_of_frobenius_certificates
    (modulus : Polynomial (ZMod 2)) (fullSteps halfSteps : Nat)
    (fullSteps_eq : fullSteps = 128) (halfSteps_eq : halfSteps = 64)
    (degree : modulus.natDegree = 128)
    (nonzero : modulus ≠ 0)
    (nonunit : ¬IsUnit modulus)
    (full : modulus ∣ (X : Polynomial (ZMod 2)) ^ (2 ^ fullSteps) - X)
    (half : IsCoprime ((X : Polynomial (ZMod 2)) ^ (2 ^ halfSteps) - X) modulus) :
    Irreducible modulus := by
  apply (Polynomial.irreducible_iff_degree_lt modulus nonzero nonunit).2
  intro divisor small divides
  by_contra nonunitDivisor
  obtain ⟨factor, _, irreducible, factorDivides⟩ :=
    Polynomial.exists_monic_irreducible_factor divisor nonunitDivisor
  have divisorNonzero : divisor ≠ 0 := by
    intro zero
    subst divisor
    exact nonzero (zero_dvd_iff.mp divides)
  have smallNat : divisor.natDegree ≤ 64 := by
    apply Polynomial.natDegree_le_of_degree_le
    simpa only [degree] using small
  have factorSmall : factor.natDegree ≤ 64 :=
    (Polynomial.natDegree_le_of_dvd factorDivides divisorNonzero).trans smallNat
  have factorFull : factor ∣ (X : Polynomial (ZMod 2)) ^ (2 ^ fullSteps) - X :=
    factorDivides.trans (divides.trans full)
  have factorDegreeDivides : factor.natDegree ∣ 128 := by
    have card : Nat.card (ZMod 2) = 2 := by simp
    have fullCard : factor ∣
        (X : Polynomial (ZMod 2)) ^ (Nat.card (ZMod 2)) ^ fullSteps - X := by
      simpa only [card] using factorFull
    have factorSteps : factor.natDegree ∣ fullSteps :=
      irreducible.natDegree_dvd_of_dvd_X_pow_card_pow_sub_X fullCard
    simpa only [fullSteps_eq] using factorSteps
  obtain ⟨exponent, exponentLe, factorDegree⟩ :=
    (Nat.dvd_prime_pow (by decide : Nat.Prime 2)).mp
      (show factor.natDegree ∣ 2 ^ 7 by simpa using factorDegreeDivides)
  have exponentSmall : exponent ≤ 6 := by
    by_contra larger
    have last : exponent = 7 := by omega
    rw [factorDegree, last] at factorSmall
    norm_num at factorSmall
  have dividesHalf : factor.natDegree ∣ 64 := by
    rw [factorDegree]
    exact (Nat.pow_dvd_pow 2 exponentSmall)
  have factorHalf : factor ∣ (X : Polynomial (ZMod 2)) ^ (2 ^ halfSteps) - X := by
    have card : Nat.card (ZMod 2) = 2 := by simp
    have factorSteps : factor.natDegree ∣ halfSteps := by
      simpa only [halfSteps_eq] using dividesHalf
    have halfCard :=
      (irreducible.natDegree_dvd_iff_dvd_X_pow_card_pow_sub_X).mp factorSteps
    simpa only [card] using halfCard
  have factorModulus : factor ∣ modulus := factorDivides.trans divides
  have unitFactor := half.isUnit_of_dvd' factorHalf factorModulus
  exact irreducible.not_isUnit unitFactor

private theorem transfer_coprime {R : Type*} [CommRing R]
    (remainder generator modulusValue full u v quotient : R)
    (twoZero : (2 : R) = 0)
    (bezout : u * (remainder + generator) + v * modulusValue = 1)
    (half : remainder + quotient * modulusValue = full) :
    IsCoprime (full - generator) modulusValue := by
  refine ⟨u, v - u * quotient, ?_⟩
  linear_combination bezout - u * half - (u * generator) * twoZero

theorem irreducible_of_polynomial_certificates
    (modulus : Polynomial (ZMod 2)) (fullSteps halfSteps : Nat)
    (fullSteps_eq : fullSteps = 128) (halfSteps_eq : halfSteps = 64)
    (degree : modulus.natDegree = 128)
    (nonzero : modulus ≠ 0)
    (nonunit : ¬IsUnit modulus)
    (full : modulus ∣ (X : Polynomial (ZMod 2)) ^ (2 ^ fullSteps) - X)
    (remainder : Polynomial (ZMod 2))
    (half : ∃ quotient : Polynomial (ZMod 2),
      remainder + quotient * modulus = X ^ (2 ^ halfSteps))
    (bezout : IsCoprime (remainder + X) modulus) :
    Irreducible modulus := by
  obtain ⟨quotient, half⟩ := half
  obtain ⟨u, v, bezout⟩ := bezout
  have twoZero : (2 : Polynomial (ZMod 2)) = 0 := by
    calc
      (2 : Polynomial (ZMod 2)) = Polynomial.C (2 : ZMod 2) := by rfl
      _ = Polynomial.C (0 : ZMod 2) := by congr 1
      _ = 0 := by simp
  have coprimeHalf := transfer_coprime remainder X modulus
    (X ^ (2 ^ halfSteps)) u v quotient twoZero bezout half
  exact irreducible_of_frobenius_certificates modulus fullSteps halfSteps
    fullSteps_eq halfSteps_eq degree nonzero nonunit full coprimeHalf

set_option maxRecDepth 10000 in
theorem gcm_modulus_irreducible :
    Irreducible GF128Polynomial.modulus := by
  apply irreducible_of_polynomial_certificates GF128Polynomial.modulus
    128 64 rfl rfl GF128Polynomial.modulus_natDegree
    GF128Polynomial.modulus_ne_zero GF128Polynomial.modulus_not_isUnit
    GF128Polynomial.modulus_dvd_full_frobenius
    (GF128Polynomial.denote GF128Polynomial.halfRemainder)
  · exact GF128Polynomial.half_frobenius_congruence
  · exact GF128Polynomial.half_frobenius_coprime_reduction

abbrev GCMField := AdjoinRoot GF128Polynomial.modulus

noncomputable instance : Field GCMField := by
  letI : Fact (Irreducible GF128Polynomial.modulus) :=
    ⟨gcm_modulus_irreducible⟩
  infer_instance

set_option maxRecDepth 10000 in
theorem gcm_field_cardinality : Nat.card GCMField = 2 ^ 128 := by
  let _ : Module.Finite (ZMod 2) GCMField :=
    GF128Polynomial.modulus_monic.finite_adjoinRoot
  have dimension : Module.finrank (ZMod 2) GCMField = 128 := by
    calc
      Module.finrank (ZMod 2) GCMField =
          (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).dim :=
        (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).finrank
      _ = GF128Polynomial.modulus.natDegree := rfl
      _ = 128 := GF128Polynomial.modulus_natDegree
  rw [Module.natCard_eq_pow_finrank (K := ZMod 2)]
  simp [dimension]

theorem gcm_field_mul_assoc (left middle right : GCMField) :
    (left * middle) * right = left * (middle * right) :=
  mul_assoc left middle right

theorem gcm_field_mul_inv_cancel (value : GCMField) (nonzero : value ≠ 0) :
    value * value⁻¹ = 1 :=
  mul_inv_cancel₀ nonzero

noncomputable def wordToField (value : GF128Bit.Word) : GCMField :=
  AdjoinRoot.mk GF128Polynomial.modulus
    (GF128Polynomial.denote (GF128Polynomial.widen value))

theorem word_xor_refines_field (left right : GF128Bit.Word) :
    wordToField (left ^^^ right) = wordToField left + wordToField right := by
  unfold wordToField
  rw [GF128Polynomial.denote_widen_xor, map_add]

set_option maxRecDepth 10000 in
theorem word_multiply_refines_field (left right : GF128Bit.Word) :
    wordToField (GF128Bit.multiply left right) =
      wordToField left * wordToField right := by
  obtain ⟨quotient, identity⟩ := GF128Polynomial.multiply_denote_mod left right
  rw [GF128Polynomial.reduction_polynomial] at identity
  change GF128Polynomial.denote
      (GF128Polynomial.widen (GF128Bit.multiply left right)) +
        quotient * GF128Polynomial.modulus =
      GF128Polynomial.denote (GF128Polynomial.widen left) *
        GF128Polynomial.denote (GF128Polynomial.widen right) at identity
  have image := congrArg (AdjoinRoot.mk GF128Polynomial.modulus) identity
  simpa only [wordToField, map_add, map_mul, AdjoinRoot.mk_self,
    mul_zero, add_zero] using image

theorem word_polynomial_degree_lt (value : GF128Bit.Word) :
    (GF128Polynomial.denote (GF128Polynomial.widen value)).degree < 128 := by
  apply (Polynomial.degree_lt_iff_coeff_zero _ 128).2
  intro index beyond
  rw [GF128Polynomial.coeff_denote]
  by_cases inside : index < 256
  · have out : value.getLsbD index = false :=
      BitVec.getLsbD_of_ge _ _ beyond
    simp [inside, GF128Polynomial.widen, out, GF128Polynomial.bitCoeff]
  · simp [inside]

set_option maxRecDepth 10000 in
theorem wordToField_eq_zero_iff (value : GF128Bit.Word) :
    wordToField value = 0 ↔ value = 0 := by
  constructor
  · intro mappedZero
    unfold wordToField at mappedZero
    have divides : GF128Polynomial.modulus ∣
        GF128Polynomial.denote (GF128Polynomial.widen value) := by
      exact AdjoinRoot.mk_eq_zero.mp mappedZero
    have modulusDegree : GF128Polynomial.modulus.degree = 128 := by
      rw [Polynomial.degree_eq_natDegree GF128Polynomial.modulus_ne_zero,
        GF128Polynomial.modulus_natDegree]
      rfl
    have polynomialZero :
        GF128Polynomial.denote (GF128Polynomial.widen value) = 0 :=
      Polynomial.eq_zero_of_dvd_of_degree_lt divides
        (by simpa only [modulusDegree] using word_polynomial_degree_lt value)
    have bitZero (index : Nat) (inside : index < 128) :
        value.getLsbD index = false := by
      have coefficient := congrArg
        (fun polynomial : Polynomial (ZMod 2) => polynomial.coeff index)
        polynomialZero
      rw [GF128Polynomial.coeff_denote] at coefficient
      have widened :
          (GF128Polynomial.widen value).getLsbD index =
            value.getLsbD index := by
        simp [GF128Polynomial.widen, show index < 256 by omega]
      simp only [show index < 256 by omega, ↓reduceIte, widened] at coefficient
      cases bit : value.getLsbD index with
      | false => rfl
      | true => simp [GF128Polynomial.bitCoeff, bit] at coefficient
    apply BitVec.eq_of_getLsbD_eq_iff.mpr
    intro index inside
    rw [bitZero index inside]
    simp
  · intro zero
    subst value
    have zeroWide : GF128Polynomial.widen (0 : GF128Bit.Word) =
        (0 : GF128Bit.Wide) := by simp [GF128Polynomial.widen]
    simp only [wordToField, zeroWide, GF128Polynomial.denote_zero, map_zero]

theorem wordToField_injective : Function.Injective wordToField := by
  intro left right same
  have selfZero : wordToField right + wordToField right = 0 := by
    rw [← word_xor_refines_field, BitVec.xor_self]
    exact (wordToField_eq_zero_iff 0).2 rfl
  have mappedZero : wordToField (left ^^^ right) = 0 := by
    rw [word_xor_refines_field, same, selfZero]
  exact BitVec.xor_eq_zero_iff.mp
    ((wordToField_eq_zero_iff (left ^^^ right)).mp mappedZero)

theorem word_cardinality : Nat.card GF128Bit.Word = 2 ^ 128 := by
  rw [Nat.card_eq_fintype_card]
  simpa [GF128Bit.Word, FinEnum.card_eq_fintypeCard] using
    FinEnum.card_bitVec 128

theorem wordToField_bijective : Function.Bijective wordToField := by
  let _ : Finite GCMField := Finite.of_injective
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr.injective
  let _ : Fintype GCMField := Fintype.ofFinite GCMField
  apply (Fintype.bijective_iff_injective_and_card wordToField).2
  constructor
  · exact wordToField_injective
  · rw [← Nat.card_eq_fintype_card, ← Nat.card_eq_fintype_card,
      word_cardinality, gcm_field_cardinality]

theorem wordToField_one : wordToField (1 : GF128Bit.Word) = 1 := by
  have same : GF128Polynomial.widen (1 : GF128Bit.Word) =
      (1 : GF128Bit.Wide) := by decide +kernel
  simp only [wordToField, same, GF128Polynomial.denote_one, map_one]

theorem word_multiply_assoc (left middle right : GF128Bit.Word) :
    GF128Bit.multiply (GF128Bit.multiply left middle) right =
      GF128Bit.multiply left (GF128Bit.multiply middle right) := by
  apply wordToField_injective
  simp only [word_multiply_refines_field, mul_assoc]

theorem word_multiply_comm (left right : GF128Bit.Word) :
    GF128Bit.multiply left right = GF128Bit.multiply right left := by
  apply wordToField_injective
  simp only [word_multiply_refines_field, mul_comm]

theorem squareIter_refines_field (steps : Nat) (value : GF128Bit.Word) :
    wordToField (GF128Bit.squareIter steps value) =
      wordToField value ^ (2 ^ steps) := by
  induction steps with
  | zero => simp [GF128Bit.squareIter]
  | succ steps inductionHypothesis =>
      rw [GF128Polynomial.squareIter_succ, word_multiply_refines_field,
        inductionHypothesis]
      rw [pow_succ, pow_mul, pow_two]

theorem square_root_correct (value : GF128Bit.Word) :
    GF128Bit.multiply (GF128Bit.squareIter 127 value)
        (GF128Bit.squareIter 127 value) = value := by
  let _ : Finite GCMField := Finite.of_injective
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr.injective
  let _ : Fintype GCMField := Fintype.ofFinite GCMField
  apply wordToField_injective
  rw [word_multiply_refines_field, squareIter_refines_field]
  have exponent : 2 ^ 128 = 2 ^ 127 * 2 := by decide
  rw [show wordToField value ^ (2 ^ 127) *
      wordToField value ^ (2 ^ 127) =
      wordToField value ^ (2 ^ 127 * 2) by rw [pow_mul, pow_two]]
  rw [← exponent]
  simpa only [← gcm_field_cardinality, Nat.card_eq_fintype_card] using
    FiniteField.pow_card (wordToField value)

theorem word_squaring_injective (left right : GF128Bit.Word)
    (sameSquare : GF128Bit.multiply left left =
      GF128Bit.multiply right right) : left = right := by
  let _ : Finite GCMField := Finite.of_injective
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr.injective
  let _ : Fintype GCMField := Fintype.ofFinite GCMField
  apply wordToField_injective
  have squares := congrArg wordToField sameSquare
  rw [word_multiply_refines_field, word_multiply_refines_field] at squares
  have powers := congrArg (fun value : GCMField => value ^ (2 ^ 127)) squares
  have exponent : 2 * 2 ^ 127 = 2 ^ 128 := by decide
  simp only [← pow_two, ← pow_mul, exponent, ← gcm_field_cardinality,
    Nat.card_eq_fintype_card, FiniteField.pow_card] at powers
  exact powers

theorem word_inverse_exists (value : GF128Bit.Word) (nonzero : value ≠ 0) :
    ∃ inverse : GF128Bit.Word, GF128Bit.multiply value inverse = 1 := by
  have imageNonzero : wordToField value ≠ 0 := by
    intro zero
    exact nonzero ((wordToField_eq_zero_iff value).mp zero)
  obtain ⟨inverse, image⟩ :=
    wordToField_bijective.2 ((wordToField value)⁻¹)
  refine ⟨inverse, wordToField_injective ?_⟩
  rw [word_multiply_refines_field, image, wordToField_one]
  exact mul_inv_cancel₀ imageNonzero

noncomputable def transmittedBlockToField (block : GF128Bit.Word) : GCMField :=
  wordToField (GF128Bit.blockToField block)

theorem transmittedBlockToField_bijective :
    Function.Bijective transmittedBlockToField := by
  have reverseBijective : Function.Bijective GF128Bit.blockToField := by
    have reverseLeft : Function.LeftInverse
        GF128Bit.fieldToBlock GF128Bit.blockToField :=
      GF128Bit.fieldToBlock_blockToField
    have reverseRight : Function.RightInverse
        GF128Bit.blockToField GF128Bit.fieldToBlock :=
      GF128Bit.blockToField_fieldToBlock
    constructor
    · exact reverseLeft.injective
    · exact reverseRight.surjective
  exact ⟨wordToField_injective.comp reverseBijective.1,
    wordToField_bijective.2.comp reverseBijective.2⟩

set_option maxRecDepth 10000 in
theorem trace_power_basis_separates (delta : GCMField) (nonzero : delta ≠ 0) :
    ∃ index : Fin GF128Polynomial.modulus.natDegree,
      Algebra.trace (ZMod 2) GCMField
        (delta * (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis index) ≠ 0 := by
  let _ : Finite GCMField := Finite.of_injective
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr.injective
  by_contra noBasisVector
  push Not at noBasisVector
  have zeroForm : (Algebra.traceForm (ZMod 2) GCMField) delta = 0 := by
    apply (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.ext
    intro index
    simpa only [Algebra.traceForm_apply, LinearMap.zero_apply] using
      noBasisVector index
  apply nonzero
  apply (traceForm_nondegenerate (ZMod 2) GCMField).1 delta
  intro value
  rw [zeroForm]
  rfl

end Cryptopals.GF128Rabin
