import GCM65WordColumns
import GCM65Coordinates

/-! Identify the 128 polynomial-bit input words used by the hosts with
the verified field's power basis. -/
namespace Cryptopals.GCMLengthExtension

open Cryptopals.GF128Rabin

set_option maxRecDepth 10000

def inputBitWord (j : Fin 128) : GF128Bit.Word :=
  (1 : GF128Bit.Word) <<< j.val

theorem widen_inputBitWord (j : Fin 128) :
    GF128Polynomial.widen (inputBitWord j) =
      ((1 : GF128Bit.Wide) <<< j.val) := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index inside
  simp only [GF128Polynomial.widen, inputBitWord,
    BitVec.getLsbD_setWidth, BitVec.getLsbD_shiftLeft]
  by_cases low : index < 128
  · simp [low, inside]
  · have notAtBit : index - j.val ≠ 0 := by omega
    simp [low, inside, notAtBit]

theorem inputBitWord_is_powerBasis
    (j : Fin GF128Polynomial.modulus.natDegree) :
    wordToField (inputBitWord
      ⟨j.val, by simpa [GF128Polynomial.modulus_natDegree] using j.isLt⟩) =
      fieldBasis j := by
  unfold wordToField
  rw [widen_inputBitWord,
    GF128Polynomial.denote_single_bit j.val (by
      have hj : j.val < 128 := by
        simpa [GF128Polynomial.modulus_natDegree] using j.isLt
      omega),
    map_pow, AdjoinRoot.mk_X]
  change AdjoinRoot.root GF128Polynomial.modulus ^ j.val =
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis j
  simpa only [AdjoinRoot.powerBasis_gen] using
    ((AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis_eq_pow j).symm

private theorem fieldBasis_eq_monicBasis :
    fieldBasis = (AdjoinRoot.powerBasis' GF128Polynomial.modulus_monic).basis := by
  apply Module.Basis.eq_of_apply_eq
  intro j
  change (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis j =
    (AdjoinRoot.powerBasis' GF128Polynomial.modulus_monic).basis j
  calc
    _ = AdjoinRoot.root GF128Polynomial.modulus ^ j.val :=
      (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis_eq_pow j
    _ = _ :=
      ((AdjoinRoot.powerBasis' GF128Polynomial.modulus_monic).basis_eq_pow j).symm

theorem fieldCoordinate_eq_wordBit
    (word : GF128Bit.Word)
    (j : Fin GF128Polynomial.modulus.natDegree) :
    fieldBasis.coord j (wordToField word) =
      GF128Polynomial.bitCoeff (word.getLsbD j.val) := by
  have degree :
      (GF128Polynomial.denote (GF128Polynomial.widen word)).degree <
        GF128Polynomial.modulus.degree := by
    rw [Polynomial.degree_eq_natDegree GF128Polynomial.modulus_ne_zero,
      GF128Polynomial.modulus_natDegree]
    simpa using GF128Rabin.word_polynomial_degree_lt word
  change (fieldBasis.repr (wordToField word)) j = _
  rw [fieldBasis_eq_monicBasis]
  change (AdjoinRoot.powerBasisAux' GF128Polynomial.modulus_monic).repr
    (wordToField word) j = _
  rw [AdjoinRoot.powerBasisAux'_repr_apply_to_fun]
  unfold wordToField
  rw [AdjoinRoot.modByMonicHom_mk]
  rw [(Polynomial.modByMonic_eq_self_iff GF128Polynomial.modulus_monic).mpr degree]
  rw [GF128Polynomial.coeff_denote]
  have inside : j.val < 256 := by
    have hj : j.val < 128 := by
      simpa [GF128Polynomial.modulus_natDegree] using j.isLt
    omega
  simp [inside, GF128Polynomial.widen]

theorem firstSeventeenCoordinates_eq_lowBits
    (word : GF128Bit.Word) :
    firstSeventeenCoordinates (wordToField word) =
      fun i => lowCoordinate i word := by
  funext i
  change fieldBasis.coord
    ⟨i.val, by rw [GF128Polynomial.modulus_natDegree]; exact Nat.lt_trans i.isLt (by decide)⟩
    (wordToField word) = lowCoordinate i word
  rw [fieldCoordinate_eq_wordBit]
  rfl

/-- Every nonzero seventeen-word tweak has a nonzero effect on one of the
128 single-bit inputs in the first seventeen polynomial-bit output rows.
This closes the mathematical rank statement at the word-column level; the
packed integer row loops in Python and C# are a separate representation
refinement. -/
theorem sourceWordMap_basis_rows_detect_coefficients
    (coefficients : Fin 17 → GF128Bit.Word)
    (collapsed : ∀ j : Fin 128,
      firstSeventeenCoordinates
        (wordToField (sourceWordMap coefficients (inputBitWord j))) = 0) :
    ∀ i, coefficients i = 0 := by
  have zeroEntries : ∀ j : Fin GF128Polynomial.modulus.natDegree,
      firstSeventeenCoordinates
        (∑ i : Fin 17, wordToField (coefficients i) *
          (fieldBasis j) ^ (2 ^ (i.val + 1))) = 0 := by
    intro j
    let j128 : Fin 128 :=
      ⟨j.val, by simpa [GF128Polynomial.modulus_natDegree] using j.isLt⟩
    have h := collapsed j128
    rw [sourceWordMap_eq_moore_square] at h
    change firstSeventeenCoordinates
      ((moorePolynomial (fun i => wordToField (coefficients i))).eval
        (wordToField (inputBitWord j128) ^ 2)) = 0 at h
    rw [show wordToField (inputBitWord j128) = fieldBasis j from
      inputBitWord_is_powerBasis j] at h
    rw [sourcePowers_eq_moore_square]
    exact h
  have fieldZero := moore_coefficients_zero_of_shifted_basis_matrix
    (fun i => wordToField (coefficients i)) zeroEntries
  intro i
  exact (wordToField_eq_zero_iff (coefficients i)).mp (fieldZero i)

/-- The 2,176-by-2,176 Boolean matrix tested by the source dependency system
have a trivial homogeneous kernel before any integer row-packing decisions. -/
theorem sourceWordMap_bit_matrix_full_rank
    (coefficients : Fin 17 → GF128Bit.Word)
    (zeroEntries : ∀ outputBit : Fin 17, ∀ inputBit : Fin 128,
      lowCoordinate outputBit
        (sourceWordMap coefficients (inputBitWord inputBit)) = 0) :
    ∀ i, coefficients i = 0 := by
  apply sourceWordMap_basis_rows_detect_coefficients coefficients
  intro inputBit
  rw [firstSeventeenCoordinates_eq_lowBits]
  funext outputBit
  exact zeroEntries outputBit inputBit

def bitMatrixMap (coefficients : Fin 17 → GF128Bit.Word) :
    Fin 17 → Fin 128 → ZMod 2 :=
  fun outputBit inputBit =>
    lowCoordinate outputBit
      (sourceWordMap coefficients (inputBitWord inputBit))

theorem lowCoordinate_xor (i : Fin 17)
    (left right : GF128Bit.Word) :
    lowCoordinate i (left ^^^ right) =
      lowCoordinate i left + lowCoordinate i right := by
  change GF128Polynomial.bitCoeff ((left ^^^ right).getLsbD i.val) =
    GF128Polynomial.bitCoeff (left.getLsbD i.val) +
      GF128Polynomial.bitCoeff (right.getLsbD i.val)
  rw [BitVec.getLsbD_xor, GF128Polynomial.bitCoeff_xor]

theorem bitMatrixMap_injective : Function.Injective bitMatrixMap := by
  intro left right same
  have differenceZero := sourceWordMap_bit_matrix_full_rank
    (fun i => left i ^^^ right i) (by
      intro outputBit inputBit
      rw [sourceWordMap_xor_coefficients, lowCoordinate_xor]
      have equalEntry := congrFun (congrFun same outputBit) inputBit
      change bitMatrixMap left outputBit inputBit =
        bitMatrixMap right outputBit inputBit at equalEntry
      change lowCoordinate outputBit
        (sourceWordMap left (inputBitWord inputBit)) =
        lowCoordinate outputBit
          (sourceWordMap right (inputBitWord inputBit)) at equalEntry
      rw [equalEntry, CharTwo.add_self_eq_zero])
  funext i
  exact BitVec.xor_eq_zero_iff.mp (differenceZero i)

theorem bitMatrixMap_bijective : Function.Bijective bitMatrixMap := by
  apply (Fintype.bijective_iff_injective_and_card bitMatrixMap).2
  constructor
  · exact bitMatrixMap_injective
  · have wordCard : Fintype.card GF128Bit.Word = 2 ^ 128 := by
      rw [← Nat.card_eq_fintype_card]
      exact GF128Rabin.word_cardinality
    simp only [Fintype.card_fun, Fintype.card_fin, ZMod.card, wordCard]

end Cryptopals.GCMLengthExtension
