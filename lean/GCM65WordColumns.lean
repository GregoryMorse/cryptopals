import GCM65AbstractFullRank
import GF128Rabin

/-! A word-level bridge for each column of the Challenge 65 dependency matrix.
The executable hosts square a polynomial-bit word `i+1` times and multiply
by the editable-bit word. These are precisely the `2^(i+1)` source powers
in the abstract full-rank theorem. Row packing and the 128 input-bit basis
remain separate source-refinement obligations. -/
namespace Cryptopals.GCMLengthExtension

open Cryptopals.GF128Rabin

private local instance : CharP GCMField 2 :=
  charP_of_injective_algebraMap' (ZMod 2) 2

def wordColumn (i : Fin 17) (delta input : GF128Bit.Word) :
    GF128Bit.Word :=
  GF128Bit.multiply delta (GF128Bit.squareIter (i.val + 1) input)

theorem wordColumn_refines_field (i : Fin 17)
    (delta input : GF128Bit.Word) :
    wordToField (wordColumn i delta input) =
      wordToField delta * wordToField input ^ (2 ^ (i.val + 1)) := by
  simp only [wordColumn, word_multiply_refines_field,
    squareIter_refines_field]

theorem wordColumn_xor_delta (i : Fin 17)
    (left right input : GF128Bit.Word) :
    wordColumn i (left ^^^ right) input =
      wordColumn i left input ^^^ wordColumn i right input := by
  exact GF128Bit.multiply_xor_left left right _

theorem wordColumn_xor_input (i : Fin 17)
    (delta left right : GF128Bit.Word) :
    wordColumn i delta (left ^^^ right) =
      wordColumn i delta left ^^^ wordColumn i delta right := by
  apply wordToField_injective
  rw [word_xor_refines_field, wordColumn_refines_field,
    wordColumn_refines_field, wordColumn_refines_field,
    word_xor_refines_field]
  rw [add_pow_char_pow]
  ring

def xorColumns : List GF128Bit.Word → GF128Bit.Word
  | [] => 0
  | head :: tail => head ^^^ xorColumns tail

theorem xorColumns_refines_field (columns : List GF128Bit.Word) :
    wordToField (xorColumns columns) =
      (columns.map wordToField).sum := by
  induction columns with
  | nil =>
      simpa [xorColumns] using (wordToField_eq_zero_iff 0).2 rfl
  | cons head tail ih =>
      simp only [xorColumns, word_xor_refines_field, List.map_cons,
        List.sum_cons, ih]

def sourceWordMap (coefficients : Fin 17 → GF128Bit.Word)
    (input : GF128Bit.Word) : GF128Bit.Word :=
  xorColumns ((List.finRange 17).map
    (fun i => wordColumn i (coefficients i) input))

theorem sourceWordMap_refines_field
    (coefficients : Fin 17 → GF128Bit.Word)
    (input : GF128Bit.Word) :
    wordToField (sourceWordMap coefficients input) =
      ((List.finRange 17).map (fun i : Fin 17 =>
        wordToField (coefficients i) *
          wordToField input ^ (2 ^ (i.val + 1)))).sum := by
  simp only [sourceWordMap, xorColumns_refines_field,
    List.map_map, wordColumn_refines_field, Function.comp_def]

theorem sourceWordMap_eq_moore_square
    (coefficients : Fin 17 → GF128Bit.Word)
    (input : GF128Bit.Word) :
    wordToField (sourceWordMap coefficients input) =
      (moorePolynomial (fun i => wordToField (coefficients i))).eval
        (wordToField input ^ 2) := by
  rw [sourceWordMap_refines_field]
  have sumConversion :
      ((List.finRange 17).map (fun i : Fin 17 =>
        wordToField (coefficients i) *
          wordToField input ^ (2 ^ (i.val + 1)))).sum =
        ∑ i : Fin 17, wordToField (coefficients i) *
          wordToField input ^ (2 ^ (i.val + 1)) := by
    rw [← List.sum_toFinset _ (List.nodup_finRange 17),
      List.toFinset_finRange]
  rw [sumConversion]
  exact sourcePowers_eq_moore_square
    (fun i => wordToField (coefficients i)) (wordToField input)

theorem sourceWordMap_xor_coefficients
    (left right : Fin 17 → GF128Bit.Word)
    (input : GF128Bit.Word) :
    sourceWordMap (fun i => left i ^^^ right i) input =
      sourceWordMap left input ^^^ sourceWordMap right input := by
  apply wordToField_injective
  simp only [sourceWordMap_eq_moore_square, word_xor_refines_field,
    moorePolynomial, Polynomial.eval_finsetSum, Polynomial.eval_monomial]
  rw [← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro i _
  ring

/-- A nonzero editable-word tuple changes at least one word input in the
abstract 17-coordinate projection. The separate source-row bridge reduces
"some word" to one of the hosts' 128 tested bit-basis words. -/
theorem sourceWordMap_coordinates_detect_coefficients
    (coefficients : Fin 17 → GF128Bit.Word)
    (collapsed : ∀ input : GF128Bit.Word,
      firstSeventeenCoordinates
        (wordToField (sourceWordMap coefficients input)) = 0) :
    ∀ i, coefficients i = 0 := by
  have fieldCoefficients := moore_coefficients_zero_of_coordinate_collapse
    (fun i => wordToField (coefficients i)) (by
      intro y
      obtain ⟨squareRoot, rfl⟩ := fieldSquare_surjective y
      obtain ⟨input, rfl⟩ := wordToField_bijective.2 squareRoot
      rw [← sourceWordMap_eq_moore_square]
      exact collapsed input)
  intro i
  exact (wordToField_eq_zero_iff (coefficients i)).mp
    (fieldCoefficients i)

end Cryptopals.GCMLengthExtension
