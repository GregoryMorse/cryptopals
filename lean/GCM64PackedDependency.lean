import GCM65DotParity

/-! Source-shaped construction of the packed Challenge 64/65 dependency
    matrix. The hosts first turn 128 output columns into 128 integer rows,
    then dot each selected row with a candidate key and set its variable bit. -/
namespace Cryptopals.GCM64PackedDependency

open Cryptopals.GCMLengthExtension
set_option maxRecDepth 10000

/-- One row of `_columns_to_rows` / `ColumnsToRows`, for a chosen editable
    field-word bit and one visible tag bit. -/
def mapRow (output : Fin 32) (power : Fin 17) (delta : Fin 128) : Nat :=
  packBooleanRow (fun input : Fin 128 =>
    (wordColumn power (inputBitWord delta) (inputBitWord input)).getLsbD output.val)

theorem mapRow_testBit (output : Fin 32) (power : Fin 17)
    (delta input : Fin 128) :
    (mapRow output power delta).testBit input.val =
      (wordColumn power (inputBitWord delta)
        (inputBitWord input)).getLsbD output.val := by
  exact packBooleanRow_testBit _ input

/-- Matrix transposition: the row built by the hosts and the already proved
    input-basis dependency row contain the same cell. -/
theorem mapRow_transpose (output : Fin 32) (input : Fin 128)
    (power : Fin 17) (delta : Fin 128) :
    (mapRow output power delta).testBit input.val =
      (packedDependencyRow32 output input).testBit
        (variableIndex power delta).val := by
  rw [mapRow_testBit, packedDependencyRow32_testBit]

/-- The second host loop evaluates every variable's packed row on a
    candidate and OR-packs its Boolean answer into the 2,176-bit equation. -/
def candidateEquation (output : Fin 32) (candidate : Nat) : Nat :=
  packBooleanRow (fun position : Fin 2176 =>
    decide (manualPackedDot 128
      (mapRow output (variablePower position) (variableBit position))
      candidate = 1))

theorem candidateEquation_testBit (output : Fin 32) (candidate : Nat)
    (power : Fin 17) (delta : Fin 128) :
    (candidateEquation output candidate).testBit
      (variableIndex power delta).val =
        decide (manualPackedDot 128 (mapRow output power delta)
          candidate = 1) := by
  rw [candidateEquation, packBooleanRow_testBit]
  simp only [variablePower_index, variableBit_index]

/-- The manual shift-and-mask route computes exactly the same variable
    coefficient as the popcount-based route used by the fast host solver. -/
theorem candidateEquation_shiftedDot (output : Fin 32) (candidate : Nat)
    (power : Fin 17) (delta : Fin 128) :
    (candidateEquation output candidate).testBit
      (variableIndex power delta).val =
        decide (shiftedDotLoop 128 (mapRow output power delta)
          candidate = 1) := by
  rw [candidateEquation_testBit, shiftedDotLoop_eq_manualPackedDot]

/-- The assembled equation bit equals the parity of the transposed source
    column cells selected by the candidate's input bits. -/
theorem candidateEquation_column_parity (output : Fin 32)
    (candidate : Nat) (power : Fin 17) (delta : Fin 128) :
    (candidateEquation output candidate).testBit
      (variableIndex power delta).val =
      decide (((Finset.range 128).sum fun input =>
        ((packedDependencyRow32 output (Fin.ofNat 128 input)).testBit
          (variableIndex power delta).val &&
          candidate.testBit input).toNat) % 2 = 1) := by
  rw [candidateEquation_testBit, manualPackedDot_eq_bit_sum]
  have sumEq :
      (Finset.range 128).sum (fun input =>
        ((mapRow output power delta).testBit input &&
          candidate.testBit input).toNat) =
      (Finset.range 128).sum (fun input =>
        ((packedDependencyRow32 output (Fin.ofNat 128 input)).testBit
          (variableIndex power delta).val &&
          candidate.testBit input).toNat) := by
    apply Finset.sum_congr rfl
    intro input member
    have inside : input < 128 := Finset.mem_range.mp member
    have index : (Fin.ofNat 128 input).val = input := by
      simp [Nat.mod_eq_of_lt inside]
    rw [← mapRow_transpose output (Fin.ofNat 128 input) power delta]
    simp only [index]
  exact congrArg (fun total : Nat => decide (total % 2 = 1)) sumEq

end Cryptopals.GCM64PackedDependency
