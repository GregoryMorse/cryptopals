import GCM64RowAssembly
import GCM64PackedDependency

set_option autoImplicit false

/-! The two hosts construct 2,176 cached maps, each with all 128 output rows.
The inner column sequence starts at the polynomial-bit basis and is squared
once per outer power iteration. Every row then OR-packs the corresponding
bits of the 128 columns. This extends the 32 visible tag-row proof to the
entire source matrix without silently truncating a `UInt128` row. -/
namespace Cryptopals.GCM64FullMapRows

open Cryptopals.GCMLengthExtension
open Cryptopals.GCM64PackedDependency
open Cryptopals.GCM64RowAssembly
open Cryptopals.GCM64PackedGrayWindow

/-- The source's mutable `frobenius_columns` after `steps` outer iterations. -/
def hostFrobenius : Nat → Fin 128 → GF128Bit.Word
  | 0 => inputBitWord
  | steps + 1 => fun input =>
      GF128Bit.multiply (hostFrobenius steps input)
        (hostFrobenius steps input)

theorem hostFrobenius_eq_squareIter (steps : Nat) (input : Fin 128) :
    hostFrobenius steps input =
      GF128Bit.squareIter steps (inputBitWord input) := by
  induction steps with
  | zero => rfl
  | succ steps ih =>
      change GF128Bit.multiply (hostFrobenius steps input)
          (hostFrobenius steps input) = _
      rw [ih]
      exact (GF128Polynomial.squareIter_succ steps (inputBitWord input)).symm

/-- The column computed by the host's nested power/bit loops. -/
def sourceColumn (power : Fin 17) (delta input : Fin 128) :
    GF128Bit.Word :=
  GF128Bit.multiply (inputBitWord delta)
    (hostFrobenius (power.val + 1) input)

theorem sourceColumn_eq_wordColumn (power : Fin 17)
    (delta input : Fin 128) :
    sourceColumn power delta input =
      wordColumn power (inputBitWord delta) (inputBitWord input) := by
  simp only [sourceColumn, hostFrobenius_eq_squareIter, wordColumn]

/-- One complete source row, represented at its actual 128-bit width. -/
def sourceMapRow (output : Fin 128) (power : Fin 17)
    (delta : Fin 128) : BitVec 128 :=
  BitVec.ofNat 128 (packBooleanRow (fun input : Fin 128 =>
    (sourceColumn power delta input).getLsbD output.val))

theorem sourceMapRow_bit (output input : Fin 128)
    (power : Fin 17) (delta : Fin 128) :
    (sourceMapRow output power delta).getLsbD input.val =
      (wordColumn power (inputBitWord delta)
        (inputBitWord input)).getLsbD output.val := by
  simp only [sourceMapRow, BitVec.getLsbD_ofNat,
    packBooleanRow_testBit, sourceColumn_eq_wordColumn]
  simp [input.isLt]

/-- The OR-packed row is below `2^128`, so the BitVec/UInt128 representation
    and Python's unbounded integer contain exactly the same bits. -/
theorem sourceMapRow_toNat (output : Fin 128) (power : Fin 17)
    (delta : Fin 128) :
    (sourceMapRow output power delta).toNat =
      packBooleanRow (fun input : Fin 128 =>
        (sourceColumn power delta input).getLsbD output.val) := by
  simp only [sourceMapRow, BitVec.toNat_ofNat]
  exact Nat.mod_eq_of_lt (packBooleanRow_lt_two_pow _)

/-- On the visible 32 rows, the full source map is precisely the existing
    packed dependency row, including its column order. -/
theorem sourceMapRow_first32 (output : Fin 32)
    (power : Fin 17) (delta : Fin 128) :
    sourceMapRow ⟨output.val, by omega⟩ power delta =
      BitVec.ofNat 128 (mapRow output power delta) := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  let input : Fin 128 := ⟨position, inside⟩
  change (sourceMapRow ⟨output.val, by omega⟩ power delta).getLsbD
    input.val =
      (BitVec.ofNat 128 (mapRow output power delta)).getLsbD input.val
  rw [sourceMapRow_bit, BitVec.getLsbD_ofNat,
    mapRow_testBit]
  simp [input.isLt]

/-- The actual power-major, editable-bit-minor order of cached maps. -/
def sourceBasis (position : Fin 2176) (output : Fin 128) : BitVec 128 :=
  sourceMapRow output (variablePower position) (variableBit position)

theorem sourceBasis_index (power : Fin 17) (delta output : Fin 128) :
    sourceBasis (variableIndex power delta) output =
      sourceMapRow output power delta := by
  simp [sourceBasis, variablePower_index, variableBit_index]

/-- Every visible source-map bit is the corresponding cell of the existing
    2,176-column packed dependency matrix. -/
theorem sourceBasis_visible_cell (output : Fin 32) (input : Fin 128)
    (position : Fin 2176) :
    (sourceBasis position ⟨output.val, by omega⟩).getLsbD input.val =
      (packedDependencyRow32 output input).testBit position.val := by
  rw [sourceBasis, sourceMapRow_bit,
    packedDependencyRow32_all_columns]
  rfl

/-- Full 128-row map assembled for an arbitrary bounded edit selector. -/
def assembledMap (selection : BitVec 2176) :
    Fin 128 → BitVec 128 :=
  scanRows sourceBasis selection

theorem assembledMap_selected (selection : BitVec 2176)
    (output : Fin 128) :
    assembledMap selection output =
      Cryptopals.GCM64SelectedEffect.selectedXor
        (fun position => sourceBasis position output)
        selection (List.finRange 2176) := by
  exact scanRows_row sourceBasis selection output

/-- Specialization of the two proved host row loops to the complete cached
    GCM source maps, for every possible 2,176-bit edit selector. -/
theorem assembledMap_lowbit (selection : BitVec 2176) :
    assembledMap selection = lowbitRows sourceBasis selection := by
  exact (lowbitRows_eq_scanRows sourceBasis selection).symm

theorem assembledMap_shifted (selection : BitVec 2176) :
    assembledMap selection = shiftedRows sourceBasis selection := by
  exact (shiftedRows_eq_scanRows sourceBasis selection).symm

private theorem selectedXor_coordinate {width output : Nat}
    (basis : Fin width → BitVec output) (selection : BitVec width)
    (items : List (Fin width)) (bit : Fin output) :
    GF128Polynomial.bitCoeff
      ((Cryptopals.GCM64SelectedEffect.selectedXor basis selection items).getLsbD
        bit.val) =
      (items.map fun position =>
        if selection.getLsbD position.val
        then GF128Polynomial.bitCoeff ((basis position).getLsbD bit.val)
        else 0).sum := by
  induction items with
  | nil => simp [Cryptopals.GCM64SelectedEffect.selectedXor,
      GF128Polynomial.bitCoeff]
  | cons position rest ih =>
      simp only [Cryptopals.GCM64SelectedEffect.selectedXor,
        BitVec.getLsbD_xor, GF128Polynomial.bitCoeff_xor,
        List.map_cons, List.sum_cons, ih]
      cases observed : selection.getLsbD position.val <;>
        simp [GF128Polynomial.bitCoeff]

/-- For every edit selector and input basis word, the actual assembled host
    row evaluates to the same GF(2) value as its packed dependency equation.
    This covers all 32 tag rows, all 128 input basis bits, and all 2,176
    editable ciphertext bits. -/
theorem assembledMap_visible_parity (selection : BitVec 2176)
    (output : Fin 32) (input : Fin 128) :
    GF128Polynomial.bitCoeff
      ((assembledMap selection ⟨output.val, by omega⟩).getLsbD input.val) =
        dotZ (packedDependencyRow32 output input) selection := by
  rw [assembledMap_selected, selectedXor_coordinate]
  rw [← List.sum_toFinset _ (List.nodup_finRange 2176),
    List.toFinset_finRange]
  unfold dotZ
  apply Finset.sum_congr rfl
  intro position _
  rw [sourceBasis_visible_cell]
  cases selected : selection.getLsbD position.val <;>
    cases cell : (packedDependencyRow32 output input).testBit position.val <;>
      simp [GF128Polynomial.bitCoeff]

private theorem bitCoeff_eq_decide_one (bit : Bool) (value : ZMod 2)
    (equal : GF128Polynomial.bitCoeff bit = value) :
    bit = decide (value = 1) := by
  cases bit with
  | false =>
      simp [GF128Polynomial.bitCoeff] at equal
      subst value
      decide
  | true =>
      simp [GF128Polynomial.bitCoeff] at equal
      subst value
      decide

/-- One complete row of the Python/C# cached map is the transpose of the
    already certified packed dependency matrix. This is an equality of
    128-bit words for every tweak, rather than a sample of checked cells. -/
theorem assembledMap_visible_row (selection : BitVec 2176)
    (output : Fin 32) :
    assembledMap selection ⟨output.val, by omega⟩ =
      packedRows (fun input : Fin 128 =>
        packedDependencyRow32 output input) selection := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  let input : Fin 128 := ⟨position, inside⟩
  change (assembledMap selection ⟨output.val, by omega⟩).getLsbD
    input.val =
      (packedRows (fun input : Fin 128 =>
        packedDependencyRow32 output input) selection).getLsbD input.val
  rw [packedRows_bit]
  exact bitCoeff_eq_decide_one _ _
    (assembledMap_visible_parity selection output input)

end Cryptopals.GCM64FullMapRows
