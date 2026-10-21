import GCM64PackedDependency
import GCM64SmallCandidateRank
import GCM64UniversalWordWindow
import GCM64ProbeExistence

/-! Interpret an arbitrary candidate's packed dependency bit as a projected
    GHASH source-column effect, rather than only checking basis columns. -/
namespace Cryptopals.GCM64CandidateEffect

open Cryptopals.GF128Rabin
open Cryptopals.GCMLengthExtension
open Cryptopals.GCM64PackedDependency
open Cryptopals.GCM64SmallCandidateRank
open Cryptopals.GCM64UniversalWordWindow
open Module

set_option autoImplicit false
set_option maxRecDepth 10000

private local instance : CharP GCMField 2 :=
  charP_of_injective_algebraMap' (ZMod 2) 2

noncomputable def columnLinear (power : Fin 17)
    (delta : GF128Bit.Word) : GCMField →ₗ[ZMod 2] GCMField where
  toFun input := wordToField delta * input ^ (2 ^ (power.val + 1))
  map_add' left right := by
    rw [add_pow_char_pow, mul_add]
  map_smul' scalar input := by
    have cases : scalar = 0 ∨ scalar = 1 := by
      fin_cases scalar
      · exact Or.inl rfl
      · exact Or.inr rfl
    rcases cases with rfl | rfl
    · simp
    · simp

theorem columnLinear_word (power : Fin 17) (delta candidate : GF128Bit.Word) :
    columnLinear power delta (wordToField candidate) =
      wordToField (wordColumn power delta candidate) := by
  exact (wordColumn_refines_field power delta candidate).symm

noncomputable def coordinateLinear (output : Fin 32) (power : Fin 17)
    (delta : Fin 128) : GCMField →ₗ[ZMod 2] ZMod 2 :=
  (fieldBasis.coord ⟨output.val, by rw [GF128Polynomial.modulus_natDegree]; omega⟩).comp
    (columnLinear power (inputBitWord delta))

theorem coordinateLinear_word (output : Fin 32) (power : Fin 17)
    (delta : Fin 128) (candidate : GF128Bit.Word) :
    coordinateLinear output power delta (wordToField candidate) =
      GF128Polynomial.bitCoeff
        ((wordColumn power (inputBitWord delta) candidate).getLsbD output.val) := by
  rw [coordinateLinear, LinearMap.comp_apply, columnLinear_word,
    fieldCoordinate_eq_wordBit]

theorem coordinateLinear_basis_sum (output : Fin 32) (power : Fin 17)
    (delta : Fin 128) (candidate : GF128Bit.Word) :
    coordinateLinear output power delta (wordToField candidate) =
      ∑ input : Fin GF128Polynomial.modulus.natDegree,
        fieldBasis.coord input (wordToField candidate) *
          coordinateLinear output power delta (fieldBasis input) := by
  conv_lhs => rw [← fieldBasis.sum_repr (wordToField candidate)]
  simp only [map_sum, map_smul, smul_eq_mul, Basis.coord_apply]

theorem coordinateLinear_selected_basis_sum (output : Fin 32)
    (power : Fin 17) (delta : Fin 128)
    (candidate : GF128Bit.Word) :
    coordinateLinear output power delta (wordToField candidate) =
      ∑ input : Fin GF128Polynomial.modulus.natDegree,
        GF128Polynomial.bitCoeff (candidate.getLsbD input.val) *
          GF128Polynomial.bitCoeff
            ((wordColumn power (inputBitWord delta)
              (inputBitWord
                ⟨input.val, by simpa [GF128Polynomial.modulus_natDegree] using input.isLt⟩)).getLsbD
                  output.val) := by
  rw [coordinateLinear_basis_sum]
  apply Finset.sum_congr rfl
  intro input _
  rw [fieldCoordinate_eq_wordBit,
    ← inputBitWord_is_powerBasis input,
    coordinateLinear_word]

theorem bitCoeff_product (left right : Bool) :
    GF128Polynomial.bitCoeff left * GF128Polynomial.bitCoeff right =
      ((left && right).toNat : ZMod 2) := by
  cases left <;> cases right <;> decide

theorem natCast_two_eq_one_iff (count : Nat) :
    (count : ZMod 2) = 1 ↔ count % 2 = 1 := by
  constructor
  · intro equal
    have values := congrArg ZMod.val equal
    simpa [ZMod.val_natCast, ZMod.val_one 2] using values
  · intro remainder
    apply ZMod.val_injective 2
    simpa [ZMod.val_natCast, ZMod.val_one 2] using remainder

theorem coordinateLinear_nat_parity (output : Fin 32)
    (power : Fin 17) (delta : Fin 128)
    (candidate : GF128Bit.Word) :
    coordinateLinear output power delta (wordToField candidate) =
      (((Finset.range 128).sum fun input =>
        (candidate.getLsbD input &&
          (wordColumn power (inputBitWord delta)
            (inputBitWord (Fin.ofNat 128 input))).getLsbD output.val).toNat : Nat) :
        ZMod 2) := by
  rw [coordinateLinear_selected_basis_sum]
  simp_rw [bitCoeff_product]
  rw [← Nat.cast_sum]
  apply congrArg (fun total : Nat => (total : ZMod 2))
  rw [Finset.sum_fin_eq_sum_range]
  simp only [GF128Polynomial.modulus_natDegree]
  apply Finset.sum_congr rfl
  intro input member
  have inside : input < 128 := Finset.mem_range.mp member
  simp [inside, Fin.ofNat, Nat.mod_eq_of_lt inside]

/-- Every bit of the packed candidate equation is the actual projected
    source-word column evaluated at that candidate, for all 128-bit words. -/
theorem candidateEquation_wordColumn (output : Fin 32)
    (power : Fin 17) (delta : Fin 128)
    (candidate : GF128Bit.Word) :
    (candidateEquation output candidate.toNat).testBit
      (variableIndex power delta).val =
      decide (GF128Polynomial.bitCoeff
        ((wordColumn power (inputBitWord delta) candidate).getLsbD
          output.val) = 1) := by
  rw [candidateEquation_testBit, manualPackedDot_eq_bit_sum]
  have sumEq :
      (Finset.range 128).sum (fun input =>
        ((mapRow output power delta).testBit input &&
          candidate.toNat.testBit input).toNat) =
      (Finset.range 128).sum (fun input =>
        (candidate.getLsbD input &&
          (wordColumn power (inputBitWord delta)
            (inputBitWord (Fin.ofNat 128 input))).getLsbD output.val).toNat) := by
    apply Finset.sum_congr rfl
    intro input member
    have inside : input < 128 := Finset.mem_range.mp member
    have index : (Fin.ofNat 128 input).val = input := by
      simp [Nat.mod_eq_of_lt inside]
    rw [BitVec.testBit_toNat]
    have rowBit := mapRow_testBit output power delta
      (Fin.ofNat 128 input)
    rw [index] at rowBit
    rw [rowBit]
    exact congrArg Bool.toNat (Bool.and_comm _ _)
  rw [sumEq]
  have equivalent :
      ((Finset.range 128).sum (fun input =>
        (candidate.getLsbD input &&
          (wordColumn power (inputBitWord delta)
            (inputBitWord (Fin.ofNat 128 input))).getLsbD output.val).toNat) % 2 = 1) ↔
      GF128Polynomial.bitCoeff
        ((wordColumn power (inputBitWord delta) candidate).getLsbD
          output.val) = 1 := by
    rw [← natCast_two_eq_one_iff]
    rw [← coordinateLinear_nat_parity]
    rw [coordinateLinear_word]
  exact Bool.eq_iff_iff.mpr (by simpa only [decide_eq_true_eq] using equivalent)

def singleWordEdit (power : Fin 17) (delta : Fin 128) :
    Fin 17 → GF128Bit.Word :=
  fun index => if index = power then inputBitWord delta else 0

theorem sourceWordMap_singleWordEdit (power : Fin 17) (delta : Fin 128)
    (candidate : GF128Bit.Word) :
    sourceWordMap (singleWordEdit power delta) candidate =
      wordColumn power (inputBitWord delta) candidate := by
  apply wordToField_injective
  rw [sourceWordMap_refines_field, wordColumn_refines_field]
  rw [← List.sum_toFinset _ (List.nodup_finRange 17),
    List.toFinset_finRange]
  have zeroField : wordToField (0 : GF128Bit.Word) = 0 :=
    (wordToField_eq_zero_iff 0).2 rfl
  rw [Finset.sum_eq_single power]
  · simp [singleWordEdit]
  · intro index _ different
    simp only [singleWordEdit, different, ite_false]
    rw [zeroField, zero_mul]
  · intro absent
    exact False.elim (absent (Finset.mem_univ power))

theorem candidateEquation_wordEffect_single (output : Fin 32)
    (power : Fin 17) (delta : Fin 128)
    (candidate : GF128Bit.Word) :
    (candidateEquation output candidate.toNat).testBit
      (variableIndex power delta).val =
      decide (wordEffect (singleWordEdit power delta) candidate output = 1) := by
  rw [candidateEquation_wordColumn]
  unfold wordEffect
  rw [sourceWordMap_singleWordEdit, firstThirtyTwoCoordinates_word_bit]

def editsOfList : List (Fin 17 × Fin 128) → Fin 17 → GF128Bit.Word
  | [] => fun _ => 0
  | (power, delta) :: rest =>
      fun index => singleWordEdit power delta index ^^^ editsOfList rest index

theorem wordEffect_zero (candidate : GF128Bit.Word) :
    wordEffect (fun _ : Fin 17 => (0 : GF128Bit.Word)) candidate = 0 := by
  have addSelf := wordEffect_xor_edits
    (fun _ : Fin 17 => (0 : GF128Bit.Word))
    (fun _ : Fin 17 => (0 : GF128Bit.Word)) candidate
  have same :
      (fun index : Fin 17 => (0 : GF128Bit.Word) ^^^ 0) =
      (fun _ : Fin 17 => (0 : GF128Bit.Word)) := by
    funext index
    exact BitVec.xor_self
  rw [same] at addSelf
  funext output
  have atOutput := congrFun addSelf output
  simp only [Pi.add_apply] at atOutput
  have twice := CharTwo.add_self_eq_zero
    (wordEffect (fun _ : Fin 17 => (0 : GF128Bit.Word)) candidate output)
  exact atOutput.trans twice

theorem wordEffect_editsOfList (selectedBits : List (Fin 17 × Fin 128))
    (candidate : GF128Bit.Word) (output : Fin 32) :
    wordEffect (editsOfList selectedBits) candidate output =
      (selectedBits.map fun selected =>
        wordEffect (singleWordEdit selected.1 selected.2) candidate output).sum := by
  induction selectedBits with
  | nil =>
      simpa [editsOfList] using congrFun (wordEffect_zero candidate) output
  | cons selected rest inductionHypothesis =>
      rcases selected with ⟨power, delta⟩
      change wordEffect (fun index =>
          singleWordEdit power delta index ^^^ editsOfList rest index)
            candidate output = _
      rw [wordEffect_xor_edits]
      simp only [Pi.add_apply, List.map_cons, List.sum_cons,
        inductionHypothesis]

theorem bitCoeff_decide_zmod_one (value : ZMod 2) :
    GF128Polynomial.bitCoeff (decide (value = 1)) = value := by
  by_cases one : value = 1
  · simp [one, GF128Polynomial.bitCoeff]
  · have zero : value = 0 := by
      fin_cases value
      · rfl
      · exact False.elim (one rfl)
    simp [zero, GF128Polynomial.bitCoeff]

/-- Any finite list of editable bits has the same equation parity and
    source-word GHASH effect, including repeated bits (which cancel in GF(2)). -/
theorem selected_dependency_effect (selectedBits : List (Fin 17 × Fin 128))
    (candidate : GF128Bit.Word) (output : Fin 32) :
    (selectedBits.map fun selected =>
      GF128Polynomial.bitCoeff
        ((candidateEquation output candidate.toNat).testBit
          (variableIndex selected.1 selected.2).val)).sum =
      wordEffect (editsOfList selectedBits) candidate output := by
  rw [wordEffect_editsOfList]
  congr 1
  apply List.map_congr_left
  intro selected _
  rcases selected with ⟨power, delta⟩
  rw [candidateEquation_wordEffect_single, bitCoeff_decide_zmod_one]

def selectedPositions (tweak : Nat) : List (Fin 2176) :=
  (List.finRange 2176).filter (fun position => tweak.testBit position.val)

def selectedBitsFromTweak (tweak : Nat) : List (Fin 17 × Fin 128) :=
  (selectedPositions tweak).map
    (fun position => (variablePower position, variableBit position))

theorem selectedBitsFromTweak_mem (tweak : Nat)
    (power : Fin 17) (delta : Fin 128) :
    (power, delta) ∈ selectedBitsFromTweak tweak ↔
      tweak.testBit (variableIndex power delta).val = true := by
  constructor
  · intro member
    obtain ⟨position, included, equal⟩ := List.mem_map.mp member
    have same : position = variableIndex power delta := by
      have powers : variablePower position = power := congrArg Prod.fst equal
      have bits : variableBit position = delta := congrArg Prod.snd equal
      calc
        position = variableIndex (variablePower position)
            (variableBit position) := (variableIndex_components position).symm
        _ = variableIndex power delta := by rw [powers, bits]
    rw [same] at included
    simpa [selectedPositions] using included
  · intro selected
    apply List.mem_map.mpr
    refine ⟨variableIndex power delta, ?_, ?_⟩
    · simp [selectedPositions, selected]
    · simp only [variablePower_index, variableBit_index]

theorem packed_tweak_selected_effect (tweak : Nat)
    (candidate : GF128Bit.Word) (output : Fin 32) :
    ((selectedBitsFromTweak tweak).map fun selected =>
      GF128Polynomial.bitCoeff
        ((candidateEquation output candidate.toNat).testBit
          (variableIndex selected.1 selected.2).val)).sum =
      wordEffect (editsOfList (selectedBitsFromTweak tweak)) candidate output :=
  selected_dependency_effect _ candidate output

theorem list_filter_sum {α : Type*} (items : List α)
    (selected : α → Bool) (value : α → Nat) :
    ((items.filter selected).map value).sum =
      (items.map (fun item => if selected item then value item else 0)).sum := by
  induction items with
  | nil => rfl
  | cons head tail inductionHypothesis =>
      cases chosen : selected head <;>
        simp [List.filter, chosen, List.map, List.sum_cons,
          inductionHypothesis]

theorem selectedPositions_sum (row tweak : Nat) :
    ((selectedPositions tweak).map
      (fun position => (row.testBit position.val).toNat)).sum =
      (Finset.range 2176).sum (fun bit =>
        (row.testBit bit && tweak.testBit bit).toNat) := by
  rw [selectedPositions, list_filter_sum]
  rw [← List.sum_toFinset _ (List.nodup_finRange 2176),
    List.toFinset_finRange]
  rw [Finset.sum_fin_eq_sum_range]
  apply Finset.sum_congr rfl
  intro bit member
  have inside : bit < 2176 := Finset.mem_range.mp member
  cases chosen : tweak.testBit bit <;>
    cases value : row.testBit bit <;> simp [inside, chosen, value]

theorem selectedBits_sum (row tweak : Nat) :
    ((selectedBitsFromTweak tweak).map fun selected =>
      (row.testBit (variableIndex selected.1 selected.2).val).toNat).sum =
      ((selectedPositions tweak).map fun position =>
        (row.testBit position.val).toNat).sum := by
  simp only [selectedBitsFromTweak, List.map_map, Function.comp_def]
  apply congrArg (fun items : List Nat => items.sum)
  apply List.map_congr_left
  intro position _
  rw [variableIndex_components]

theorem bitCoeff_toNat (bit : Bool) :
    GF128Polynomial.bitCoeff bit = (bit.toNat : ZMod 2) := by
  cases bit <;> rfl

/-- The literal 2,176-bit packed dot parity equals the GHASH word effect of
    exactly the tweak bits selected from the host integer. -/
theorem packed_tweak_manual_dot_effect (tweak : Nat)
    (candidate : GF128Bit.Word) (output : Fin 32) :
    ((manualPackedDot 2176 (candidateEquation output candidate.toNat) tweak : Nat) :
      ZMod 2) =
      wordEffect (editsOfList (selectedBitsFromTweak tweak)) candidate output := by
  let row := candidateEquation output candidate.toNat
  have source := packed_tweak_selected_effect tweak candidate output
  simp_rw [bitCoeff_toNat] at source
  have selectedCast :
      (((selectedBitsFromTweak tweak).map fun selected =>
        (row.testBit (variableIndex selected.1 selected.2).val).toNat).sum : Nat) =
      wordEffect (editsOfList (selectedBitsFromTweak tweak)) candidate output := by
    rw [Nat.cast_list_sum]
    simpa only [List.map_map, Function.comp_def, row] using source
  rw [manualPackedDot_eq_bit_sum]
  rw [ZMod.natCast_mod]
  rw [← selectedPositions_sum row tweak]
  rw [← selectedBits_sum row tweak]
  exact selectedCast

/-- At rank 127, a nonzero surviving key has a concrete packed-row probe
    among the first power group's 128 editable bits. -/
theorem nonzero_candidate_has_packed_probe (candidate : GF128Bit.Word)
    (nonzero : candidate ≠ 0) :
    ∃ bit : Fin 128,
      (candidateEquation 0 candidate.toNat).testBit
        (variableIndex 0 bit).val = true := by
  obtain ⟨bit, detected⟩ :=
    Cryptopals.GCM64ProbeExistence.nonzero_key_has_single_bit_probe
      candidate nonzero
  have nonzeroCoordinate :
      GF128Polynomial.bitCoeff
        ((wordColumn 0 (inputBitWord bit) candidate).getLsbD 0) ≠ 0 := by
    exact detected
  have one :
      GF128Polynomial.bitCoeff
        ((wordColumn 0 (inputBitWord bit) candidate).getLsbD 0) = 1 := by
    let observedBit : Bool :=
      (wordColumn 0 (inputBitWord bit) candidate).getLsbD 0
    change GF128Polynomial.bitCoeff observedBit = 1
    have nz : GF128Polynomial.bitCoeff observedBit ≠ 0 :=
      nonzeroCoordinate
    simpa [GF128Polynomial.bitCoeff] using nz
  refine ⟨bit, ?_⟩
  rw [candidateEquation_wordColumn]
  simpa [one]

end Cryptopals.GCM64CandidateEffect
