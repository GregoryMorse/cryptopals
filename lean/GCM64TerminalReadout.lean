import GCM64ControllerRows

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! Complete zero/one-dimensional readout, using an actual finite public
probe search and one Boolean observation, without knowing the true word. -/
namespace Cryptopals.GCM64TerminalReadout

open GF128Rabin GCMLengthExtension GCM64CandidateBasis GCM64ControllerRows
open GCM64CandidateEffect GCM64PackedDependency GCM64RankRefinement

def Correct (actual : GF128Bit.Word) (observe : Nat → Bool) : Prop :=
  ∀ tweak, tweak ≠ 0 → (observe tweak = true ↔ keyEffect tweak (wordToField actual) = 0)

def probeTest (candidate : GF128Bit.Word) (index : Nat) : Bool :=
  if inside : index < 128 then
    (List.finRange 32).any (fun output =>
      decide (manualPackedDot 128 (mapRow output 0 ⟨index, inside⟩) candidate.toNat = 1))
  else false

def probeSearch (candidate : GF128Bit.Word) : FiniteFirstAccepted.Result :=
  FiniteFirstAccepted.search (probeTest candidate) 0 128

def probeTweak (candidate : GF128Bit.Word) : Nat :=
  1 <<< (probeSearch candidate).answer.getD 0

theorem single_bits (power : Fin 17) (bit : Fin 128) :
    selectedBitsFromTweak (1 <<< (variableIndex power bit).val) = [(power, bit)] := by
  let selected := variableIndex power bit
  have bitAt (position : Fin 2176) :
      (1 <<< selected.val).testBit position.val = true ↔ position = selected := by
    simp only [Nat.testBit_shiftLeft, Bool.and_eq_true, decide_eq_true_eq,
      Nat.testBit_one_eq_true_iff_self_eq_zero, Fin.ext_iff]
    omega
  have unique : selectedPositions (1 <<< selected.val) = [selected] := by
    have nodup := (List.nodup_finRange 2176).filter
      (fun position => (1 <<< selected.val).testBit position.val)
    have member : selected ∈ selectedPositions (1 <<< selected.val) := by
      simp only [selectedPositions, List.mem_filter, List.mem_finRange, true_and]
      exact (bitAt selected).mpr rfl
    by_contra different
    rcases (nodup.ne_singleton_iff selected).mp different with empty | ⟨other, old, ne⟩
    · change selectedPositions (1 <<< selected.val) = [] at empty
      rw [empty] at member
      exact List.not_mem_nil member
    · exact ne ((bitAt other).mp (List.mem_filter.mp old).2)
  rw [selectedBitsFromTweak, unique]
  simp only [List.map_cons, List.map_nil, variablePower_index, variableBit_index, selected]

theorem probe_tweak_nonzero (candidate : GF128Bit.Word) : probeTweak candidate ≠ 0 := by
  unfold probeTweak
  rw [Nat.shiftLeft_eq]
  positivity

theorem probe_search_correct (candidate : GF128Bit.Word) (nonzero : candidate ≠ 0) :
    ∃ index, (probeSearch candidate).answer = some index ∧ index < 128 ∧
      probeTest candidate index = true := by
  obtain ⟨bit, detected⟩ := nonzero_candidate_has_packed_probe candidate nonzero
  rw [candidateEquation_testBit] at detected
  have observed : probeTest candidate bit.val = true := by
    simp only [probeTest, bit.isLt, dite_true, List.any_eq_true]
    exact ⟨0, List.mem_finRange 0, detected⟩
  obtain ⟨index, answer⟩ := FiniteFirstAccepted.finds_of_witness (probeTest candidate)
    0 128 bit.val (Nat.zero_le _) bit.isLt observed
  have sound := FiniteFirstAccepted.answer_sound (probeTest candidate) 0 128 index answer
  exact ⟨index, answer, by omega, sound.2.2⟩

theorem probe_separates (candidate : GF128Bit.Word) (nonzero : candidate ≠ 0) :
    keyEffect (probeTweak candidate) (wordToField candidate) ≠ 0 := by
  obtain ⟨index, answer, inside, tested⟩ := probe_search_correct candidate nonzero
  simp only [probeTest, inside, dite_true, List.any_eq_true, decide_eq_true_eq] at tested
  obtain ⟨output, _, detected⟩ := tested
  intro zero
  have cell := congrFun zero output
  have tweak : probeTweak candidate = 1 <<< (variableIndex 0 ⟨index, inside⟩).val := by
    simp [probeTweak, answer, variableIndex]
  rw [tweak, ← assembled_row_effect, single_bits] at cell
  change rowFunctional (0 ^^^ mapRow output 0 ⟨index, inside⟩) (wordToField candidate) = 0 at cell
  rw [Nat.zero_xor, row_functional_apply, coordinates_word,
    ← PackedMatrixSemantics.manual_dot_linear, detected] at cell
  exact one_ne_zero cell

theorem zero_dim_actual (rows : List Nat) (empty : count rows = 0)
    (actual : GF128Bit.Word) (retained : wordToField actual ∈ LinearMap.ker (equations rows)) :
    actual = 0 := by
  let _ : IsEmpty (Fin (count rows)) := ⟨fun index => by have := index.isLt; omega⟩
  rw [← computed_spans] at retained
  have rangeEmpty : Set.range (fun index => wordToField (vectors rows index)) = ∅ := by
    ext value
    simp only [Set.mem_range, Set.mem_empty_iff_false, iff_false, not_exists]
    intro index
    exact isEmptyElim index
  rw [rangeEmpty, Submodule.span_empty] at retained
  exact (wordToField_eq_zero_iff actual).mp retained

theorem one_dim_actual (rows : List Nat) (one : count rows = 1)
    (actual : GF128Bit.Word) (retained : wordToField actual ∈ LinearMap.ker (equations rows)) :
    actual = 0 ∨ actual = vectors rows ⟨0, by omega⟩ := by
  let first : Fin (count rows) := ⟨0, by omega⟩
  have rangeOne : Set.range (fun index => wordToField (vectors rows index)) =
      {wordToField (vectors rows first)} := by
    ext value
    simp only [Set.mem_range, Set.mem_singleton_iff]
    constructor
    · rintro ⟨index, rfl⟩
      have same : index = first := Fin.ext (by omega)
      rw [same]
    · intro same
      exact ⟨first, same.symm⟩
  rw [← computed_spans, rangeOne] at retained
  obtain ⟨scalar, equal⟩ := Submodule.mem_span_singleton.mp retained
  have cases : scalar = 0 ∨ scalar = 1 := by
    fin_cases scalar
    · exact Or.inl rfl
    · exact Or.inr rfl
  rcases cases with rfl | rfl
  · simp only [zero_smul] at equal
    exact Or.inl ((wordToField_eq_zero_iff actual).mp equal.symm)
  · simp only [one_smul] at equal
    exact Or.inr (wordToField_injective equal.symm)

def readout (candidate : GF128Bit.Word) (observe : Nat → Bool) : GF128Bit.Word :=
  if observe (probeTweak candidate) then 0 else candidate

theorem readout_correct (candidate actual : GF128Bit.Word) (nonzero : candidate ≠ 0)
    (possibilities : actual = 0 ∨ actual = candidate) (observe : Nat → Bool)
    (correct : Correct actual observe) : readout candidate observe = actual := by
  rcases possibilities with zero | same
  · subst actual
    have accepts : observe (probeTweak candidate) = true :=
      (correct _ (probe_tweak_nonzero candidate)).mpr (by
        rw [(wordToField_eq_zero_iff 0).mpr rfl, map_zero])
    simp [readout, accepts]
  · subst actual
    have rejects : observe (probeTweak candidate) = false := by
      cases result : observe (probeTweak candidate) with
      | false => rfl
      | true => exact False.elim (probe_separates candidate nonzero
          ((correct _ (probe_tweak_nonzero candidate)).mp result))
    simp [readout, rejects]

structure Report where
  answer : Option GF128Bit.Word
  queries : Nat
  rounds : Nat

def terminal (rows : List Nat) (observe : Nat → Bool) : Report :=
  if empty : count rows = 0 then ⟨some 0, 0, 0⟩
  else if one : count rows = 1 then
    ⟨some (readout (vectors rows ⟨0, by omega⟩) observe), 1, 0⟩
  else ⟨none, 0, 0⟩

theorem terminal_query_cap (rows : List Nat) (observe : Nat → Bool) :
    (terminal rows observe).queries ≤ 1 := by
  unfold terminal
  split <;> (try split) <;> simp

theorem terminal_correct (rows : List Nat) (observe : Nat → Bool)
    (actual : GF128Bit.Word) (correct : Correct actual observe)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows)) (finished : count rows ≤ 1) :
    (terminal rows observe).answer = some actual := by
  by_cases empty : count rows = 0
  · have zero := zero_dim_actual rows empty actual retained
    simp [terminal, empty, zero]
  · have one : count rows = 1 := by omega
    have result := readout_correct (vectors rows ⟨0, by omega⟩) actual
      (vector_nonzero rows _) (one_dim_actual rows one actual retained) observe correct
    simpa [terminal, empty, one] using congrArg some result

end Cryptopals.GCM64TerminalReadout
