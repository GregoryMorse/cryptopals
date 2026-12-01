import GCM64FullMapRows
import GCM64ControllerRows
import GCM64OptimizedController
import GCM64KnowledgeKernelBridge

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Equality of the complete source map's visible 128-bit row and the
controller's integer row assembly for every bounded ciphertext tweak. -/
namespace Cryptopals.GCM64HostSuffixRowEquality

open Cryptopals.GCM64FullMapRows
open Cryptopals.GCM64RowAssembly
open Cryptopals.GCM64SelectedEffect
open Cryptopals.GCM64ControllerRows
open Cryptopals.GCM64CandidateEffect
open Cryptopals.GCM64PackedDependency
open Cryptopals.GCMLengthExtension
open Cryptopals.GCM64OptimizedSelection
open Cryptopals.GCM64OptimizedController
open Cryptopals.GCM64KnowledgeKernelBridge
open Cryptopals.GCM64CandidateBasis

private theorem filtered_fold_acc {width output : Nat}
    (basis : Fin width → BitVec output) (selection : BitVec width)
    (items : List (Fin width)) (acc : BitVec output) :
    (items.filter (fun index => selection.getLsbD index.val)).foldl
      (fun current index => current ^^^ basis index) acc =
        acc ^^^ selectedXor basis selection items := by
  induction items generalizing acc with
  | nil => simp [selectedXor]
  | cons index rest ih =>
      by_cases chosen : selection.getLsbD index.val
      · simp only [List.filter_cons, chosen,
          ite_true, List.foldl_cons, selectedXor]
        rw [ih]
        ac_rfl
      · simp only [List.filter_cons, chosen, Bool.false_eq_true,
          ite_false, selectedXor]
        rw [ih]
        simp

private theorem bitvec_fold_nat_xor {α : Type}
    (items : List α) (word : α → Nat) (initial : Nat) :
    BitVec.ofNat 128
      (items.foldl (fun current item => current ^^^ word item) initial) =
        items.foldl (fun current item => current ^^^
          BitVec.ofNat 128 (word item)) (BitVec.ofNat 128 initial) := by
  induction items generalizing initial with
  | nil => rfl
  | cons item rest ih =>
      simp only [List.foldl_cons]
      rw [ih, BitVec.ofNat_xor]

theorem assembled_map_eq_controller_row (tweak : Nat)
    (output : Fin 32) :
    assembledMap (BitVec.ofNat 2176 tweak)
      ⟨output.val, by omega⟩ =
        BitVec.ofNat 128
          (assembledRow (selectedBitsFromTweak tweak) output) := by
  let selection : BitVec 2176 := BitVec.ofNat 2176 tweak
  let row : Fin 128 := ⟨output.val, by omega⟩
  have basisEq (position : Fin 2176) :
      sourceBasis position row =
        BitVec.ofNat 128
          (mapRow output (variablePower position) (variableBit position)) := by
    exact sourceMapRow_first32 output
      (variablePower position) (variableBit position)
  have filterEq :
      (List.finRange 2176).filter
        (fun position => selection.getLsbD position.val) =
          selectedPositions tweak := by
    unfold selectedPositions
    congr 1
    funext position
    change (BitVec.ofNat 2176 tweak).getLsbD position.val =
      tweak.testBit position.val
    rw [BitVec.getLsbD_ofNat]
    simp [position.isLt]
  rw [assembledMap_selected]
  have filtered :
      selectedXor (fun position => sourceBasis position row) selection
        (List.finRange 2176) =
          ((List.finRange 2176).filter
            (fun position => selection.getLsbD position.val)).foldl
              (fun current position => current ^^^ sourceBasis position row) 0 := by
    simpa using (filtered_fold_acc
      (fun position => sourceBasis position row)
      selection (List.finRange 2176) 0).symm
  rw [filtered, filterEq]
  unfold assembledRow selectedBitsFromTweak
  simp only [List.foldl_map]
  rw [bitvec_fold_nat_xor]
  simp only [basisEq]
  rfl

theorem assembled_row_bounded (bits : List (Fin 17 × Fin 128))
    (output : Fin 32) :
    assembledRow bits output < 2 ^ 128 := by
  have foldBound (items : List (Fin 17 × Fin 128)) (acc : Nat)
      (accBound : acc < 2 ^ 128) :
      items.foldl (fun row selected =>
        row ^^^ mapRow output selected.1 selected.2) acc < 2 ^ 128 := by
    induction items generalizing acc with
    | nil => simpa using accBound
    | cons selected rest ih =>
        apply ih
        apply Nat.xor_lt_two_pow accBound
        unfold mapRow
        exact packBooleanRow_lt_two_pow _
  unfold assembledRow
  exact foldBound bits 0 (by positivity)

/-- Source-visible suffix rows after `MapForTweak`, converted from the
host's 128-bit word representation to unsigned row integers. -/
def hostSuffix (level : Level) (tweak : Nat) : List Nat :=
  List.ofFn (fun output : Fin (remaining level) =>
    (assembledMap (BitVec.ofNat 2176 tweak)
      ⟨(high level output).val, by omega⟩).toNat)

theorem host_suffix_eq_controller_suffix (level : Level) (tweak : Nat) :
    hostSuffix level tweak =
      List.ofFn (fun output : Fin (remaining level) =>
        assembledRow (selectedBitsFromTweak tweak) (high level output)) := by
  unfold hostSuffix
  congr 1
  funext output
  rw [assembled_map_eq_controller_row tweak (high level output)]
  simp only [BitVec.toNat_ofNat]
  exact Nat.mod_eq_of_lt
    (assembled_row_bounded (selectedBitsFromTweak tweak) (high level output))

theorem host_append_eq_controller_append (rows : List Nat)
    (level : Level) (tweak : Nat) :
    rows ++ hostSuffix level tweak = appendSuffix rows level tweak := by
  unfold appendSuffix
  rw [host_suffix_eq_controller_suffix]

def literalHostAfter : List Nat → List (Level × Nat) → List Nat
  | rows, [] => rows
  | rows, (level, tweak) :: rest =>
      literalHostAfter (rows ++ hostSuffix level tweak) rest

theorem literal_host_after_eq_host_after (rows : List Nat)
    (actions : List (Level × Nat)) :
    literalHostAfter rows actions = hostAfter rows actions := by
  induction actions generalizing rows with
  | nil => rfl
  | cons action rest ih =>
      rcases action with ⟨level, tweak⟩
      simp only [literalHostAfter, hostAfter]
      rw [host_append_eq_controller_append, ih]

theorem literal_shared_actions_preserve_knowledge
    (actions : List (Level × Nat))
    (hostRows controllerRows : List Nat)
    (same : SameKnowledge hostRows controllerRows) :
    SameKnowledge (literalHostAfter hostRows actions)
      (controllerAfter controllerRows actions) := by
  rw [literal_host_after_eq_host_after]
  exact shared_actions_preserve_knowledge actions hostRows controllerRows same

theorem literal_shared_actions_preserve_candidate_count
    (actions : List (Level × Nat))
    (hostRows controllerRows : List Nat)
    (same : SameKnowledge hostRows controllerRows) :
    count (literalHostAfter hostRows actions) =
      count (controllerAfter controllerRows actions) :=
  same_knowledge_count
    (literal_shared_actions_preserve_knowledge actions hostRows controllerRows same)

end Cryptopals.GCM64HostSuffixRowEquality
