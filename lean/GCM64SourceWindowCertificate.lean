import GCM64PairedRankCertificate
import GCM64SourceEarlyReturn
import GCM64SourceSignatureGeneral

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Join the certified source fallback's selected tweak/signature pairs to
    the exact signature matrix used by the window validator. -/
namespace Cryptopals.GCM64SourceWindowCertificate

open Cryptopals.GCM64PairedRankCertificate
open Cryptopals.GCM64SourceRankCertificate
open Cryptopals.GCM64PairedSelector
open Cryptopals.GCM64SourceEarlyReturn
open Cryptopals.GCM64SourceWindow
open Cryptopals.GCM64OptimizedSelection
open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM64PackedSignatureEffect
open Cryptopals.GCM64PackedGrayWindow
open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64HostSignatureRows
open Cryptopals.GCM64PackedBasisCertificate
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GF128Rabin

def sourcePairsFor (rows : List Nat) {freeCount : Nat}
    (basis : Fin freeCount → Nat) : List (Nat × Nat) :=
  sourcePairs (vectors rows) basis

def selectedPairs (rows : List Nat) {freeCount : Nat}
    (basis : Fin freeCount → Nat) : List (Nat × Nat) :=
  earlyWindow 17 {0} (sourcePairsFor rows basis)

def proposal (rows : List Nat) {freeCount : Nat}
    (basis : Fin freeCount → Nat) : Proposal :=
  ⟨base, (selectedPairs rows basis).map Prod.fst⟩

theorem source_pair_signature (rows : List Nat) {freeCount : Nat}
    (basis : Fin freeCount → Nat) (pair : Nat × Nat)
    (member : pair ∈ sourcePairsFor rows basis) :
    pair.2 = (signature rows base (BitVec.ofNat 2176 pair.1)).toNat := by
  change pair ∈ List.ofFn (fun index : Fin freeCount =>
    (basis index, sourceRowSignature (vectors rows) (basis index))) at member
  obtain ⟨index, rfl⟩ := List.mem_ofFn.mp member
  rw [sourceRowSignature_eq_packedSignature]
  simp only [packedSignature, signature, base_suffix]
  rfl

theorem selected_pair_original (rows : List Nat) {freeCount : Nat}
    (basis : Fin freeCount → Nat) (pair : Nat × Nat)
    (member : pair ∈ selectedPairs rows basis) :
    pair ∈ sourcePairsFor rows basis := by
  rw [selectedPairs, earlyWindow_eq_take_pairedGreedy] at member
  exact pairedGreedy_mem_original {0} (sourcePairsFor rows basis) pair
    (List.mem_of_mem_take member)

theorem selected_signature_list (rows : List Nat) {freeCount : Nat}
    (basis : Fin freeCount → Nat) :
    ((selectedPairs rows basis).map Prod.fst).map
      (fun tweak => (signature rows base (BitVec.ofNat 2176 tweak)).toNat) =
        (selectedPairs rows basis).map Prod.snd := by
  rw [List.map_map]
  apply List.map_congr_left
  intro pair member
  exact (source_pair_signature rows basis pair
    (selected_pair_original rows basis pair member)).symm

private theorem ofFn_get_map (values : List Nat) (f : Nat → Nat) :
    List.ofFn (fun index : Fin values.length => f (values.get index)) =
      values.map f := by
  calc
    _ = (List.ofFn values.get).map f := by simp
    _ = values.map f := by rw [List.ofFn_get]

theorem windowSignatureList_eq_selectedSignatures (rows : List Nat)
    {freeCount : Nat} (basis : Fin freeCount → Nat) :
    windowSignatureList rows (proposal rows basis) =
      selectedSignatures 17 (sourcePairsFor rows basis) := by
  change List.ofFn (fun index : Fin ((selectedPairs rows basis).map Prod.fst).length =>
    (signature rows base (BitVec.ofNat 2176
      (((selectedPairs rows basis).map Prod.fst).get index))).toNat) = _
  calc
    _ = ((selectedPairs rows basis).map Prod.fst).map
        (fun tweak => (signature rows base (BitVec.ofNat 2176 tweak)).toNat) :=
          ofFn_get_map _ _
    _ = (selectedPairs rows basis).map Prod.snd :=
      selected_signature_list rows basis
    _ = selectedSignatures 17 (sourcePairsFor rows basis) := by
      simp [selectedSignatures, selectedPairs, earlyWindow_eq_take_pairedGreedy]

theorem source_pair_signature_bounded (rows : List Nat)
    {freeCount : Nat} (basis : Fin freeCount → Nat)
    (pair : Nat × Nat) (member : pair ∈ sourcePairsFor rows basis) :
    pair.2 < 2 ^ (16 * count rows) := by
  change pair ∈ List.ofFn (fun index : Fin freeCount =>
    (basis index, sourceRowSignature (vectors rows) (basis index))) at member
  obtain ⟨index, rfl⟩ := List.mem_ofFn.mp member
  rw [sourceRowSignature_eq_packedSignature]
  exact packedSignature_bounded (vectors rows) (basis index)

theorem source_rank_of_enough (rows : List Nat) {freeCount : Nat}
    (basis : Fin freeCount → Nat)
    (enough : 17 ≤
      (pairedGreedy {0} (sourcePairsFor rows basis)).length) :
    (Cryptopals.CompleteBinaryController.result
      (remaining base * count rows)
      (windowSignatureList rows (proposal rows basis)).get).rank =
        width base := by
  rw [windowSignatureList_eq_selectedSignatures]
  have rank := selectedSignatures_rank (16 * count rows) 17
    (sourcePairsFor rows basis)
    (source_pair_signature_bounded rows basis) enough
  simpa [remaining, base, width] using rank

theorem selected_pair_signature_nonzero (rows : List Nat)
    {freeCount : Nat} (basis : Fin freeCount → Nat)
    (pair : Nat × Nat) (member : pair ∈ selectedPairs rows basis) :
    pair.2 ≠ 0 := by
  have inFull : pair ∈ pairedGreedy {0} (sourcePairsFor rows basis) := by
    rw [selectedPairs, earlyWindow_eq_take_pairedGreedy] at member
    exact List.mem_of_mem_take member
  have inSignatures : pair.2 ∈
      (pairedGreedy {0} (sourcePairsFor rows basis)).map Prod.snd :=
    List.mem_map.mpr ⟨pair, inFull, rfl⟩
  have outside := pairedGreedy_signature_outside {0}
    (sourcePairsFor rows basis) pair.2 inSignatures
  simpa using outside

theorem selected_entry_index (rows : List Nat) {freeCount : Nat}
    (basis : Fin freeCount → Nat) (entry : Nat)
    (member : entry ∈ (proposal rows basis).entries) :
    ∃ index : Fin freeCount, basis index = entry := by
  change entry ∈ (selectedPairs rows basis).map Prod.fst at member
  obtain ⟨pair, chosen, equal⟩ := List.mem_map.mp member
  have original := selected_pair_original rows basis pair chosen
  change pair ∈ List.ofFn (fun index : Fin freeCount =>
    (basis index, sourceRowSignature (vectors rows) (basis index))) at original
  obtain ⟨index, pairEq⟩ := List.mem_ofFn.mp original
  refine ⟨index, ?_⟩
  exact (congrArg Prod.fst pairEq).trans equal

theorem selected_entry_nonzero (rows : List Nat) {freeCount : Nat}
    (basis : Fin freeCount → Nat) (entry : Nat)
    (member : entry ∈ (proposal rows basis).entries) : entry ≠ 0 := by
  change entry ∈ (selectedPairs rows basis).map Prod.fst at member
  obtain ⟨pair, chosen, equal⟩ := List.mem_map.mp member
  have original := selected_pair_original rows basis pair chosen
  have signatureEq := source_pair_signature rows basis pair original
  have nonzero := selected_pair_signature_nonzero rows basis pair chosen
  intro zero
  have pairZero : pair.1 = 0 := equal.trans zero
  apply nonzero
  rw [signatureEq, pairZero]
  change (packedRows (suffixRows rows base) (0 : BitVec 2176)).toNat = 0
  rw [packedRows_zero]
  rfl

theorem valid_of_enough (rows : List Nat) {freeCount : Nat}
    (basis : Fin freeCount → Nat)
    (bounded : ∀ index, basis index < 2 ^ 2176)
    (annihilates : ∀ index row,
      Cryptopals.GCMLengthExtension.manualPackedDot 2176
        (GCM64HostSignatureRows.forcedRows (vectors rows) row)
        (basis index) = 0)
    (enough : 17 ≤
      (pairedGreedy {0} (sourcePairsFor rows basis)).length) :
    Valid rows (proposal rows basis) := by
  have size : (proposal rows basis).entries.length = width base := by
    change ((selectedPairs rows basis).map Prod.fst).length = width base
    rw [List.length_map]
    have full := earlyWindow_full 17 {0} (sourcePairsFor rows basis) enough
    simpa [selectedPairs, width, remaining, base] using full
  refine ⟨size, ?_, ?_, ?_⟩
  · intro index
    let entry := (proposal rows basis).entries.get index
    have member : entry ∈ (proposal rows basis).entries := List.get_mem _ _
    have nonzero := selected_entry_nonzero rows basis entry member
    obtain ⟨basisIndex, equal⟩ := selected_entry_index rows basis entry member
    constructor
    · exact Nat.pos_of_ne_zero nonzero
    · change entry < 2 ^ 2176
      rw [← equal]
      exact bounded basisIndex
  · intro index equation
    let entry := (proposal rows basis).entries.get index
    have member : entry ∈ (proposal rows basis).entries := List.get_mem _ _
    obtain ⟨basisIndex, equal⟩ := selected_entry_index rows basis entry member
    change Cryptopals.GCMLengthExtension.manualPackedDot 2176
      (prefixRows rows base equation) entry = 0
    rw [← equal, base_prefix]
    exact annihilates basisIndex equation
  · have rank := source_rank_of_enough rows basis enough
    have reshaped := complete_rank_ofFn_get
      (remaining base * count rows)
      (fun index : Fin (proposal rows basis).entries.length =>
        (signature rows base
          (BitVec.ofNat 2176 ((proposal rows basis).entries.get index))).toNat)
    exact reshaped.symm.trans rank

theorem valid_of_certified_basis (rows : List Nat)
    (atLeastTwo : 2 ≤ count rows) {freeCount : Nat}
    (basis : Fin freeCount → Nat)
    (freeColumns : Fin freeCount → Fin 2176)
    (bounded : ∀ index, basis index < 2 ^ 2176)
    (annihilates : ∀ index row,
      Cryptopals.GCMLengthExtension.manualPackedDot 2176
        (GCM64HostSignatureRows.forcedRows (vectors rows) row)
        (basis index) = 0)
    (identity : ∀ left right : Fin freeCount,
      (basis left).testBit (freeColumns right).val = decide (left = right))
    (dimension : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap
        (unpackRows (GCM64HostSignatureRows.forcedRows (vectors rows))))) +
          freeCount = 2176) :
    Valid rows (proposal rows basis) := by
  apply valid_of_enough rows basis bounded annihilates
  exact source_pairs_select_seventeen atLeastTwo (vectors rows)
    (computed_independent rows) basis freeColumns bounded
    annihilates identity dimension

end Cryptopals.GCM64SourceWindowCertificate
