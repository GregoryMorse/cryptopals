import SEAControllerEnvelopeBounds
import SEARefinementResidueWork
import SEARefinementSlotWork
import SEAPendingIndexWork

set_option autoImplicit false
set_option Elab.async false

/-! Aggregate widths used by the paid cache, slot and pending-index calls.
Temporary tagged-row ell fields are source indices, never CRT moduli.
Every bound is in the original selected length and maximum auxiliary. -/
namespace Cryptopals.SEAControllerEnvelopeWidths

open SEAObservationStepContext SchoofPrimeResidue SEAObservationCollectionProgram
open SEAControllerStateEnvelope SEAControllerEnvelopeBounds

variable {p : Nat} [Fact (Nat.Prime p)]

theorem cache_fold_bound (cache : SEAObservationCacheWork.Cache) (width : Nat)
    (bounded : ∀ entry ∈ cache, entry.1.size ≤ width ∧ entry.2.natAbs.size ≤ width) :
    SEARefinementResidueWork.cacheBits cache ≤ width := by
  induction cache with
  | nil => exact Nat.zero_le _
  | cons entry rest ih =>
      exact max_le (max_le (bounded entry List.mem_cons_self).1 (bounded entry List.mem_cons_self).2)
        (ih (fun value member => bounded value (List.mem_cons_of_mem _ member)))

theorem ell_fold_bound (observations : List SEAControllerFallback.Observation) (width : Nat)
    (bounded : ∀ item ∈ observations, item.ell.natAbs.size ≤ width) :
    SEARefinementSlotWork.ellBits observations ≤ width := by
  induction observations with
  | nil => exact Nat.zero_le _
  | cons item rest ih =>
      exact max_le (bounded item List.mem_cons_self) (ih (fun row member => bounded row (List.mem_cons_of_mem _ member)))

theorem key_fold_bound (observations : List SEAControllerFallback.Observation) (width : Nat)
    (bounded : ∀ item ∈ observations, item.candidates.length.size ≤ width) :
    SEACrtOrderingWork.keyBits observations ≤ width := by
  induction observations with
  | nil => exact Nat.zero_le _
  | cons item rest ih =>
      exact max_le (bounded item List.mem_cons_self) (ih (fun row member => bounded row (List.mem_cons_of_mem _ member)))

theorem stored_widths (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) :
    SEARefinementResidueWork.cacheBits state.cache ≤ (SEAObservationCollectionWork.maximum selected).size ∧
      SEARefinementSlotWork.ellBits state.observations ≤ (SEAObservationCollectionWork.maximum selected).size ∧
      SEACrtOrderingWork.keyBits state.observations ≤ (SEAObservationCollectionWork.maximum selected).size :=
  ⟨cache_fold_bound state.cache _ (cache_entry_bits config selected state invariant),
    ell_fold_bound state.observations _ (fun item member => (observation_bits config selected state invariant item member).1),
    key_fold_bound state.observations _ (fun item member => (observation_bits config selected state invariant item member).2.1)⟩

theorem pending_bounds (config : Configuration p) (selected : List (Auxiliary p)) (state : State) (verified : Bool)
    (invariant : Invariant config selected state) :
    (SEAPendingIndexProgram.indices verified state.observations).length ≤ selected.length ∧
      ∀ index ∈ SEAPendingIndexProgram.indices verified state.observations,
        index < selected.length ∧ index.size ≤ selected.length.size := by
  have count := observation_length config selected state invariant
  refine ⟨(SEAPendingIndexProgram.returned_length verified state.observations).trans count, ?_⟩
  intro index member
  have within := (SEAPendingIndexMeaning.valid_index verified state.observations index member).trans_le count
  exact ⟨within, Nat.size_le_size (Nat.le_of_lt within)⟩

theorem pending_row_bounds (config : Configuration p) (selected : List (Auxiliary p)) (state : State) (verified : Bool)
    (invariant : Invariant config selected state) (row : SEAControllerFallback.Observation)
    (member : row ∈ (SEAPendingIndexProgram.compute verified state.observations).rows) :
    row.ell.natAbs.size ≤ selected.length.size ∧ row.candidates.length ≤ SEAObservationCollectionWork.maximum selected ∧
      ∀ value ∈ row.candidates, value.natAbs.size ≤ (SEAObservationCollectionWork.maximum selected).size := by
  obtain ⟨index, item, found, _, same⟩ := SEAPendingIndexMeaning.row_correspondence verified state.observations row member
  have original := List.mem_of_getElem? found
  have within := (List.getElem?_eq_some_iff.mp found).1.trans_le (observation_length config selected state invariant)
  rw [same]
  refine ⟨?_, (candidate_length config selected state invariant item original).2,
    (observation_bits config selected state invariant item original).2.2⟩
  simpa only [Int.natAbs_natCast] using Nat.size_le_size (Nat.le_of_lt within)

theorem pending_cells (config : Configuration p) (selected : List (Auxiliary p)) (state : State) (verified : Bool)
    (invariant : Invariant config selected state) :
    (SEAPendingIndexProgram.compute verified state.observations).rows.length +
      candidateCells (SEAPendingIndexProgram.compute verified state.observations).rows ≤
      selected.length*(SEAObservationCollectionWork.maximum selected+1) := by
  have length : (SEAPendingIndexProgram.compute verified state.observations).rows.length ≤ selected.length := by
    simpa only [SEAPendingIndexProgram.indices, List.length_map] using (pending_bounds config selected state verified invariant).1
  have cells := sum_lengths (SEAPendingIndexProgram.compute verified state.observations).rows _
    (fun row member => (pending_row_bounds config selected state verified invariant row member).2.1)
  have scaled := Nat.mul_le_mul_right (SEAObservationCollectionWork.maximum selected) length
  nlinarith

theorem residue_width (config : Configuration p) (selected : List (Auxiliary p)) (state : State) (step : Auxiliary p)
    (invariant : Invariant config selected state) (member : step ∈ selected) :
    SEARefinementResidueWork.width step state.cache ≤
      2*(SEAObservationCollectionWork.maximum selected).size+selected.length.size+2 := by
  have stepBits := Nat.size_le_size (SEAObservationCollectionWork.selected_bound selected step member)
  have cached := (stored_widths config selected state invariant).1
  have count := Nat.size_le_size (cache_and_check_counts config selected state invariant).1
  unfold SEARefinementResidueWork.width
  omega

theorem pending_width (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) :
    SEAPendingIndexWork.bits state.observations ≤ selected.length.size+2+(SEAObservationCollectionWork.maximum selected).size := by
  have count := Nat.size_le_size (observation_length config selected state invariant)
  have keys := (stored_widths config selected state invariant).2.2
  unfold SEAPendingIndexWork.bits
  omega

end Cryptopals.SEAControllerEnvelopeWidths
