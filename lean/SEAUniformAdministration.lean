import SEAControllerEnvelopeCounters
import SEARefinementStepWork

set_option autoImplicit false
set_option Elab.async false

/-! Original-selected prices for pending preparation, cache lookup, slot
access/update and counters. No generated list/counter width remains in
the public price. Fresh exact residue budgets keep the original typed
auxiliary, not an oracle fee. -/
namespace Cryptopals.SEAUniformAdministration

open SEAObservationStepContext SchoofPrimeResidue SEAObservationCollectionProgram
open SEAControllerStateEnvelope SEAControllerEnvelopeWidths

variable {p : Nat} [Fact (Nat.Prime p)]

def pendingPrice (selected : List (Auxiliary p)) : Nat :=
  let width := selected.length.size+2+(SEAObservationCollectionWork.maximum selected).size
  SEAPendingIndexWork.scanBudget width selected.length+
    SEACrtOrderingWork.rowsBudget width selected.length selected.length+
    selected.length^2*SEAPendingIndexProgram.arrayReadBudget selected.length+2*selected.length+8

def readPrice (selected : List (Auxiliary p)) : Nat := 2*(2*selected.length.size+1)^2+4

def slotPrice (selected : List (Auxiliary p)) : Nat :=
  readPrice selected+2*(2*(2*(SEAObservationCollectionWork.maximum selected).size+1)+1)^2+2*selected.length+8

noncomputable def residuePrice (config : Configuration p) (selected : List (Auxiliary p)) (step : Auxiliary p) : Nat :=
  if config.verifyObservations then
    SEAObservationCacheReadWork.budget (2*(SEAObservationCollectionWork.maximum selected).size+selected.length.size+2)
      selected.length selected.length+3
  else SEAObservationStepContext.exactBudget config step+3

def matchCap (limit : Nat) : Nat := min p p.size*limit
def counterCap (selected : List (Auxiliary p)) (limit : Nat) : Nat := 2*selected.length*matchCap (p := p) limit
def counterPrice (selected : List (Auxiliary p)) (limit : Nat) : Nat :=
  SEAControllerCollectionCallWork.incrementBudget (counterCap selected limit) (matchCap (p := p) limit)
def refinementCounterPrice (selected : List (Auxiliary p)) : Nat := (2*(selected.length.size+1)+1)^2

theorem pending_budget (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) : SEAPendingIndexWork.budget state.observations ≤ pendingPrice selected := by
  have length := observation_length config selected state invariant
  have bits := Nat.size_le_size length
  have width := pending_width config selected state invariant
  unfold SEAPendingIndexWork.budget pendingPrice SEAPendingIndexWork.scanBudget SEAPendingIndexWork.scanUnit
    SEACrtOrderingWork.rowsBudget SEACrtOrderingWork.insertBudget SEACrtOrderingWork.unitBudget
    SEACrtOrderingWork.administration SEAPendingIndexProgram.arrayReadBudget
  dsimp only
  gcongr

theorem pending_complete_cost (config : Configuration p) (selected : List (Auxiliary p)) (state : State) (verified : Bool)
    (invariant : Invariant config selected state) :
    (SEAPendingIndexProgram.compute verified state.observations).work ≤ pendingPrice selected :=
  (SEAPendingIndexWork.complete_cost verified state.observations).trans (pending_budget config selected state invariant)

theorem read_complete_cost (selected : List (Auxiliary p)) (index capacity : Nat)
    (within : index ≤ selected.length) (room : capacity ≤ selected.length) :
    SEARefinementSlotWork.readCost index capacity ≤ readPrice selected := by
  have indexBits := Nat.size_le_size within
  have capacityBits := Nat.size_le_size room
  have first := SchoofCrtStepWork.charge_bound (index : Int) capacity selected.length.size
    (by simpa only [Int.natAbs_natCast] using indexBits) (by simpa only [Int.natAbs_natCast] using capacityBits)
  have second := SchoofCrtStepWork.charge_bound (index : Int) 0 selected.length.size
    (by simpa only [Int.natAbs_natCast] using indexBits) (by simp)
  unfold SEARefinementSlotWork.readCost readPrice
  omega

theorem slot_budget (config : Configuration p) (selected : List (Auxiliary p)) (state : State) (index : Nat)
    (invariant : Invariant config selected state) (within : index ≤ selected.length) :
    SEARefinementStepWork.slotBudget index (SEAObservationCollectionWork.maximum selected).size state.observations ≤ slotPrice selected := by
  have read := read_complete_cost selected index state.observations.length within (observation_length config selected state invariant)
  have width := (stored_widths config selected state invariant).2.1
  have count := observation_length config selected state invariant
  unfold SEARefinementStepWork.slotBudget slotPrice
  gcongr
  omega

theorem residue_budget (config : Configuration p) (selected : List (Auxiliary p)) (state : State) (step : Auxiliary p)
    (invariant : Invariant config selected state) (member : step ∈ selected) :
    SEARefinementResidueWork.budget config step state.cache ≤ residuePrice config selected step := by
  have width := residue_width config selected state step invariant member
  have length := (SEAControllerEnvelopeBounds.cache_and_check_counts config selected state invariant).1
  have bits := Nat.size_le_size length
  unfold SEARefinementResidueWork.budget residuePrice
  split
  · unfold SEAObservationCacheReadWork.budget SEAObservationCacheReadWork.administration
    gcongr
  · exact Nat.le_refl _

theorem matching_increment_budget (config : Configuration p) (selected : List (Auxiliary p)) (limit spent : Nat)
    (within : spent ≤ counterCap selected limit) :
    SEAControllerCollectionCallWork.incrementBudget spent ((SEAControllerPointEntry.points config limit).length*limit) ≤
      counterPrice selected limit := by
  have spentBits := Nat.size_le_size within
  have capBits := Nat.size_le_size (Nat.mul_le_mul_right limit (SEAControllerPointEntry.count_bound config limit))
  dsimp only [SEAControllerCollectionCallWork.incrementBudget, counterPrice, matchCap]
  gcongr

theorem refinement_increment_cost (selected : List (Auxiliary p)) (refinements : Nat) (within : refinements ≤ selected.length) :
    SchoofCrtStepWork.charge refinements 1 ≤ refinementCounterPrice selected := by
  apply SchoofCrtStepWork.charge_bound refinements 1 (selected.length.size+1)
  · simp only [Int.natAbs_natCast]
    exact (Nat.size_le_size within).trans (Nat.le_succ _)
  · change 1 ≤ selected.length.size+1
    omega

theorem advance_complete_cost (config : Configuration p) (selected : List (Auxiliary p)) (state : State) (step : Auxiliary p)
    (invariant : Invariant config selected state) (member : step ∈ selected) :
    (advance config step state).work+(advance config step state).retained ≤
      SEAObservationCollectionWork.advanceBudget config step (SEAObservationCollectionWork.bits selected) selected.length := by
  apply SEAObservationCollectionWork.advance_complete_cost config step state (SEAObservationCollectionWork.bits selected)
    selected.length (SEAObservationCollectionWork.maximum selected)
    (SEAObservationCollectionWork.selected_bound selected step member) invariant.storage
    (observation_length config selected state invariant)
  · unfold SEAObservationCollectionWork.bits
    omega
  · have count := Nat.size_le_size (Nat.le_succ selected.length)
    change selected.length.size ≤ (selected.length+1).size at count
    unfold SEAObservationCollectionWork.bits
    omega
  · change 1 ≤ SEAObservationCollectionWork.bits selected
    unfold SEAObservationCollectionWork.bits
    omega

end Cryptopals.SEAUniformAdministration
