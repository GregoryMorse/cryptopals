import CurveObservationInputPrices
import CurveAuxiliarySeaPrice
import CurveAuxiliaryClassicalPrice

set_option autoImplicit false
set_option Elab.async false

/-! Original-field envelopes for retained controller state. These are
integer/list-cell and operand-bit bounds, not a physical allocator claim.
The actual collection/refinement invariants supply all stored values. -/
namespace Cryptopals.CurveGlobalStateInputBounds

open SEAObservationStepContext SchoofPrimeResidue SEAObservationCollectionProgram

def count (p : Nat) : Nat := CurveAuxiliaryGeneratedBounds.count p
def maximum (p : Nat) : Nat := CurveAuxiliarySharpProduct.bound p
def crtWidth (p : Nat) : Nat := 1+count p*(maximum p).size

theorem rows_mono (n m N M : Nat) (observations : List SEAControllerFallback.Observation)
    (bounded : SEAUniformRows.Bounded n m observations) (length : n ≤ N) (width : m ≤ M) :
    SEAUniformRows.Bounded N M observations := by
  have bits := Nat.size_le_size width
  refine ⟨bounded.length.trans length, ?_⟩
  intro item member
  have row := bounded.rows item member
  exact ⟨row.modulus.trans width, row.modulusBits.trans bits, row.candidates.trans width,
    fun value present => (row.values value present).trans bits⟩

variable {p : Nat} [Fact (Nat.Prime p)]

theorem selected_bounds (config : Configuration p)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    (SEAControllerGeneratedEntry.selected config).length ≤ count p ∧
      SEAObservationCollectionWork.maximum (SEAControllerGeneratedEntry.selected config) ≤ maximum p := by
  refine ⟨CurveAuxiliaryGeneratedBounds.sea_count config room, ?_⟩
  exact CurveAuxiliaryGeneratedBounds.maximum_bounded _ _
    (by have := CurveAuxiliarySharpProduct.threshold p; unfold maximum; omega)
    (CurveAuxiliarySharpGenerated.sea_bound config room)

theorem rows_bound (config : Configuration p) (state : State)
    (invariant : SEAControllerStateEnvelope.Invariant config (SEAControllerGeneratedEntry.selected config) state)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    SEAUniformRows.Bounded (count p) (maximum p) state.observations :=
  rows_mono _ _ _ _ _ (SEAUniformRows.from_envelope config _ state invariant)
    (selected_bounds config room).1 (selected_bounds config room).2

theorem counts_bound (config : Configuration p) (state : State)
    (invariant : SEAControllerStateEnvelope.Invariant config (SEAControllerGeneratedEntry.selected config) state)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    state.observations.length ≤ count p ∧ state.cache.length ≤ count p ∧ state.crossChecks ≤ count p := by
  have count := (selected_bounds config room).1
  have cache := SEAControllerEnvelopeBounds.cache_and_check_counts config _ state invariant
  exact ⟨(rows_bound config state invariant room).length, cache.1.trans count, cache.2.trans count⟩

theorem cache_entry_bounds (config : Configuration p) (state : State)
    (invariant : SEAControllerStateEnvelope.Invariant config (SEAControllerGeneratedEntry.selected config) state)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647)
    (entry : Nat×Int) (member : entry ∈ state.cache) :
    entry.1.size ≤ (maximum p).size ∧ entry.2.natAbs.size ≤ (maximum p).size := by
  have raw := SEAControllerEnvelopeBounds.cache_entry_bits config _ state invariant entry member
  have bits := Nat.size_le_size (selected_bounds config room).2
  exact ⟨raw.1.trans bits, raw.2.trans bits⟩

theorem stored_widths (config : Configuration p) (state : State)
    (invariant : SEAControllerStateEnvelope.Invariant config (SEAControllerGeneratedEntry.selected config) state)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    SEARefinementResidueWork.cacheBits state.cache ≤ (maximum p).size ∧
      SEARefinementSlotWork.ellBits state.observations ≤ (maximum p).size ∧
      SEACrtOrderingWork.keyBits state.observations ≤ (maximum p).size := by
  have raw := SEAControllerEnvelopeWidths.stored_widths config _ state invariant
  have bits := Nat.size_le_size (selected_bounds config room).2
  exact ⟨raw.1.trans bits, raw.2.1.trans bits, raw.2.2.trans bits⟩

theorem retained_cells (config : Configuration p) (state : State)
    (invariant : SEAControllerStateEnvelope.Invariant config (SEAControllerGeneratedEntry.selected config) state)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    SEAControllerEnvelopeBounds.retainedCells state ≤ count p*(maximum p+3)+3 := by
  have raw := SEAControllerEnvelopeBounds.retained_cells config _ state invariant
  have bounds := selected_bounds config room
  have scaled := Nat.mul_le_mul bounds.1 (Nat.add_le_add_right bounds.2 3)
  omega

theorem product_bits (config : Configuration p) (state : State)
    (invariant : SEAControllerStateEnvelope.Invariant config (SEAControllerGeneratedEntry.selected config) state)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    (SEAControllerPrimePartition59.product state.observations).size ≤ crtWidth p :=
  SEAUniformRows.product_size _ _ _ (rows_bound config state invariant room)

theorem candidate_count_bits (config : Configuration p) (state : State)
    (invariant : SEAControllerStateEnvelope.Invariant config (SEAControllerGeneratedEntry.selected config) state)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    (SEAControllerCombinationLengths.candidateCount state.observations).size ≤ crtWidth p :=
  SEAUniformRows.candidate_count_size _ _ _ (rows_bound config state invariant room)

theorem singleton_parameters (config : Configuration p) (state : State)
    (invariant : SEAControllerStateEnvelope.Invariant config (SEAControllerGeneratedEntry.selected config) state)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647)
    (ready : SEAControllerExactCompletion.PrimeReady state.observations 1) :
    (SEAControllerSingletonState59.singleState state.observations).1.natAbs.size ≤ crtWidth p ∧
      (SEAControllerSingletonState59.singleState state.observations).2.size ≤ crtWidth p ∧
      SEAUniformRows.Bounded (count p) (maximum p) (SEAControllerSingletonState59.restrictions state.observations) :=
  SEAUniformRows.singleton_parameters config.csharp _ _ _ (rows_bound config state invariant room) ready

theorem pending_cells (config : Configuration p) (state : State) (verified : Bool)
    (invariant : SEAControllerStateEnvelope.Invariant config (SEAControllerGeneratedEntry.selected config) state)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    (SEAPendingIndexProgram.compute verified state.observations).rows.length+
      SEAControllerEnvelopeBounds.candidateCells (SEAPendingIndexProgram.compute verified state.observations).rows ≤
      count p*(maximum p+1) := by
  have raw := SEAControllerEnvelopeWidths.pending_cells config _ state verified invariant
  have bounds := selected_bounds config room
  exact raw.trans (Nat.mul_le_mul bounds.1 (Nat.add_le_add_right bounds.2 1))

theorem cache_read_bound (config : Configuration p) (state : State) (step : Auxiliary p)
    (invariant : SEAControllerStateEnvelope.Invariant config (SEAControllerGeneratedEntry.selected config) state)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    (SEAObservationCacheReadWork.run step.ell state.cache.length state.cache).work ≤
      SEAObservationCacheReadWork.budget (maximum p).size (count p) (count p) := by
  have key := Nat.size_le_size (CurveAuxiliarySharpGenerated.sea_bound config room step member)
  have raw := SEAObservationCacheReadWork.complete_cost step.ell state.cache.length state.cache (maximum p).size key
    (fun entry present => cache_entry_bounds config state invariant room entry present)
  have cacheCount := (counts_bound config state invariant room).2.1
  have indices := Nat.size_le_size cacheCount
  have priced : SEAObservationCacheReadWork.budget (maximum p).size state.cache.length state.cache.length ≤
      SEAObservationCacheReadWork.budget (maximum p).size (count p) (count p) := by
    unfold SEAObservationCacheReadWork.budget SEAObservationCacheReadWork.administration
    gcongr
  exact raw.trans priced

theorem original_root (config : Configuration p) : (SEAControllerCollectionEntry.root config).value=p.sqrt :=
  SEAControllerCollectionEntry.root_exact config

theorem completed_state_bounds (config : Configuration p) (limit : Nat)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    let state := (SEAControllerCompletionProgram.compute config limit (SEAControllerGeneratedEntry.selected config)).state
    SEAControllerEnvelopeBounds.retainedCells state ≤ count p*(maximum p+3)+3 ∧
      (SEAControllerPrimePartition59.product state.observations).size ≤ crtWidth p := by
  have ready := (SEAControllerGeneratedEntry.ready_wide config room).1
  have invariant := SEAControllerReachedEnvelope.completion_invariant config limit (SEAControllerGeneratedEntry.selected config) ready
  exact ⟨retained_cells config _ invariant room, product_bits config _ invariant room⟩

end Cryptopals.CurveGlobalStateInputBounds
