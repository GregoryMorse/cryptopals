import CurveGlobalControllerInputPrices

set_option autoImplicit false
set_option Elab.async false

/-! Original-input widths and guarded temporary matching storage. Bounds
on constructed lists use the source's accepted precheck, never an assumed
small candidate product. All preparation work, including rejection, is paid.
These are mathematical cells/bit costs, not native allocator guarantees. -/
namespace Cryptopals.CurveGlobalTransientInputBounds

open SEAObservationStepContext SchoofPrimeResidue SEAObservationCollectionProgram
open CurveGlobalStateInputBounds

variable {p : Nat} [Fact (Nat.Prime p)]
variable (config : Configuration p) (state : State)
variable (invariant : SEAControllerStateEnvelope.Invariant config (SEAControllerGeneratedEntry.selected config) state)
variable (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647)

include config invariant room

theorem ordinary_widths (entry : SEAObservationOrdinaryWork.Witness) (found : state.ordinary=some entry) :
    entry.1.size ≤ (maximum p).size ∧ entry.2.natAbs.size ≤ (maximum p).size := by
  have raw := SEAControllerEnvelopeBounds.ordinary_entry_bits config _ state invariant entry found
  have bits := Nat.size_le_size (selected_bounds config room).2
  exact ⟨raw.1.trans bits, raw.2.trans bits⟩

theorem pending_row_bits (verified : Bool) (row : SEAControllerFallback.Observation)
    (member : row ∈ (SEAPendingIndexProgram.compute verified state.observations).rows) :
    row.ell.natAbs.size ≤ (count p).size ∧ row.candidates.length ≤ maximum p ∧
      ∀ value ∈ row.candidates, value.natAbs.size ≤ (maximum p).size := by
  have raw := SEAControllerEnvelopeWidths.pending_row_bounds config _ state verified invariant row member
  have bounds := selected_bounds config room
  exact ⟨raw.1.trans (Nat.size_le_size bounds.1), raw.2.1.trans bounds.2,
    fun value present => (raw.2.2 value present).trans (Nat.size_le_size bounds.2)⟩

theorem pending_operand_bits :
    SEAPendingIndexWork.bits state.observations ≤ (count p).size+2+(maximum p).size := by
  have raw := SEAControllerEnvelopeWidths.pending_width config _ state invariant
  have bounds := selected_bounds config room
  have lengthBits := Nat.size_le_size bounds.1
  have modulusBits := Nat.size_le_size bounds.2
  omega

theorem residue_operand_bits (step : Auxiliary p) (member : step ∈ SEAControllerGeneratedEntry.selected config) :
    SEARefinementResidueWork.width step state.cache ≤ 2*(maximum p).size+(count p).size+2 := by
  have raw := SEAControllerEnvelopeWidths.residue_width config _ state step invariant member
  have bounds := selected_bounds config room
  have lengthBits := Nat.size_le_size bounds.1
  have modulusBits := Nat.size_le_size bounds.2
  omega

theorem group_bounds :
    SEAUniformRows.Bounded (count p) (maximum p) (SEACrtPreparationProgram.groups state.observations).left ∧
      SEAUniformRows.Bounded (count p) (maximum p) (SEACrtPreparationProgram.groups state.observations).right :=
  SEAUniformRows.groups_bounded _ _ _ (rows_bound config state invariant room)

theorem group_modulus_bits :
    (SEAControllerPrimePartition59.product (SEACrtPreparationProgram.groups state.observations).left).size ≤ crtWidth p ∧
      (SEAControllerPrimePartition59.product (SEACrtPreparationProgram.groups state.observations).right).size ≤ crtWidth p :=
  ⟨SEAUniformRows.product_size _ _ _ (group_bounds config state invariant room).1,
    SEAUniformRows.product_size _ _ _ (group_bounds config state invariant room).2⟩

theorem guarded_preparation_cost (limit : Nat) (ready : SEAControllerExactCompletion.PrimeReady state.observations 1) :
    let singles := SEAControllerSingletonState59.singleState state.observations
    let rows := SEAControllerSingletonState59.restrictions state.observations
    (SEACrtPreparationProgram.compute config.csharp singles.1 singles.2 rows limit).work ≤
      SEAUniformCrtPreparation.price (count p) (maximum p) (crtWidth p) (crtWidth p) limit := by
  have widths := singleton_parameters config state invariant room ready
  have remaining := SEAResolveCrtDomain.remaining_ready state.observations ready
  exact SEAUniformCrtPreparation.complete_cost config.csharp _ _ _ _ limit _ _ _ widths.2.2 widths.1 widths.2.1 remaining
    (fun item member => (SEAControllerEnvelopeBounds.candidate_length config _ state invariant item (List.mem_filter.mp member).1).1)

theorem accepted_signed_lists (trace : Int) (base limit : Nat)
    (ready : SEAControllerExactCompletion.PrimeReady state.observations base) (prepared : SEACrtPreparationProgram.State)
    (returned : (SEACrtPreparationProgram.compute config.csharp trace base state.observations limit).result=some prepared) :
    prepared.lefts.length+prepared.rights.length ≤ limit ∧
      prepared.leftMod.size ≤ crtWidth p ∧ prepared.rightMod.size ≤ crtWidth p ∧
      (∀ value ∈ prepared.lefts, value.natAbs.size ≤ crtWidth p) ∧
      (∀ value ∈ prepared.rights, value.natAbs.size ≤ crtWidth p) := by
  obtain ⟨leftMod, rightMod, leftValues, rightValues⟩ :=
    SEACrtMatchingWidths.returned_widths config.csharp trace base state.observations limit ready prepared returned
  have moduli := group_modulus_bits config state invariant room
  have left : prepared.leftMod.size ≤ crtWidth p := by rw [leftMod]; exact moduli.1
  have right : prepared.rightMod.size ≤ crtWidth p := by rw [rightMod]; exact moduli.2
  exact ⟨SEACrtPreparationProgram.accepted_lengths config.csharp trace base state.observations limit ready prepared returned,
    left, right, fun value member => (leftValues value member).trans left,
    fun value member => (rightValues value member).trans right⟩

theorem singleton_matching_cost (limit : Nat) (ready : SEAControllerExactCompletion.PrimeReady state.observations 1)
    (a b : Int) (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (point : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point) :
    let singles := SEAControllerSingletonState59.singleState state.observations
    let rows := SEAControllerSingletonState59.restrictions state.observations
    (SEAMatchingPreparationWork.compute config.csharp p a b point singles.1 singles.2 rows limit).work ≤
      SEAUniformMatchingPreparation.price p (count p) (maximum p) (crtWidth p) (crtWidth p) limit := by
  have widths := singleton_parameters config state invariant room ready
  have remaining := SEAResolveCrtDomain.remaining_ready state.observations ready
  exact SEAUniformMatchingPreparation.complete_cost config.csharp p a b aCanonical bCanonical point _ _ limit _ _ _ _
    _ widths.2.2 widths.1 widths.2.1 remaining
    (fun item member => (SEAControllerEnvelopeBounds.candidate_length config _ state invariant item (List.mem_filter.mp member).1).1)

end Cryptopals.CurveGlobalTransientInputBounds
