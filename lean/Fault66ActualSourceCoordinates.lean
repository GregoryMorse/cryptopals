import Fault66IndexedSourceCoordinates
import Fault66ActualPriorIndexFiberIff
import FiniteFreeTailGoodMass

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Reorder the actual finite indexed source into old raw tables, an
unconstrained raw tail, the next raw table, and the one shared output
function. The coordinate split is an equivalence, so finite uniform
counting can be transported without a new source-law assumption. -/
namespace Cryptopals.Fault66ActualSourceCoordinates

open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.Fault66IndexedPriorSourceFiber
open Cryptopals.Fault66ActualPriorIndexFiberIff
open Cryptopals.Fault66ActualPriorCellPartition
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.FiniteFreeTailGoodMass

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev Source := RawSource × World
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev PriorRaw (stage : Fin 123) (count : Nat) :=
  Cryptopals.Fault66IndexedPriorQuerySet.PriorSlot stage count → RawTable
private abbrev Tail (stage : Fin 123) (count : Nat)
    (within : count < attempts) :=
  LaterSlot stage count within → RawTable
private abbrev PriorState (stage : Fin 123) (count : Nat) :=
  PriorRaw stage count × ((Point × Point) → Option Sample)

noncomputable local instance : Fintype Point := Fintype.ofFinite _
noncomputable local instance : Fintype RawTable := Fintype.ofFinite _
noncomputable instance laterSlotFintype (stage : Fin 123) (count : Nat)
    (within : count < attempts) :
    Fintype (LaterSlot stage count within) := by
  let embed : LaterSlot stage count within → Fin requests :=
    fun slot => slot.val.val
  letI : Finite (LaterSlot stage count within) :=
    Finite.of_injective embed (by
      intro first second equal
      apply Subtype.ext
      apply Subtype.ext
      exact equal)
  exact Fintype.ofFinite _

noncomputable instance tailFintype (stage : Fin 123) (count : Nat)
    (within : count < attempts) :
    Fintype (Tail stage count within) := by
  classical
  dsimp [Tail]
  infer_instance

noncomputable def reachedWorldFiber
    (inputs : Finset (Point × Point)) (known : World) :
    Finset World := by
  classical
  exact Finset.univ.filter (fun world =>
    ∀ input ∈ inputs, world input = known input)

theorem mem_reached_world_fiber
    (inputs : Finset (Point × Point)) (known world : World) :
    world ∈ reachedWorldFiber inputs known ↔
      ∀ input ∈ inputs, world input = known input := by
  classical
  simp [reachedWorldFiber]

def reorderCoords {A B C D : Type*} :
    ((A × D) × (B × C)) ≃ ((A × C) × (B × D)) where
  toFun value := ((value.1.1, value.2.2), (value.2.1, value.1.2))
  invFun value := ((value.1.1, value.2.2), (value.2.1, value.1.2))
  left_inv := by
    rintro ⟨⟨a, d⟩, ⟨b, c⟩⟩
    rfl
  right_inv := by
    rintro ⟨⟨a, c⟩, ⟨b, d⟩⟩
    rfl

def sourceReordered (stage : Fin 123) (count : Nat)
    (within : count < attempts) :
    Source ≃ ((PriorRaw stage count × Tail stage count within) ×
      (RawTable × World)) :=
  (sourceCoordinates stage count within).trans reorderCoords

theorem source_reordered_prior
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (source : Source) :
    (sourceReordered stage count within source).1.1 =
      Cryptopals.Fault66IndexedPriorQuerySet.priorRawView
        stage count source.1 := by
  rfl

theorem source_reordered_next
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (source : Source) :
    (sourceReordered stage count within source).2.1 =
      source.1 (currentSlot stage count within) := by
  rfl

theorem source_reordered_world
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (source : Source) :
    (sourceReordered stage count within source).2.2 = source.2 := by
  rfl

theorem reached_cell_iff_reordered_old_coordinates
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length)
    (witness source : Source)
    (witnessIndex : actualPriorIndex templates full stage history
      witness.1 witness.2 = index)
    (reached : reachedPriorEvent templates full stage history index) :
    let completed := completedHistory templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
    source ∈ priorCell templates full stage history index ↔
      (sourceReordered stage history.length within source).1.1 =
        (sourceReordered stage history.length within witness).1.1 ∧
      (∀ input ∈ priorQuerySet templates stage history.length
        completed history
        (sourceReordered stage history.length within witness).1.1,
        (sourceReordered stage history.length within source).2.2 input =
          (sourceReordered stage history.length within witness).2.2 input) := by
  intro completed
  rw [prior_cell_eq_fixed_reached_fiber templates full
    templateKnown templateFull stage history (Nat.le_of_lt within)
    index witness witnessIndex reached]
  simp only [source_reordered_prior, source_reordered_world]
  exact and_congr Eq.comm (forall_congr' fun _ => imp_congr_right fun _ => Eq.comm)

theorem reached_admitted_cell_eq_free_tail_product
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length)
    (witness : Source)
    (witnessIndex : actualPriorIndex templates full stage history
      witness.1 witness.2 = index)
    (reached : reachedPriorEvent templates full stage history index)
    (admitted : Finset RawTable) :
    let completed := completedHistory templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
    let old := (sourceReordered stage history.length within witness).1.1
    let worlds := reachedWorldFiber
      (priorQuerySet templates stage history.length completed history old)
      witness.2
    {source : Source |
      source ∈ priorCell templates full stage history index ∧
        source.1 (currentSlot stage history.length within) ∈ admitted} =
      (sourceReordered stage history.length within) ⁻¹'
        (↑(admittedCell (Tail := Tail stage history.length within)
          old admitted worlds) :
          Set ((PriorRaw stage history.length ×
            Tail stage history.length within) × (RawTable × World))) := by
  classical
  intro completed old worlds
  ext source
  change (source ∈ priorCell templates full stage history index ∧
    source.1 (currentSlot stage history.length within) ∈ admitted) ↔
    sourceReordered stage history.length within source ∈
      admittedCell (Tail := Tail stage history.length within)
        old admitted worlds
  have cell := reached_cell_iff_reordered_old_coordinates
    templates full templateKnown templateFull stage history within
    index witness source witnessIndex reached
  dsimp only at cell
  rw [cell]
  change (((sourceReordered stage history.length within source).1.1 = old ∧
      ∀ input ∈ priorQuerySet templates stage history.length
        completed history old,
        (sourceReordered stage history.length within source).2.2 input =
          witness.2 input) ∧
      source.1 (currentSlot stage history.length within) ∈ admitted) ↔
    sourceReordered stage history.length within source ∈
      (({old} : Finset (PriorRaw stage history.length)).product
        (Finset.univ : Finset (Tail stage history.length within))).product
        (admitted.product worlds)
  constructor
  · rintro ⟨⟨sameOld, sameWorld⟩, inTable⟩
    apply Finset.mem_product.mpr
    constructor
    · exact Finset.mem_product.mpr
        ⟨Finset.mem_singleton.mpr sameOld, Finset.mem_univ _⟩
    · apply Finset.mem_product.mpr
      refine ⟨?_, ?_⟩
      · simpa only [source_reordered_next] using inTable
      · exact (mem_reached_world_fiber _ _ _).mpr sameWorld
  · intro inProduct
    obtain ⟨inOldTail, inTableWorld⟩ := Finset.mem_product.mp inProduct
    obtain ⟨inOld, _⟩ := Finset.mem_product.mp inOldTail
    obtain ⟨inTable, inWorld⟩ := Finset.mem_product.mp inTableWorld
    refine ⟨⟨Finset.mem_singleton.mp inOld, ?_⟩, ?_⟩
    · exact (mem_reached_world_fiber _ _ _).mp inWorld
    · simpa only [source_reordered_next] using inTable

end Cryptopals.Fault66ActualSourceCoordinates
