import Fault66IndexedKeyStability

set_option autoImplicit false
set_option Elab.async false

/-! Compatible table replacement preserves the indexed model's complete
adaptive visit schedule. Compatibility is selected-raw equality at each
originally visited slot; it is not asserted for an arbitrary new stream. -/
namespace Cryptopals.Fault66IndexedCompatibleAssignment

open Cryptopals.FiniteVisitAssignment
open Cryptopals.FiniteVisitObservation
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IndexedNativeVisitSchedule
open Cryptopals.Fault66IndexedKeyStability

private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample

def originalTableAt {Ω : Type*}
    (draws : Fin requests → Ω → RawTable) (sample : Ω)
    (index : Nat) : RawTable :=
  if inRange : index < requests then draws ⟨index, inRange⟩ sample
  else fun _ => 0

def assignedDraws {Ω : Type*}
    (draws : Fin requests → Ω → RawTable) (sample : Ω)
    (visits : List Nat) (tables : List RawTable) :
    Fin requests → Ω → RawTable :=
  fun slot _ => assignFin (originalTableAt draws sample)
    visits tables slot

theorem assigned_slot_key_eq {Ω : Type*}
    (draws : Fin requests → Ω → RawTable) (sample : Ω)
    (visits : List Nat) (tables : List RawTable)
    (compatible : List.Forall₂
      (fun index table => sampledKey table =
        sampledKey (originalTableAt draws sample index))
      visits tables) (slot : Fin requests) :
    sampledKey (assignedDraws draws sample visits tables slot sample) =
      sampledKey (draws slot sample) := by
  have observed := assigned_observation_eq
    (originalTableAt draws sample) sampledKey compatible slot.val
  simpa [assignedDraws, assignFin, originalTableAt, slot.isLt]
    using observed

theorem compatible_assignment_preserves_indexed_visits
    {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (sample : Ω) (visits : List Nat) (tables : List RawTable)
    (compatible : List.Forall₂
      (fun index table => sampledKey table =
        sampledKey (originalTableAt draws sample index))
      visits tables) :
    indexedNativeVisits frames
      (assignedDraws draws sample visits tables) worlds fullBits sample =
        indexedNativeVisits frames draws worlds fullBits sample := by
  exact indexed_visits_eq_of_slot_keys_eq frames
    (assignedDraws draws sample visits tables) draws worlds
    fullBits sample (assigned_slot_key_eq draws sample visits
      tables compatible)

theorem compatible_of_common_raw_outputs
    (fallback : Nat → RawTable)
    {visits : List Nat} {tables : List RawTable}
    {outputs : List Raw}
    (original : List.Forall₂
      (fun index raw => chosenRaw (fallback index) = some raw)
      visits outputs)
    (replacement : List.Forall₂
      (fun table raw => chosenRaw table = some raw)
      tables outputs) :
    List.Forall₂ (fun index table =>
      sampledKey table = sampledKey (fallback index))
      visits tables := by
  induction original generalizing tables with
  | nil =>
      cases replacement
      exact .nil
  | @cons index raw visits outputs selected tail ih =>
      cases replacement with
      | cons replaced rest =>
          refine .cons ?_ (ih rest)
          apply Fin.ext
          exact (sampled_key_matches_first_good _ raw replaced).trans
            (sampled_key_matches_first_good _ raw selected).symm

theorem common_raw_outputs_preserve_indexed_visits
    {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (sample : Ω) (tables : List RawTable)
    (outputs : List Raw)
    (original : List.Forall₂
      (fun index raw => chosenRaw
        (originalTableAt draws sample index) = some raw)
      (indexedNativeVisits frames draws worlds fullBits sample)
      outputs)
    (replacement : List.Forall₂
      (fun table raw => chosenRaw table = some raw)
      tables outputs) :
    indexedNativeVisits frames
      (assignedDraws draws sample
        (indexedNativeVisits frames draws worlds fullBits sample)
        tables) worlds fullBits sample =
          indexedNativeVisits frames draws worlds fullBits sample := by
  exact compatible_assignment_preserves_indexed_visits
    frames draws worlds fullBits sample
    (indexedNativeVisits frames draws worlds fullBits sample)
    tables (compatible_of_common_raw_outputs
      (originalTableAt draws sample) original replacement)

end Cryptopals.Fault66IndexedCompatibleAssignment
