import Fault66IndexedNativeVisitSchedule
import Fault66SequentialRawCoupling

set_option autoImplicit false
set_option Elab.async false

/-! Extract precisely the reserved raw tables visited by the source-shaped
indexed 125-bit loop, then supply those tables from one sequential stream of
their consumed prefixes. Unvisited reserved slots contribute no raw words. -/
namespace Cryptopals.Fault66IndexedNativeStreamCoupling

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66SamplerExhaustionBudget
open Cryptopals.Fault66SequentialRawCoupling
open Cryptopals.Fault66IndexedNativeVisitSchedule
open Cryptopals.FirstAcceptedStreamCoupling

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

def visitTable {Ω : Type*} (draws : Fin requests → Ω → RawTable)
    (run : Ω) (index : Nat) : RawTable :=
  if inRange : index < requests then draws ⟨index, inRange⟩ run
  else fun _ => 0

theorem visit_table_at_slot {Ω : Type*}
    (draws : Fin requests → Ω → RawTable) (run : Ω)
    (stage : Fin 123)
    (trial : Fin Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage) :
    visitTable draws run (slot stage trial).val =
      draws (slot stage trial) run := by
  simp [visitTable, (slot stage trial).isLt]

noncomputable def indexedVisitedTables {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) : List RawTable :=
  (indexedNativeVisits frames draws worlds fullBits run).map
    (visitTable draws run)

theorem visited_table_has_accepted_raw {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (notExhausted : run ∉ samplerExhaustion draws)
    (table : RawTable)
    (visited : table ∈ indexedVisitedTables frames draws worlds
      fullBits run) :
    ∃ raw : Raw, chosenRaw table = some raw := by
  obtain ⟨index, indexVisited, tableEq⟩ :=
    List.mem_map.mp visited
  obtain ⟨stage, trial, indexEq⟩ :=
    indexed_native_visit_is_reserved_slot frames draws worlds
      fullBits run index indexVisited
  subst index
  subst table
  rw [visit_table_at_slot]
  exact reached_table_has_raw draws run notExhausted stage trial

private theorem choose_accepted_outputs (tables : List RawTable)
    (allGood : ∀ table ∈ tables,
      ∃ raw : Raw, chosenRaw table = some raw) :
    ∃ outputs : List Raw,
      List.Forall₂ (fun table raw => chosenRaw table = some raw)
        tables outputs := by
  induction tables with
  | nil => exact ⟨[], .nil⟩
  | cons table rest ih =>
      obtain ⟨raw, chosen⟩ := allGood table (by simp)
      obtain ⟨outputs, found⟩ := ih (by
        intro next member
        exact allGood next (by simp [member]))
      exact ⟨raw :: outputs, .cons chosen found⟩

theorem indexed_visited_tables_on_sequential_stream {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (notExhausted : run ∉ samplerExhaustion draws)
    (suffix : List Raw) :
    ∃ (outputs : List Raw) (usedSegments : List (List Raw)),
      List.Forall₂ (fun table raw => chosenRaw table = some raw)
        (indexedVisitedTables frames draws worlds fullBits run)
        outputs ∧
      usedSegments.length =
        (indexedVisitedTables frames draws worlds fullBits run).length ∧
      List.Forall₂
        (fun table used =>
          ∃ unread, table = used ++ unread ∧ used.length ≤ 256)
        ((indexedVisitedTables frames draws worlds fullBits run).map
          List.ofFn) usedSegments ∧
      consumeMany good 256
        (indexedVisitedTables frames draws worlds fullBits run).length
        (usedSegments.flatten ++ suffix) =
          some (outputs, suffix, (usedSegments.map List.length).sum) ∧
      (indexedVisitedTables frames draws worlds fullBits run).map
        (fun table => (sampledKey table).val + 1) =
          outputs.map (fun raw => raw.val + 1) := by
  let tables := indexedVisitedTables frames draws worlds fullBits run
  have allGood : ∀ table ∈ tables,
      ∃ raw : Raw, chosenRaw table = some raw := by
    intro table visited
    exact visited_table_has_accepted_raw frames draws worlds
      fullBits run notExhausted table visited
  obtain ⟨outputs, found⟩ := choose_accepted_outputs tables allGood
  obtain ⟨used, length, split, runEq, scalars⟩ :=
    successful_slots_on_sequential_stream found suffix
  exact ⟨outputs, used, found, length, split, runEq, scalars⟩

theorem indexed_visited_table_count_eq_native {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (base publicPoint : Point) :
    (indexedVisitedTables frames draws worlds fullBits run).length =
      (Cryptopals.Fault66NativeLoopSchedule.nativeScalarResult
        (Cryptopals.Fault66IndexedLazyPoints.indexedLazyPoints
          frames draws worlds fullBits run)
        (Cryptopals.Fault66ConcreteObservationLaw.stageTarget
          (fun sample =>
            Cryptopals.Fault66DirectConstructedTrace.faultOf (worlds sample))
          (fun index => fullBits.take index) run)
        (Cryptopals.Fault66ConcreteObservationLaw.stageObserve
          (fun sample =>
            Cryptopals.Fault66DirectConstructedTrace.faultOf (worlds sample))
          fullBits run) base publicPoint).2.1 := by
  simpa only [indexedVisitedTables, List.length_map] using
    indexed_native_visits_equal_candidate_counter frames draws worlds
      fullBits run base publicPoint

private theorem used_segment_sum_bound
    {tables : List (List Raw)} {segments : List (List Raw)}
    (split : List.Forall₂
      (fun table used =>
        ∃ unread, table = used ++ unread ∧ used.length ≤ 256)
      tables segments) :
    (segments.map List.length).sum ≤ 256 * segments.length := by
  induction split with
  | nil => simp
  | @cons table used tables usedTail pair rest ih =>
      obtain ⟨unread, equal, length⟩ := pair
      simp only [List.map_cons, List.sum_cons, List.length_cons]
      omega

theorem indexed_sequential_raw_draw_budget {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (notExhausted : run ∉ samplerExhaustion draws)
    (suffix : List Raw) :
    ∃ (outputs : List Raw) (usedSegments : List (List Raw)),
      consumeMany good 256
        (indexedVisitedTables frames draws worlds fullBits run).length
        (usedSegments.flatten ++ suffix) =
          some (outputs, suffix, (usedSegments.map List.length).sum) ∧
      (usedSegments.map List.length).sum ≤
        256 * 123 *
          Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage := by
  obtain ⟨outputs, used, found, length, split, runEq, scalars⟩ :=
    indexed_visited_tables_on_sequential_stream frames draws worlds
      fullBits run notExhausted suffix
  have usedBound := used_segment_sum_bound split
  have candidateBound : used.length ≤ 123 *
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage := by
    rw [length]
    simpa only [indexedVisitedTables, List.length_map] using
      indexed_native_visits_count frames draws worlds fullBits run
  refine ⟨outputs, used, runEq, ?_⟩
  have scaled := Nat.mul_le_mul_left 256 candidateBound
  simpa only [Nat.mul_assoc] using usedBound.trans scaled

end Cryptopals.Fault66IndexedNativeStreamCoupling
