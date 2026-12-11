import Fault66ActualReachedTracePrefix
import Fault66LiftedGoodHostIndex
import Fault66IndexedSourceCoordinates
import Fault66DirectChoiceTree
import Fault66SelectedGoodCellActualPair
import Fault66SelectedGoodReached

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A good actual table/output pair at an actual reached prefix gives a
successful next child of that same indexed stage trace. -/
namespace Cryptopals.Fault66ActualGoodPairChild

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualSourceCoordinates
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66ActualReachedTracePrefix
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedRawTrace
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66LiftedGoodHostIndex
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ReachedCellGoodMass
open Cryptopals.Fault66SelectedGoodCellActualPair
open Cryptopals.Fault66SelectedGoodReached
open Cryptopals.FiniteDisjointCellMixture

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev Source := RawSource × World
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev PriorState (stage : Fin 123) (count : Nat) :=
  (PriorSlot stage count → RawTable) ×
    ((Point × Point) → Option Sample)

noncomputable local instance (stage : Fin 123) (count : Nat) :
    Fintype (PriorState stage count) := Fintype.ofFinite _

noncomputable def actualFrames
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World) :
    Fin 123 → List Nat → SourceFrame :=
  let completed := completedHistory templates
    (fun sourceSlot (_ : Unit) => raw sourceSlot)
    (fun _ => world) full ()
  let completedBound : ∀ previous,
      (completed previous).length ≤ attempts :=
    completed_history_bound templates
      (fun sourceSlot (_ : Unit) => raw sourceSlot)
      (fun _ => world) full ()
  globalFrames templates (sourceKeys raw) completed completedBound

attribute [local irreducible] actualFrames
  Cryptopals.Fault66CurvePriorStateMixture.liftedFreshGood

private def actualDraws (raw : RawSource) :
    Fin requests → Unit → RawTable :=
  fun sourceSlot _ => raw sourceSlot

private def actualWorlds (world : World) : Unit → World :=
  fun _ => world

noncomputable def actualTable (raw : RawSource)
    (stage : Fin 123) (history : List Nat) : RawTable :=
  slotTable (actualDraws raw) stage history ()

theorem actual_table_current (raw : RawSource)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts) :
    actualTable raw stage history =
      raw (currentSlot stage history.length within) := by
  simp only [actualTable, slotTable, within, dite_true, actualDraws]
  congr 1

theorem actual_stage_trace_eq_tables
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (stage : Fin 123) :
    hostTrace ((actualFrames templates full raw world) stage)
      (fun history => sampledKey (actualTable raw stage history))
      world attempts [] =
    indexedTrace (actualFrames templates full raw world)
      (actualDraws raw) (actualWorlds world) () stage := by
  change hostTrace ((actualFrames templates full raw world) stage)
      (fun history => sampledKey
        (slotTable (actualDraws raw) stage history ()))
      world attempts [] =
    hostTrace ((actualFrames templates full raw world) stage)
      (sampledKeys (actualDraws raw) () stage) world attempts []
  exact full_slot_trace_eq_sampled
    ((actualFrames templates full raw world) stage)
    (actualDraws raw) () stage world

theorem actual_good_pair_child
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (Event : List Nat → World → Prop)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (reached : actualReachedEvent templates full stage history raw world)
    (goodTable :
      (raw (currentSlot stage history.length within), world) ∈
        liftedFreshGood
          ((actualFrames templates full raw world) stage history)
          (Event history)) :
    ∃ choice : Fin (choices
        ((actualFrames templates full raw world) stage) history),
      keep ((actualFrames templates full raw world) stage) history
        choice.val = false ∧
        ∃ tail,
          indexedTrace (actualFrames templates full raw world)
            (actualDraws raw) (actualWorlds world) () stage =
              history ++ choice.val :: tail := by
  have reachedPrefix : ∃ tail,
      indexedTrace (actualFrames templates full raw world)
        (actualDraws raw) (actualWorlds world) () stage =
          history ++ tail := by
    unfold actualFrames actualDraws actualWorlds
    exact actual_reached_trace_prefix templates full stage history
      raw world reached
  have traceEq := actual_stage_trace_eq_tables templates full
    raw world stage
  have reachedHost : ∃ tail,
      hostTrace ((actualFrames templates full raw world) stage)
        (fun past => sampledKey (actualTable raw stage past))
        world attempts [] = history ++ tail := by
    rw [traceEq]
    exact reachedPrefix
  have tableGood :
      (actualTable raw stage history, world) ∈
        liftedFreshGood
          ((actualFrames templates full raw world) stage history)
          (Event history) := by
    rw [actual_table_current raw stage history within]
    exact goodTable
  obtain ⟨choice, stopped, tail, next⟩ :=
    counted_good_host_child
      ((actualFrames templates full raw world) stage)
      (actualTable raw stage) world Event history within
      reachedHost tableGood
  exact ⟨choice, stopped, tail, traceEq.symm.trans next⟩

theorem selected_good_cell_child
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length) (source : Source)
    (member : source ∈ selectedGoodCell templates full stage history
      within index) :
    ∃ choice : Fin (choices
        ((actualFrames templates full source.1 source.2) stage) history),
      keep ((actualFrames templates full source.1 source.2) stage) history
        choice.val = false ∧
        ∃ tail,
          indexedTrace (actualFrames templates full source.1 source.2)
            (actualDraws source.1) (actualWorlds source.2) () stage =
              history ++ choice.val :: tail := by
  obtain ⟨witness, _, goodPair⟩ :=
    selected_good_cell_actual_pair templates full templateKnown
      templateFull stage history within index source member
  have reached := selected_good_cell_reached templates full
    templateKnown templateFull stage history within index source member
  let completedWitness := completedHistory templates
    (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
    (fun _ => witness.2) full ()
  let old := (sourceReordered stage history.length within witness).1.1
  let inputs := priorQuerySet templates stage history.length
    completedWitness history old
  let Event : List Nat → World → Prop :=
    fun _ world => fiberEvent inputs witness.2 world
  have goodTable :
      (source.1 (currentSlot stage history.length within), source.2) ∈
        liftedFreshGood
          ((actualFrames templates full source.1 source.2) stage history)
          (Event history) := by
    unfold actualFrames Event
    exact goodPair
  exact actual_good_pair_child templates full source.1 source.2
    Event stage history within reached goodTable

theorem selected_good_union_child
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts) (source : Source)
    (member : source ∈ unionCells
      (selectedGoodCell templates full stage history within)) :
    ∃ choice : Fin (choices
        ((actualFrames templates full source.1 source.2) stage) history),
      keep ((actualFrames templates full source.1 source.2) stage) history
        choice.val = false ∧
        ∃ tail,
          indexedTrace (actualFrames templates full source.1 source.2)
            (actualDraws source.1) (actualWorlds source.2) () stage =
              history ++ choice.val :: tail := by
  obtain ⟨index, inCell⟩ :=
    (mem_union_cells _ source).mp member
  exact selected_good_cell_child templates full templateKnown
    templateFull stage history within index source inCell

end Cryptopals.Fault66ActualGoodPairChild
