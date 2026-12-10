import Fault66CurveCountedSourceLaw
import FiniteConditionalUniformLaw

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The curve's reached-history counted-event equality follows from a
uniform law for the *whole next accepted table and prior-consistent ideal
output function*, conditional on the actually reached prefix. This is a
source-model theorem, not a claim that fixed SHA or an OS generator has the
stated conditional law. -/
namespace Cryptopals.Fault66CurveConditionalSourceLaw

open MeasureTheory ProbabilityTheory
open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.Fault66CurveFreshFunctionLaw
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66FullWorldFiberLift
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66FinitePriorPartition
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66MeasuredPrefixBridge
open Cryptopals.Fault66StateDependentSourceResult
open Cryptopals.Fault66StateRestrictedPrefix
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectStageEvent
open Cryptopals.Fault66CurveCountedSourceLaw
open Cryptopals.FiniteConditionalUniformLaw

private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

noncomputable local instance : Fintype Point := Fintype.ofFinite _

/-- In the explicit finite ideal product, fixing one prior state and requiring
    the next table to be accepted leaves the complete next table/output pair
    uniform on its prior-consistent fiber. This supplies the distributional
    equality, not merely the good-event cardinal bound. Identifying an actual
    reached host history with this fiber remains a separate obligation. -/
theorem curve_fixed_prior_uniform_next
    {Past : Type*} [Fintype Past]
    [MeasurableSpace (Past × (RawTable × World))]
    [MeasurableSingletonClass (Past × (RawTable × World))]
    [MeasurableSpace (RawTable × World)]
    [MeasurableSingletonClass (RawTable × World)]
    (past : Past) (Event : World → Prop) :
    let base : Finset (RawTable × World) :=
      successfulTables.product (eventWorlds Event)
    let fiber : Finset (Past × (RawTable × World)) :=
      ({past} : Finset Past).product base
    ((uniformOn (Set.univ : Set (Past × (RawTable × World))))[|
      (fiber : Set (Past × (RawTable × World)))]).map Prod.snd =
        uniformOn (base : Set (RawTable × World)) := by
  intro base fiber
  exact fixed_prior_uniform_next past base

noncomputable def curve_source_law_of_conditional_uniform
    {Ω : Type*} [MeasurableSpace Ω]
    [MeasurableSpace (RawTable × World)]
    [MeasurableSingletonClass (RawTable × World)]
    (P : Measure Ω) [IsProbabilityMeasure P] [IsFiniteMeasure P]
    (live : Set Ω)
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (trace : Ω → Fin 123 → List Nat)
    (tables : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → Ω → RawTable)
    (worlds : Ω → World)
    (Event : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → World → Prop)
    (determined : ∀ stage state history,
      ∀ first second : World,
        (∀ input ∈ (frames stage state history).prior,
          first input = second input) →
        (Event stage state history first ↔
          Event stage state history second))
    (eventNonempty : ∀ stage state history,
      Nonempty (EventFunctions (Event stage state history)))
    (goodToChild : ∀ stage state history,
      history.length <
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage →
      curveCountedEvent live observed frames trace tables worlds Event
        stage state history ⊆
        (live ∩ stateEvent stage (observed stage) state) ∩
          goodPrefix (fun run => trace run stage) history
            (fun choice : Fin (choices (frames stage state) history) =>
              keep (frames stage state) history choice.val))
    (prefixMeasurable : ∀ stage state history,
      MeasurableSet (statePrefix
        (live ∩ stateEvent stage (observed stage) state)
        (fun run => trace run stage) history))
    (sampleMeasurable : ∀ stage state history,
      Measurable (fun run : Ω =>
        (tables stage state history run, worlds run)))
    (uniformNext : ∀ stage state history,
      P.real (statePrefix
        (live ∩ stateEvent stage (observed stage) state)
        (fun run => trace run stage) history) ≠ 0 →
      (P[|statePrefix
        (live ∩ stateEvent stage (observed stage) state)
        (fun run => trace run stage) history]).map
          (fun run : Ω => (tables stage state history run, worlds run)) =
        uniformOn ((successfulTables.product
          (eventWorlds (Event stage state history))) :
            Set (RawTable × World))) :
    CountedSourceLaw P live observed frames trace := by
  classical
  apply curveCountedSourceLaw P live observed frames trace tables worlds
    Event determined eventNonempty goodToChild
  intro stage state history
  by_cases prefixZero : P.real (statePrefix
      (live ∩ stateEvent stage (observed stage) state)
      (fun run => trace run stage) history) = 0
  · have countedSubset :
        curveCountedEvent live observed frames trace tables worlds Event
          stage state history ⊆
          statePrefix
            (live ∩ stateEvent stage (observed stage) state)
            (fun run => trace run stage) history := by
      exact Set.inter_subset_left
    have countedZero :
        P.real (curveCountedEvent live observed frames trace tables worlds
          Event stage state history) = 0 := by
      have prefixFinite :
          P (statePrefix
            (live ∩ stateEvent stage (observed stage) state)
            (fun run => trace run stage) history) ≠ ⊤ :=
        measure_ne_top P _
      apply le_antisymm
      · simpa only [prefixZero] using
          measureReal_mono countedSubset prefixFinite
      · exact measureReal_nonneg
    rw [countedZero, prefixZero]
    exact (zero_mul _).symm
  let base : Finset (RawTable × World) :=
    successfulTables.product (eventWorlds (Event stage state history))
  let good : Finset (RawTable × World) :=
    liftedFreshGood (frames stage state history)
      (Event stage state history)
  have included : good ⊆ base :=
    lifted_fresh_good_subset (frames stage state history)
      (Event stage state history)
  have mass := conditional_uniform_count P
    (statePrefix (live ∩ stateEvent stage (observed stage) state)
      (fun run => trace run stage) history)
    (prefixMeasurable stage state history)
    (fun run : Ω => (tables stage state history run, worlds run))
    (sampleMeasurable stage state history)
    base good included (uniformNext stage state history prefixZero)
  have baseCard : base.card =
      successfulTables.card *
        (eventWorlds (Event stage state history)).card := by
    exact Finset.card_product _ _
  change P.real
      (statePrefix (live ∩ stateEvent stage (observed stage) state)
        (fun run => trace run stage) history ∩
        {run | (tables stage state history run, worlds run) ∈ good}) =
    P.real (statePrefix
      (live ∩ stateEvent stage (observed stage) state)
      (fun run => trace run stage) history) *
      ((good.card : ℝ) /
        (successfulTables.card *
          (eventWorlds (Event stage state history)).card : Nat))
  rw [← baseCard]
  exact mass

/-- A full conditional result over a reached-history uniform ideal source.
    The uniform-next-source law and host failure coverage are explicit
    premises; this theorem does not establish them for fixed SHA/OS bytes. -/
theorem curve_failure_of_conditional_uniform
    {Ω : Type*} [MeasurableSpace Ω]
    [MeasurableSpace (RawTable × World)]
    [MeasurableSingletonClass (RawTable × World)]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    [∀ stage : Fin 123, MeasurableSpace (PriorTraceState stage)]
    [∀ stage : Fin 123, MeasurableSingletonClass (PriorTraceState stage)]
    (P : Measure Ω) [IsProbabilityMeasure P] [IsFiniteMeasure P]
    (live : Set Ω) (liveMeasurable : MeasurableSet live)
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (observable : ∀ stage, Measurable (observed stage))
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (trace : Ω → Fin 123 → List Nat)
    (tables : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → Ω → RawTable)
    (worlds : Ω → World)
    (Event : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → World → Prop)
    (determined : ∀ stage state history,
      ∀ first second : World,
        (∀ input ∈ (frames stage state history).prior,
          first input = second input) →
        (Event stage state history first ↔
          Event stage state history second))
    (eventNonempty : ∀ stage state history,
      Nonempty (EventFunctions (Event stage state history)))
    (goodToChild : ∀ stage state history,
      history.length <
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage →
      curveCountedEvent live observed frames trace tables worlds Event
        stage state history ⊆
        (live ∩ stateEvent stage (observed stage) state) ∩
          goodPrefix (fun run => trace run stage) history
            (fun choice : Fin (choices (frames stage state) history) =>
              keep (frames stage state) history choice.val))
    (prefixMeasurable : ∀ stage state history,
      MeasurableSet (statePrefix
        (live ∩ stateEvent stage (observed stage) state)
        (fun run => trace run stage) history))
    (sampleMeasurable : ∀ stage state history,
      Measurable (fun run : Ω =>
        (tables stage state history run, worlds run)))
    (uniformNext : ∀ stage state history,
      P.real (statePrefix
        (live ∩ stateEvent stage (observed stage) state)
        (fun run => trace run stage) history) ≠ 0 →
      (P[|statePrefix
        (live ∩ stateEvent stage (observed stage) state)
        (fun run => trace run stage) history]).map
          (fun run : Ω => (tables stage state history run, worlds run)) =
        uniformOn ((successfulTables.product
          (eventWorlds (Event stage state history))) :
            Set (RawTable × World)))
    (measurableChildren : ∀ stage state history,
      ∀ choice : Fin (choices (frames stage state) history),
        MeasurableSet (prefixEvent (fun run => trace run stage)
          (history ++ [choice.val])))
    (draws : Fin requests → Ω → RawTable)
    (drawLaw : ∀ index, HasLaw (draws index)
      (uniformOn (Set.univ : Set RawTable)) P)
    (wrongOrMissing : Set Ω)
    (coverage : wrongOrMissing ⊆
      (⋃ stage : Fin 123,
        ⋃ state : PriorTraceState stage,
          stageFailure (frames stage state)
            (statePrefix (live ∩ stateEvent stage (observed stage) state)
              (fun run => trace run stage))) ∪
        samplerExhaustion draws) :
    P.real wrongOrMissing ≤ (1 : ℝ) / 2 ^ 128 := by
  let source := curve_source_law_of_conditional_uniform P live observed
    frames trace tables worlds Event determined eventNonempty goodToChild
    prefixMeasurable sampleMeasurable uniformNext
  exact state_dependent_failure_of_counted_source P observed observable
    live liveMeasurable frames trace measurableChildren source draws drawLaw
    wrongOrMissing coverage

end Cryptopals.Fault66CurveConditionalSourceLaw
