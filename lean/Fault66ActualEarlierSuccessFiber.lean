import Fault66ActualEarlierCompletedFiber
import Fault66IndexedStageCausality
import Fault66ConsumedPathQueryCoverage

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Equality of the actual earlier completed histories will be connected
to equality of their candidate observations and scan results here. -/
namespace Cryptopals.Fault66ActualEarlierSuccessFiber

open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66LazyCandidateScan
open Cryptopals.Fault66ConsumedPathQueryCoverage
open Cryptopals.Fault66PathPointQueryCoverage
open Cryptopals.Fault66ProposedHistoryPairs
open Cryptopals.Fault66GlobalPriorPairs
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66FirstSuccessHost
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66IndexedStageCausality
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66ActualCompletedStageForm
open Cryptopals.Fault66ActualEarlierCompletedFiber
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev RawSource := Fin requests → RawTable

theorem scan_with_counts_eq_of_local_agreement {G : Type}
    (firstTarget secondTarget : G → Option Bool)
    (firstObserve secondObserve : G → Bool)
    (tape : List G)
    (agree : ∀ point ∈ tape,
      firstTarget point = secondTarget point ∧
      firstObserve point = secondObserve point) :
    scanWithCounts firstTarget firstObserve tape =
      scanWithCounts secondTarget secondObserve tape := by
  induction tape with
  | nil => rfl
  | cons point rest ih =>
      have here := agree point (by simp)
      have tailAgree : ∀ item ∈ rest,
          firstTarget item = secondTarget item ∧
          firstObserve item = secondObserve item := by
        intro item member
        exact agree item (by simp [member])
      simp only [scanWithCounts, ← here.1, ← here.2,
        ih tailAgree]

theorem scan_first_success_used_eq {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (tape : List G) :
    scan target observe (firstSuccessSplit target observe tape).1 =
      scan target observe tape := by
  let used := (firstSuccessSplit target observe tape).1
  let unread := (firstSuccessSplit target observe tape).2
  have total : used ++ unread = tape :=
    split_reconstructs target observe tape
  have completed : (scan target observe used).isSome ∨
      used.length = tape.length :=
    split_completed target observe tape
  have same := bounded_lazy_eager_scan_agree target observe
    used unread tape.length (congrArg List.length total) completed
  rw [total] at same
  exact same.symm

theorem scan_with_counts_first_success_result_eq {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (tape : List G) :
    (scanWithCounts target observe
      (firstSuccessSplit target observe tape).1).1 =
      scan target observe tape := by
  rw [scan_with_counts_result, scan_first_success_used_eq]

theorem actual_earlier_used_points_eq_of_reached_prior
    (templates : Fin 123 → List Nat → SourceFrame)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (current : Fin 123) (count : Nat)
    (countBound : count ≤ attempts)
    (currentHistory : List Nat)
    (historyBound : currentHistory.length ≤ count)
    (earlier : Fin 123) (earlierStage : earlier.val < current.val) :
    let firstDraws : Fin requests → Unit → RawTable :=
      fun sourceSlot _ => firstRaw sourceSlot
    let firstWorlds : Unit → World := fun _ => firstWorld
    let firstCompleted :=
      completedHistory templates firstDraws firstWorlds full ()
    let firstKeys := sourceKeys firstRaw
    let secondKeys := sourceKeys secondRaw
    let firstTrace := hostTrace (templates earlier)
      (firstKeys earlier) firstWorld attempts []
    let secondTrace := hostTrace (templates earlier)
      (secondKeys earlier) secondWorld attempts []
    let firstPoints :=
      pathPoints (hostPoint (firstKeys earlier)) [] firstTrace
    let secondPoints :=
      pathPoints (hostPoint (secondKeys earlier)) [] secondTrace
    let firstTarget : Point → Option Bool :=
      fun point => classify (faultOf firstWorld) point
        (full.take earlier.val)
    let secondTarget : Point → Option Bool :=
      fun point => classify (faultOf secondWorld) point
        (full.take earlier.val)
    let firstObserve : Point → Bool :=
      fun point => oracle (faultOf firstWorld) point point full
    let secondObserve : Point → Bool :=
      fun point => oracle (faultOf secondWorld) point point full
    priorRawView current count firstRaw =
      priorRawView current count secondRaw →
    (∀ input ∈ priorQuerySet templates current count
      firstCompleted currentHistory
      (priorRawView current count firstRaw),
      firstWorld input = secondWorld input) →
    (firstSuccessSplit firstTarget firstObserve firstPoints).1 =
      (firstSuccessSplit secondTarget secondObserve secondPoints).1 := by
  intro firstDraws firstWorlds
    firstCompleted firstKeys secondKeys
    firstTrace secondTrace firstPoints secondPoints
    firstTarget secondTarget firstObserve secondObserve
    samePrior agree
  let secondDraws : Fin requests → Unit → RawTable :=
    fun sourceSlot _ => secondRaw sourceSlot
  let secondWorlds : Unit → World := fun _ => secondWorld
  let secondCompleted :=
    completedHistory templates secondDraws secondWorlds full ()
  have completedEq := actual_earlier_completed_eq_of_reached_prior
    templates firstRaw secondRaw firstWorld secondWorld full
    templateKnown templateFull current count countBound
    currentHistory historyBound samePrior agree earlier earlierStage
  change firstCompleted earlier = secondCompleted earlier at completedEq
  have sameRaw : ∀ sourceSlot : Fin requests,
      sourceSlot.val < current.val * attempts →
      firstRaw sourceSlot = secondRaw sourceSlot := by
    intro sourceSlot before
    exact congrFun samePrior
      ⟨sourceSlot, lt_of_lt_of_le before (Nat.le_add_right _ _)⟩
  have keysEq : firstKeys earlier = secondKeys earlier := by
    change sampledKeys firstDraws () earlier =
      sampledKeys secondDraws () earlier
    apply sampled_keys_eq_of_prior_stage_slots
      firstDraws secondDraws () earlier current.val earlierStage
    intro sourceSlot before
    exact congrArg sampledKey (sameRaw sourceSlot before)
  have firstDirect := completed_history_at_stage_direct
    templates firstDraws firstWorlds full () earlier
  have secondDirect := completed_history_at_stage_direct
    templates secondDraws secondWorlds full () earlier
  have firstEq : firstCompleted earlier =
      firstTrace.take
        (firstSuccessSplit firstTarget firstObserve firstPoints).1.length :=
    firstDirect
  have secondEq : secondCompleted earlier =
      secondTrace.take
        (firstSuccessSplit secondTarget secondObserve secondPoints).1.length :=
    secondDirect
  have firstUsedEq :
      (firstSuccessSplit firstTarget firstObserve firstPoints).1 =
      pathPoints (hostPoint (firstKeys earlier)) []
        (firstCompleted earlier) := by
    calc
      _ = pathPoints (hostPoint (firstKeys earlier)) []
          (firstTrace.take
            (firstSuccessSplit firstTarget firstObserve firstPoints).1.length) :=
        first_success_consumed_path_eq (firstKeys earlier)
          firstTarget firstObserve firstTrace
      _ = _ := by rw [← firstEq]
  have secondUsedEq :
      (firstSuccessSplit secondTarget secondObserve secondPoints).1 =
      pathPoints (hostPoint (secondKeys earlier)) []
        (secondCompleted earlier) := by
    calc
      _ = pathPoints (hostPoint (secondKeys earlier)) []
          (secondTrace.take
            (firstSuccessSplit secondTarget secondObserve secondPoints).1.length) :=
        first_success_consumed_path_eq (secondKeys earlier)
          secondTarget secondObserve secondTrace
      _ = _ := by rw [← secondEq]
  calc
    _ = pathPoints (hostPoint (firstKeys earlier)) []
        (firstCompleted earlier) := firstUsedEq
    _ = pathPoints (hostPoint (secondKeys earlier)) []
        (secondCompleted earlier) := by rw [keysEq, completedEq]
    _ = _ := secondUsedEq.symm

theorem actual_earlier_scan_result_eq_of_reached_prior
    (templates : Fin 123 → List Nat → SourceFrame)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (current : Fin 123) (count : Nat)
    (countBound : count ≤ attempts)
    (currentHistory : List Nat)
    (historyBound : currentHistory.length ≤ count)
    (earlier : Fin 123) (earlierStage : earlier.val < current.val) :
    let firstDraws : Fin requests → Unit → RawTable :=
      fun sourceSlot _ => firstRaw sourceSlot
    let firstWorlds : Unit → World := fun _ => firstWorld
    let firstCompleted :=
      completedHistory templates firstDraws firstWorlds full ()
    let firstKeys := sourceKeys firstRaw
    let secondKeys := sourceKeys secondRaw
    let firstTrace := hostTrace (templates earlier)
      (firstKeys earlier) firstWorld attempts []
    let secondTrace := hostTrace (templates earlier)
      (secondKeys earlier) secondWorld attempts []
    let firstPoints :=
      pathPoints (hostPoint (firstKeys earlier)) [] firstTrace
    let secondPoints :=
      pathPoints (hostPoint (secondKeys earlier)) [] secondTrace
    let firstTarget : Point → Option Bool :=
      fun point => classify (faultOf firstWorld) point
        (full.take earlier.val)
    let secondTarget : Point → Option Bool :=
      fun point => classify (faultOf secondWorld) point
        (full.take earlier.val)
    let firstObserve : Point → Bool :=
      fun point => oracle (faultOf firstWorld) point point full
    let secondObserve : Point → Bool :=
      fun point => oracle (faultOf secondWorld) point point full
    priorRawView current count firstRaw =
      priorRawView current count secondRaw →
    (∀ input ∈ priorQuerySet templates current count
      firstCompleted currentHistory
      (priorRawView current count firstRaw),
      firstWorld input = secondWorld input) →
    scan firstTarget firstObserve firstPoints =
      scan secondTarget secondObserve secondPoints := by
  intro firstDraws firstWorlds firstCompleted firstKeys secondKeys
    firstTrace secondTrace firstPoints secondPoints
    firstTarget secondTarget firstObserve secondObserve
    samePrior agree
  let firstUsed :=
    (firstSuccessSplit firstTarget firstObserve firstPoints).1
  let secondUsed :=
    (firstSuccessSplit secondTarget secondObserve secondPoints).1
  have usedEq := actual_earlier_used_points_eq_of_reached_prior
    templates firstRaw secondRaw firstWorld secondWorld full
    templateKnown templateFull current count countBound
    currentHistory historyBound earlier earlierStage samePrior agree
  change firstUsed = secondUsed at usedEq
  have firstDirect := completed_history_at_stage_direct
    templates firstDraws firstWorlds full () earlier
  have firstEq : firstCompleted earlier =
      firstTrace.take firstUsed.length := firstDirect
  have firstUsedEq : firstUsed =
      pathPoints (hostPoint (firstKeys earlier)) []
        (firstCompleted earlier) := by
    calc
      firstUsed = pathPoints (hostPoint (firstKeys earlier)) []
          (firstTrace.take firstUsed.length) :=
        first_success_consumed_path_eq (firstKeys earlier)
          firstTarget firstObserve firstTrace
      _ = _ := by rw [← firstEq]
  have firstBound : ∀ previous,
      (firstCompleted previous).length ≤ attempts :=
    completed_history_bound templates firstDraws firstWorlds full ()
  have priorFactor := global_prior_factors_through_prior_raw_view
    templates firstRaw current count countBound
    firstCompleted firstBound currentHistory historyBound
  have historyPairsAgree : ∀ input ∈
      historyPairs (templates earlier) (firstKeys earlier)
        (firstCompleted earlier),
      firstWorld input = secondWorld input := by
    intro input inHistory
    apply agree input
    rw [← priorFactor]
    exact previous_stage_pairs_in_global templates firstKeys
      firstCompleted current earlier earlierStage
      currentHistory inHistory
  have localAgree : ∀ point ∈ firstUsed,
      firstTarget point = secondTarget point ∧
      firstObserve point = secondObserve point := by
    intro point member
    rw [firstUsedEq] at member
    exact host_path_observations_eq_of_history_pairs
      (templates earlier) (firstKeys earlier)
      (firstCompleted earlier) (full.take earlier.val) full
      (templateKnown earlier) (templateFull earlier)
      firstWorld secondWorld historyPairsAgree point member
  have sameUsedCounts := scan_with_counts_eq_of_local_agreement
    firstTarget secondTarget firstObserve secondObserve
    firstUsed localAgree
  have sameUsed :
      scan firstTarget firstObserve firstUsed =
        scan secondTarget secondObserve secondUsed := by
    calc
      _ = (scanWithCounts firstTarget firstObserve firstUsed).1 :=
        (scan_with_counts_result firstTarget firstObserve firstUsed).symm
      _ = (scanWithCounts secondTarget secondObserve firstUsed).1 :=
        congrArg Prod.fst sameUsedCounts
      _ = (scanWithCounts secondTarget secondObserve secondUsed).1 := by
        rw [usedEq]
      _ = _ := scan_with_counts_result secondTarget secondObserve secondUsed
  calc
    scan firstTarget firstObserve firstPoints =
        scan firstTarget firstObserve firstUsed :=
      (scan_first_success_used_eq firstTarget firstObserve firstPoints).symm
    _ = scan secondTarget secondObserve secondUsed := sameUsed
    _ = scan secondTarget secondObserve secondPoints :=
      scan_first_success_used_eq secondTarget secondObserve secondPoints

noncomputable def earlierLazyResult
    (templates : Fin 123 → List Nat → SourceFrame)
    (raw : RawSource) (world : World) (full : List Bool)
    (earlier : Fin 123) : Option Bool :=
  let keys := sourceKeys raw
  let trace := hostTrace (templates earlier)
    (keys earlier) world attempts []
  let points := pathPoints (hostPoint (keys earlier)) [] trace
  let target : Point → Option Bool :=
    fun point => classify (faultOf world) point
      (full.take earlier.val)
  let observe : Point → Bool :=
    fun point => oracle (faultOf world) point point full
  (scanWithCounts target observe
    (firstSuccessSplit target observe points).1).1

theorem earlier_lazy_result_eq_indexed
    (templates : Fin 123 → List Nat → SourceFrame)
    (raw : RawSource) (world : World) (full : List Bool)
    (earlier : Fin 123) :
    earlierLazyResult templates raw world full earlier =
      (scanWithCounts
        (stageTarget (fun (_ : Unit) => faultOf world)
          (fun index => full.take index) () earlier.val)
        (stageObserve (fun (_ : Unit) => faultOf world)
          full () earlier.val)
        (indexedLazyPoints templates
          (fun sourceSlot (_ : Unit) => raw sourceSlot)
          (fun _ => world) full () earlier.val)).1 := by
  unfold earlierLazyResult indexedLazyPoints consumedPoints
  rw [indexed_points_at_stage]
  unfold stageTarget stageObserve indexedPointOf indexedTrace
  simp only [earlier.isLt, ite_true]
  rfl

theorem actual_earlier_lazy_result_eq_of_reached_prior
    (templates : Fin 123 → List Nat → SourceFrame)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (current : Fin 123) (count : Nat)
    (countBound : count ≤ attempts)
    (currentHistory : List Nat)
    (historyBound : currentHistory.length ≤ count)
    (earlier : Fin 123) (earlierStage : earlier.val < current.val) :
    let firstCompleted := completedHistory templates
      (fun sourceSlot (_ : Unit) => firstRaw sourceSlot)
      (fun _ => firstWorld) full ()
    priorRawView current count firstRaw =
      priorRawView current count secondRaw →
    (∀ input ∈ priorQuerySet templates current count
      firstCompleted currentHistory
      (priorRawView current count firstRaw),
      firstWorld input = secondWorld input) →
    earlierLazyResult templates firstRaw firstWorld full earlier =
      earlierLazyResult templates secondRaw secondWorld full earlier := by
  intro firstCompleted samePrior agree
  have scanEq := actual_earlier_scan_result_eq_of_reached_prior
    templates firstRaw secondRaw firstWorld secondWorld full
    templateKnown templateFull current count countBound
    currentHistory historyBound earlier earlierStage samePrior agree
  unfold earlierLazyResult
  simp only [scan_with_counts_first_success_result_eq]
  exact scanEq

end Cryptopals.Fault66ActualEarlierSuccessFiber
