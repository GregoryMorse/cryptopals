import Fault66IndexedStageCausality

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The current stage's first k candidate points and consumed points use
only its first k reserved selected keys. This complements the completed-stage
causality theorem without asserting a random-source law. -/
namespace Cryptopals.Fault66IndexedCurrentPrefixCausality

open Cryptopals.FaultOracle
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66IndexedTapeLength
open Cryptopals.Fault66IndexedPrefixCausality
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66FirstSuccessHost
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.Fault66NativeVisitSchedule

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem path_points_take {G : Type}
    (pointOf : List Nat → Nat → G)
    (history path : List Nat) (count : Nat) :
    (pathPoints pointOf history path).take count =
      pathPoints pointOf history (path.take count) := by
  induction path generalizing history count with
  | nil => simp [pathPoints]
  | cons index rest ih =>
      cases count with
      | zero => simp [pathPoints]
      | succ previous =>
          simp only [pathPoints, List.take_succ_cons]
          exact congrArg (List.cons (pointOf history index))
            (ih (history ++ [index]) previous)

theorem path_points_eq_of_prior_point_values {G : Type}
    (first second : List Nat → Nat → G)
    (history path : List Nat)
    (same : ∀ prior index,
      prior.length < history.length + path.length →
      first prior index = second prior index) :
    pathPoints first history path = pathPoints second history path := by
  induction path generalizing history with
  | nil => rfl
  | cons index rest ih =>
      have here : first history index = second history index :=
        same history index (by simp)
      have later : ∀ prior next,
          prior.length < (history ++ [index]).length + rest.length →
          first prior next = second prior next := by
        intro prior next earlier
        apply same prior next
        simp only [List.length_append, List.length_cons,
          List.length_nil] at earlier ⊢
        omega
      simp only [pathPoints, here]
      exact congrArg (List.cons (second history index))
        (ih (history ++ [index]) later)

theorem indexed_points_take_eq_of_prior_slots {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Fin 123)
    (count : Nat) (bounded : count ≤ attempts)
    (same : ∀ trial : Fin attempts,
      trial.val < count →
      sampledKey (first (slot stage trial) run) =
        sampledKey (second (slot stage trial) run)) :
    (indexedPoints frames first worlds run stage.val).take count =
      (indexedPoints frames second worlds run stage.val).take count := by
  rw [indexed_points_at_stage, indexed_points_at_stage,
    path_points_take, path_points_take]
  have traceEq := indexed_trace_take_eq_of_prior_slots
    frames first second worlds run stage count bounded same
  rw [traceEq]
  apply path_points_eq_of_prior_point_values
  intro history index earlier
  have historyBound : history.length < count := by
    simp only [List.length_nil, Nat.zero_add] at earlier
    have takeBound :
        ((indexedTrace frames second worlds run stage).take count).length
          ≤ count := List.length_take_le count _
    omega
  have trialBound : history.length < attempts := by omega
  unfold indexedPointOf hostPoint
  rw [sampled_keys_at first run stage history trialBound,
    sampled_keys_at second run stage history trialBound,
    same ⟨history.length, trialBound⟩ historyBound]

theorem first_success_split_take_eq_of_prefix {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (first second : List G) (count : Nat)
    (firstBound : count ≤ first.length)
    (secondBound : count ≤ second.length)
    (same : first.take count = second.take count) :
    ((firstSuccessSplit target observe first).1).take count =
      ((firstSuccessSplit target observe second).1).take count := by
  induction count generalizing first second with
  | zero => simp
  | succ previous ih =>
      cases first with
      | nil => simp at firstBound
      | cons firstHead firstTail =>
          cases second with
          | nil => simp at secondBound
          | cons secondHead secondTail =>
              have prefixEq :
                  firstHead :: firstTail.take previous =
                    secondHead :: secondTail.take previous := by
                simpa only [List.take_succ_cons] using same
              have headEq : firstHead = secondHead :=
                (List.cons.inj prefixEq).1
              have tailEq : firstTail.take previous =
                  secondTail.take previous :=
                (List.cons.inj prefixEq).2
              subst secondHead
              have firstTailBound : previous ≤ firstTail.length := by
                simp only [List.length_cons] at firstBound
                omega
              have secondTailBound : previous ≤ secondTail.length := by
                simp only [List.length_cons] at secondBound
                omega
              cases hit : scan target observe [firstHead] with
              | none =>
                  simp only [firstSuccessSplit, hit,
                    List.take_succ_cons]
                  exact congrArg (List.cons firstHead)
                    (ih firstTail secondTail firstTailBound
                      secondTailBound tailEq)
              | some bit =>
                  simp [firstSuccessSplit, hit]

theorem indexed_consumed_take_eq_of_prior_slots {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123)
    (count : Nat) (bounded : count ≤ attempts)
    (same : ∀ trial : Fin attempts,
      trial.val < count →
      sampledKey (first (slot stage trial) run) =
        sampledKey (second (slot stage trial) run)) :
    (indexedLazyPoints frames first worlds fullBits run stage.val).take count =
      (indexedLazyPoints frames second worlds fullBits run stage.val).take count := by
  have firstLength : count ≤
      (indexedPoints frames first worlds run stage.val).length := by
    rw [indexed_points_length frames first worlds run stage]
    exact bounded
  have secondLength : count ≤
      (indexedPoints frames second worlds run stage.val).length := by
    rw [indexed_points_length frames second worlds run stage]
    exact bounded
  unfold indexedLazyPoints consumedPoints
  apply first_success_split_take_eq_of_prefix
    (stageTarget (fun sample => faultOf (worlds sample))
      (fun index => fullBits.take index) run stage.val)
    (stageObserve (fun sample => faultOf (worlds sample))
      fullBits run stage.val)
    (indexedPoints frames first worlds run stage.val)
    (indexedPoints frames second worlds run stage.val)
    count firstLength secondLength
  exact indexed_points_take_eq_of_prior_slots
    frames first second worlds run stage count bounded same

theorem first_success_split_prefix_idempotent {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (tape : List G) :
    (firstSuccessSplit target observe
      (firstSuccessSplit target observe tape).1).1 =
      (firstSuccessSplit target observe tape).1 := by
  induction tape with
  | nil => rfl
  | cons point rest ih =>
      cases hit : scan target observe [point] with
      | some bit => simp [firstSuccessSplit, hit]
      | none =>
          simp only [firstSuccessSplit, hit]
          rw [ih]

theorem scan_with_counts_first_split_length {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (tape : List G) :
    (scanWithCounts target observe
      (firstSuccessSplit target observe tape).1).2.1 =
      (firstSuccessSplit target observe tape).1.length := by
  rw [scan_with_counts_consumed_length,
    first_success_split_prefix_idempotent]

theorem stage_visits_take (stage used count : Nat) :
    (stageVisits stage used).take count =
      stageVisits stage (min used count) := by
  unfold stageVisits
  rw [← List.map_take, List.take_range]
  rw [Nat.min_comm]

theorem indexed_stage_visit_prefix_eq_of_prior_slots {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123)
    (count : Nat) (bounded : count ≤ attempts)
    (same : ∀ trial : Fin attempts,
      trial.val < count →
      sampledKey (first (slot stage trial) run) =
        sampledKey (second (slot stage trial) run)) :
    (stageVisits stage.val
      (scanWithCounts
        (stageTarget (fun sample => faultOf (worlds sample))
          (fun index => fullBits.take index) run stage.val)
        (stageObserve (fun sample => faultOf (worlds sample))
          fullBits run stage.val)
        (indexedLazyPoints frames first worlds fullBits run stage.val)).2.1
      ).take count =
    (stageVisits stage.val
      (scanWithCounts
        (stageTarget (fun sample => faultOf (worlds sample))
          (fun index => fullBits.take index) run stage.val)
        (stageObserve (fun sample => faultOf (worlds sample))
          fullBits run stage.val)
        (indexedLazyPoints frames second worlds fullBits run stage.val)).2.1
      ).take count := by
  let target := stageTarget (fun sample => faultOf (worlds sample))
    (fun index => fullBits.take index) run stage.val
  let observe := stageObserve (fun sample => faultOf (worlds sample))
    fullBits run stage.val
  have firstCount :
      (scanWithCounts target observe
        (indexedLazyPoints frames first worlds fullBits run
          stage.val)).2.1 =
        (indexedLazyPoints frames first worlds fullBits run
          stage.val).length := by
    unfold indexedLazyPoints consumedPoints
    exact scan_with_counts_first_split_length target observe
      (indexedPoints frames first worlds run stage.val)
  have secondCount :
      (scanWithCounts target observe
        (indexedLazyPoints frames second worlds fullBits run
          stage.val)).2.1 =
        (indexedLazyPoints frames second worlds fullBits run
          stage.val).length := by
    unfold indexedLazyPoints consumedPoints
    exact scan_with_counts_first_split_length target observe
      (indexedPoints frames second worlds run stage.val)
  rw [firstCount, secondCount, stage_visits_take,
    stage_visits_take]
  have prefixEq := indexed_consumed_take_eq_of_prior_slots
    frames first second worlds fullBits run stage count bounded same
  have lengthEq := congrArg List.length prefixEq
  have minEq :
      min (indexedLazyPoints frames first worlds fullBits run
        stage.val).length count =
      min (indexedLazyPoints frames second worlds fullBits run
        stage.val).length count := by
    simpa only [List.length_take, Nat.min_comm] using lengthEq
  exact congrArg (stageVisits stage.val) minEq

end Cryptopals.Fault66IndexedCurrentPrefixCausality
