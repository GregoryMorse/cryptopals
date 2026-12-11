import Fault66IndexedCurrentPrefixCausality
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Generic source-shaped visit-loop decomposition at a reached stage.
Only completed earlier stages may be skipped when splitting the loop; a
current-stage trial prefix is charged only if that many trials were reached. -/
namespace Cryptopals.Fault66NativeReachedPrefix

open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.Fault66NativeVisitSchedule
open Cryptopals.Fault66IndexedStageCausality
open Cryptopals.Fault66IndexedCurrentPrefixCausality
open Cryptopals.Fault66IndexedPrefixCausality
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66IndexedNativeVisitSchedule
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66ConcreteObservationLaw

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem native_visits_add_of_prior_success {G : Type}
    (points : Nat → List G)
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (prior extra start : Nat)
    (completed : ∀ stage, start ≤ stage →
      stage < start + prior →
      ∃ bit, (scanWithCounts (target stage) (observe stage)
        (points stage)).1 = some bit) :
    nativeVisits points target observe (prior + extra) start =
      nativeVisits points target observe prior start ++
        nativeVisits points target observe extra (start + prior) := by
  induction prior generalizing start with
  | zero => simp [nativeVisits]
  | succ previous ih =>
      obtain ⟨bit, hit⟩ := completed start (by omega) (by omega)
      have later : ∀ stage, start + 1 ≤ stage →
          stage < start + 1 + previous →
          ∃ bit, (scanWithCounts (target stage) (observe stage)
            (points stage)).1 = some bit := by
        intro stage lower upper
        exact completed stage (by omega) (by omega)
      have tail := ih (start + 1) later
      simp only [Nat.succ_add, nativeVisits, hit]
      rw [tail]
      have address : start + 1 + previous = start + (previous + 1) := by
        omega
      rw [address]
      simp only [List.append_assoc]

theorem native_visits_current_take {G : Type}
    (points : Nat → List G)
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (after stage count : Nat)
    (reached : count ≤
      (scanWithCounts (target stage) (observe stage)
        (points stage)).2.1) :
    (nativeVisits points target observe (after + 1) stage).take count =
      (stageVisits stage
        (scanWithCounts (target stage) (observe stage)
          (points stage)).2.1).take count := by
  let head := scanWithCounts (target stage) (observe stage)
    (points stage)
  cases found : head.1 with
  | none => simp [nativeVisits, head, found]
  | some bit =>
      have short : count ≤ (stageVisits stage head.2.1).length := by
        simpa only [stage_visits_length] using reached
      simpa only [Nat.add_comm, nativeVisits, head, found] using
        List.take_append_of_le_length short

theorem native_visits_reached_prefix_eq {G : Type}
    (first second : Nat → List G)
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (boundary after count : Nat)
    (priorPoints : ∀ stage, stage < boundary →
      first stage = second stage)
    (priorSuccess : ∀ stage, stage < boundary →
      ∃ bit, (scanWithCounts (target stage) (observe stage)
        (first stage)).1 = some bit)
    (currentPrefix :
      (stageVisits boundary
        (scanWithCounts (target boundary) (observe boundary)
          (first boundary)).2.1).take count =
      (stageVisits boundary
        (scanWithCounts (target boundary) (observe boundary)
          (second boundary)).2.1).take count)
    (reached : count ≤
      (scanWithCounts (target boundary) (observe boundary)
        (first boundary)).2.1) :
    (nativeVisits first target observe (boundary + 1 + after) 0).take
        ((nativeVisits first target observe boundary 0).length + count) =
      (nativeVisits second target observe (boundary + 1 + after) 0).take
        ((nativeVisits second target observe boundary 0).length + count) := by
  have priorEq : nativeVisits first target observe boundary 0 =
      nativeVisits second target observe boundary 0 := by
    apply native_visits_eq_of_prior_stage_points
    intro stage lower upper
    exact priorPoints stage (by omega)
  have secondSuccess : ∀ stage, 0 ≤ stage →
      stage < 0 + boundary →
      ∃ bit, (scanWithCounts (target stage) (observe stage)
        (second stage)).1 = some bit := by
    intro stage _ earlier
    rw [← priorPoints stage (by simpa using earlier)]
    exact priorSuccess stage (by simpa using earlier)
  have firstSplit := native_visits_add_of_prior_success
    first target observe boundary (1 + after) 0
    (by intro stage _ earlier
        exact priorSuccess stage (by simpa using earlier))
  have secondSplit := native_visits_add_of_prior_success
    second target observe boundary (1 + after) 0 secondSuccess
  have secondReached : count ≤
      (scanWithCounts (target boundary) (observe boundary)
        (second boundary)).2.1 := by
    have lengthEq := congrArg List.length currentPrefix
    simp only [List.length_take, stage_visits_length] at lengthEq
    omega
  have firstCurrent := native_visits_current_take
    first target observe after boundary count reached
  have secondCurrent := native_visits_current_take
    second target observe after boundary count secondReached
  have firstTake :
      (nativeVisits first target observe (boundary + 1 + after) 0).take
          ((nativeVisits first target observe boundary 0).length + count) =
        nativeVisits first target observe boundary 0 ++
          (stageVisits boundary
            (scanWithCounts (target boundary) (observe boundary)
              (first boundary)).2.1).take count := by
    rw [show boundary + 1 + after = boundary + (1 + after) by omega,
      firstSplit]
    rw [List.take_length_add_append]
    simpa only [Nat.add_comm, Nat.add_zero] using congrArg
      (fun tail : List Nat =>
        nativeVisits first target observe boundary 0 ++ tail)
      firstCurrent
  have secondTake :
      (nativeVisits second target observe (boundary + 1 + after) 0).take
          ((nativeVisits second target observe boundary 0).length + count) =
        nativeVisits second target observe boundary 0 ++
          (stageVisits boundary
            (scanWithCounts (target boundary) (observe boundary)
              (second boundary)).2.1).take count := by
    rw [show boundary + 1 + after = boundary + (1 + after) by omega,
      secondSplit]
    rw [List.take_length_add_append]
    simpa only [Nat.add_comm, Nat.add_zero] using congrArg
      (fun tail : List Nat =>
        nativeVisits second target observe boundary 0 ++ tail)
      secondCurrent
  rw [firstTake, secondTake, priorEq, currentPrefix]

def indexedReachedTrial {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123) (count : Nat) : Prop :=
  (∀ earlier : Fin 123, earlier.val < stage.val →
    ∃ bit,
      (scanWithCounts
        (stageTarget (fun sample => faultOf (worlds sample))
          (fun index => fullBits.take index) run earlier.val)
        (stageObserve (fun sample => faultOf (worlds sample))
          fullBits run earlier.val)
        (indexedLazyPoints frames draws worlds fullBits run
          earlier.val)).1 = some bit) ∧
  count ≤
    (scanWithCounts
      (stageTarget (fun sample => faultOf (worlds sample))
        (fun index => fullBits.take index) run stage.val)
      (stageObserve (fun sample => faultOf (worlds sample))
        fullBits run stage.val)
      (indexedLazyPoints frames draws worlds fullBits run
        stage.val)).2.1

theorem indexed_reached_trial_iff_of_prior_slots {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123)
    (count : Nat) (bounded : count ≤ attempts)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < stage.val * attempts + count →
      sampledKey (first sourceSlot run) =
        sampledKey (second sourceSlot run)) :
    indexedReachedTrial frames first worlds fullBits run stage count ↔
      indexedReachedTrial frames second worlds fullBits run stage count := by
  have earlierPoints : ∀ earlier : Fin 123,
      earlier.val < stage.val →
      indexedLazyPoints frames first worlds fullBits run earlier.val =
        indexedLazyPoints frames second worlds fullBits run earlier.val := by
    intro earlier before
    apply indexed_lazy_points_eq_of_prior_stage_slots
      frames first second worlds fullBits run earlier stage.val before
    intro sourceSlot slotBefore
    have slotBefore' : sourceSlot.val < stage.val * attempts :=
      slotBefore
    exact same sourceSlot (by omega)
  have currentPrefix := indexed_stage_visit_prefix_eq_of_prior_slots
    frames first second worlds fullBits run stage count bounded
    (by
      intro trial before
      apply same (slot stage trial)
      change stage.val * attempts + trial.val <
        stage.val * attempts + count
      omega)
  have countEquiv :
      count ≤
        (scanWithCounts
          (stageTarget (fun sample => faultOf (worlds sample))
            (fun index => fullBits.take index) run stage.val)
          (stageObserve (fun sample => faultOf (worlds sample))
            fullBits run stage.val)
          (indexedLazyPoints frames first worlds fullBits run
            stage.val)).2.1 ↔
      count ≤
        (scanWithCounts
          (stageTarget (fun sample => faultOf (worlds sample))
            (fun index => fullBits.take index) run stage.val)
          (stageObserve (fun sample => faultOf (worlds sample))
            fullBits run stage.val)
          (indexedLazyPoints frames second worlds fullBits run
            stage.val)).2.1 := by
    have lengthEq := congrArg List.length currentPrefix
    simp only [List.length_take, stage_visits_length] at lengthEq
    omega
  constructor
  · intro reached
    refine ⟨?_, countEquiv.mp reached.2⟩
    intro earlier before
    simpa only [← earlierPoints earlier before] using
      reached.1 earlier before
  · intro reached
    refine ⟨?_, countEquiv.mpr reached.2⟩
    intro earlier before
    simpa only [earlierPoints earlier before] using
      reached.1 earlier before

theorem indexed_full_visits_reached_prefix_eq_of_prior_slots {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123)
    (count : Nat) (bounded : count ≤ attempts)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < stage.val * attempts + count →
      sampledKey (first sourceSlot run) =
        sampledKey (second sourceSlot run))
    (reached : indexedReachedTrial frames first worlds fullBits
      run stage count) :
    (indexedNativeVisits frames first worlds fullBits run).take
        ((nativeVisits
          (indexedLazyPoints frames first worlds fullBits run)
          (stageTarget (fun sample => faultOf (worlds sample))
            (fun index => fullBits.take index) run)
          (stageObserve (fun sample => faultOf (worlds sample))
            fullBits run) stage.val 0).length + count) =
      (indexedNativeVisits frames second worlds fullBits run).take
        ((nativeVisits
          (indexedLazyPoints frames second worlds fullBits run)
          (stageTarget (fun sample => faultOf (worlds sample))
            (fun index => fullBits.take index) run)
          (stageObserve (fun sample => faultOf (worlds sample))
            fullBits run) stage.val 0).length + count) := by
  let target := stageTarget (fun sample => faultOf (worlds sample))
    (fun index => fullBits.take index) run
  let observe := stageObserve (fun sample => faultOf (worlds sample))
    fullBits run
  let firstPoints := indexedLazyPoints frames first worlds fullBits run
  let secondPoints := indexedLazyPoints frames second worlds fullBits run
  have priorPoints : ∀ earlier, earlier < stage.val →
      firstPoints earlier = secondPoints earlier := by
    intro earlier before
    have range : earlier < 123 := lt_trans before stage.isLt
    apply indexed_lazy_points_eq_of_prior_stage_slots
      frames first second worlds fullBits run ⟨earlier, range⟩
      stage.val before
    intro sourceSlot slotBefore
    have slotBefore' : sourceSlot.val < stage.val * attempts :=
      slotBefore
    exact same sourceSlot (by omega)
  have currentPrefix :
      (stageVisits stage.val
        (scanWithCounts (target stage.val) (observe stage.val)
          (firstPoints stage.val)).2.1).take count =
      (stageVisits stage.val
        (scanWithCounts (target stage.val) (observe stage.val)
          (secondPoints stage.val)).2.1).take count := by
    apply indexed_stage_visit_prefix_eq_of_prior_slots
      frames first second worlds fullBits run stage count bounded
    intro trial before
    apply same (slot stage trial)
    change stage.val * attempts + trial.val <
      stage.val * attempts + count
    omega
  have wholePrefix := native_visits_reached_prefix_eq
    firstPoints secondPoints target observe stage.val
      (122 - stage.val) count priorPoints
      (by
        intro earlier before
        have range : earlier < 123 := lt_trans before stage.isLt
        exact reached.1 ⟨earlier, range⟩ before)
      currentPrefix reached.2
  have total : stage.val + 1 + (122 - stage.val) = 123 := by
    have := stage.isLt
    omega
  simpa only [indexedNativeVisits, total] using wholePrefix

theorem indexed_reached_trial_iff_of_prior_raw_tables {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123)
    (count : Nat) (bounded : count ≤ attempts)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < stage.val * attempts + count →
      first sourceSlot run = second sourceSlot run) :
    indexedReachedTrial frames first worlds fullBits run stage count ↔
      indexedReachedTrial frames second worlds fullBits run stage count := by
  apply indexed_reached_trial_iff_of_prior_slots
    frames first second worlds fullBits run stage count bounded
  intro sourceSlot before
  rw [same sourceSlot before]

theorem indexed_full_visits_reached_prefix_eq_of_prior_raw_tables {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123)
    (count : Nat) (bounded : count ≤ attempts)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < stage.val * attempts + count →
      first sourceSlot run = second sourceSlot run)
    (reached : indexedReachedTrial frames first worlds fullBits
      run stage count) :
    (indexedNativeVisits frames first worlds fullBits run).take
        ((nativeVisits
          (indexedLazyPoints frames first worlds fullBits run)
          (stageTarget (fun sample => faultOf (worlds sample))
            (fun index => fullBits.take index) run)
          (stageObserve (fun sample => faultOf (worlds sample))
            fullBits run) stage.val 0).length + count) =
      (indexedNativeVisits frames second worlds fullBits run).take
        ((nativeVisits
          (indexedLazyPoints frames second worlds fullBits run)
          (stageTarget (fun sample => faultOf (worlds sample))
            (fun index => fullBits.take index) run)
          (stageObserve (fun sample => faultOf (worlds sample))
            fullBits run) stage.val 0).length + count) := by
  apply indexed_full_visits_reached_prefix_eq_of_prior_slots
    frames first second worlds fullBits run stage count bounded
    (by
      intro sourceSlot before
      rw [same sourceSlot before]) reached

def indexedReachedHistory {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123)
    (count : Nat) (history : List Nat) : Prop :=
  indexedReachedTrial frames draws worlds fullBits run stage count ∧
    (indexedTrace frames draws worlds run stage).take count = history

theorem indexed_reached_history_iff_of_prior_raw_tables {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123)
    (count : Nat) (bounded : count ≤ attempts)
    (history : List Nat)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < stage.val * attempts + count →
      first sourceSlot run = second sourceSlot run) :
    indexedReachedHistory frames first worlds fullBits run
      stage count history ↔
    indexedReachedHistory frames second worlds fullBits run
      stage count history := by
  have reachedEq := indexed_reached_trial_iff_of_prior_raw_tables
    frames first second worlds fullBits run stage count bounded same
  have traceEq := indexed_trace_take_eq_of_prior_slots
    frames first second worlds run stage count bounded
    (by
      intro trial before
      rw [same (slot stage trial) (by
        change stage.val * attempts + trial.val <
          stage.val * attempts + count
        omega)])
  constructor
  · rintro ⟨reached, observed⟩
    exact ⟨reachedEq.mp reached, traceEq.symm.trans observed⟩
  · rintro ⟨reached, observed⟩
    exact ⟨reachedEq.mpr reached, traceEq.trans observed⟩

end Cryptopals.Fault66NativeReachedPrefix
