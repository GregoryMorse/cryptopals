import Fault66IndexedPrefixCausality
import Fault66IndexedNativeVisitSchedule
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Causality at stage boundaries for the indexed 125-bit model. Every
completed earlier stage depends only on its reserved earlier slots; the
source-shaped visit loop has the same truncated schedule when those points
agree. This is deterministic and does not assert a source distribution. -/
namespace Cryptopals.Fault66IndexedStageCausality

open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66NativeVisitSchedule
open Cryptopals.Fault66IndexedNativeVisitSchedule
open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.Fault66ConcreteObservationLaw

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem slot_before_stage_boundary
    (stage : Fin 123) (trial : Fin attempts)
    (boundary : Nat) (earlier : stage.val < boundary) :
    (slot stage trial).val < boundary * attempts := by
  have current : (slot stage trial).val <
      (stage.val + 1) * attempts := by
    change stage.val * attempts + trial.val <
      (stage.val + 1) * attempts
    calc
      stage.val * attempts + trial.val <
          stage.val * attempts + attempts :=
        Nat.add_lt_add_left trial.isLt _
      _ = (stage.val + 1) * attempts := by ring
  have next : (stage.val + 1) * attempts ≤
      boundary * attempts :=
    Nat.mul_le_mul_right attempts (by omega)
  exact lt_of_lt_of_le current next

theorem sampled_keys_eq_of_prior_stage_slots {Ω : Type*}
    (first second : Fin requests → Ω → RawTable)
    (run : Ω) (stage : Fin 123) (boundary : Nat)
    (earlier : stage.val < boundary)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < boundary * attempts →
      sampledKey (first sourceSlot run) =
        sampledKey (second sourceSlot run)) :
    sampledKeys first run stage = sampledKeys second run stage := by
  funext history
  by_cases bounded : history.length < attempts
  · rw [sampled_keys_at first run stage history bounded,
      sampled_keys_at second run stage history bounded]
    exact same (slot stage ⟨history.length, bounded⟩)
      (slot_before_stage_boundary stage
        ⟨history.length, bounded⟩ boundary earlier)
  · simp [sampledKeys, bounded]

theorem indexed_points_eq_of_prior_stage_slots {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω)
    (stage : Fin 123) (boundary : Nat)
    (earlier : stage.val < boundary)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < boundary * attempts →
      sampledKey (first sourceSlot run) =
        sampledKey (second sourceSlot run)) :
    indexedPoints frames first worlds run stage.val =
      indexedPoints frames second worlds run stage.val := by
  have keysEq := sampled_keys_eq_of_prior_stage_slots
    first second run stage boundary earlier same
  have traceEq : indexedTrace frames first worlds run stage =
      indexedTrace frames second worlds run stage := by
    unfold indexedTrace
    rw [keysEq]
  have pointEq : indexedPointOf first run stage =
      indexedPointOf second run stage := by
    unfold indexedPointOf
    rw [keysEq]
  rw [indexed_points_at_stage, indexed_points_at_stage,
    pointEq, traceEq]

theorem indexed_lazy_points_eq_of_prior_stage_slots {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123) (boundary : Nat)
    (earlier : stage.val < boundary)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < boundary * attempts →
      sampledKey (first sourceSlot run) =
        sampledKey (second sourceSlot run)) :
    indexedLazyPoints frames first worlds fullBits run stage.val =
      indexedLazyPoints frames second worlds fullBits run stage.val := by
  unfold indexedLazyPoints
  unfold Cryptopals.Fault66FirstSuccessHost.consumedPoints
  rw [indexed_points_eq_of_prior_stage_slots
    frames first second worlds run stage boundary earlier same]

theorem native_visits_eq_of_prior_stage_points {G : Type}
    (first second : Nat → List G)
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (remaining start : Nat)
    (same : ∀ stage, start ≤ stage → stage < start + remaining →
      first stage = second stage) :
    nativeVisits first target observe remaining start =
      nativeVisits second target observe remaining start := by
  induction remaining generalizing start with
  | zero => rfl
  | succ previous ih =>
      have here : first start = second start := same start
        (by omega) (by omega)
      have later : ∀ stage, start + 1 ≤ stage →
          stage < start + 1 + previous →
          first stage = second stage := by
        intro stage lower upper
        apply same stage
        · omega
        · omega
      simp only [nativeVisits, here]
      split
      · rfl
      · rw [ih (start + 1) later]

theorem native_visits_prefix_of_budget {G : Type}
    (points : Nat → List G)
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (small big start : Nat) (bounded : small ≤ big) :
    ∃ tail, nativeVisits points target observe big start =
      nativeVisits points target observe small start ++ tail := by
  induction small generalizing big start with
  | zero =>
      exact ⟨nativeVisits points target observe big start,
        by simp [nativeVisits]⟩
  | succ previous ih =>
      cases big with
      | zero => omega
      | succ bigPrevious =>
          have laterBound : previous ≤ bigPrevious := by omega
          let head := scanWithCounts (target start) (observe start)
            (points start)
          cases found : head.1 with
          | none =>
              exact ⟨[], by simp [nativeVisits, head, found]⟩
          | some bit =>
              obtain ⟨tail, tailEq⟩ :=
                ih bigPrevious (start + 1) laterBound
              refine ⟨tail, ?_⟩
              simp only [nativeVisits, head, found]
              rw [tailEq]
              simp only [List.append_assoc]

theorem indexed_visits_until_eq_of_prior_slots {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (boundary : Nat) (bounded : boundary ≤ 123)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < boundary * attempts →
      sampledKey (first sourceSlot run) =
        sampledKey (second sourceSlot run)) :
    nativeVisits (indexedLazyPoints frames first worlds fullBits run)
      (stageTarget (fun sample =>
        faultOf (worlds sample))
        (fun index => fullBits.take index) run)
      (stageObserve (fun sample =>
        faultOf (worlds sample)) fullBits run)
      boundary 0 =
    nativeVisits (indexedLazyPoints frames second worlds fullBits run)
      (stageTarget (fun sample =>
        faultOf (worlds sample))
        (fun index => fullBits.take index) run)
      (stageObserve (fun sample =>
        faultOf (worlds sample)) fullBits run)
      boundary 0 := by
  apply native_visits_eq_of_prior_stage_points
  intro stage lower upper
  have inRange : stage < 123 := by omega
  exact indexed_lazy_points_eq_of_prior_stage_slots
    frames first second worlds fullBits run ⟨stage, inRange⟩
    boundary (by simpa using upper) same

theorem indexed_full_visits_common_prior_stage_prefix {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (boundary : Nat) (bounded : boundary ≤ 123)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < boundary * attempts →
      sampledKey (first sourceSlot run) =
        sampledKey (second sourceSlot run)) :
    ∃ head tailFirst tailSecond,
      indexedNativeVisits frames first worlds fullBits run =
        head ++ tailFirst ∧
      indexedNativeVisits frames second worlds fullBits run =
        head ++ tailSecond := by
  let target := stageTarget (fun sample => faultOf (worlds sample))
    (fun index => fullBits.take index) run
  let observe := stageObserve (fun sample => faultOf (worlds sample))
    fullBits run
  let firstPoints := indexedLazyPoints frames first worlds fullBits run
  let secondPoints := indexedLazyPoints frames second worlds fullBits run
  have common : nativeVisits firstPoints target observe boundary 0 =
      nativeVisits secondPoints target observe boundary 0 :=
    indexed_visits_until_eq_of_prior_slots frames first second
      worlds fullBits run boundary bounded same
  obtain ⟨tailFirst, firstPrefix⟩ :=
    native_visits_prefix_of_budget firstPoints target observe
      boundary 123 0 bounded
  obtain ⟨tailSecond, secondPrefix⟩ :=
    native_visits_prefix_of_budget secondPoints target observe
      boundary 123 0 bounded
  refine ⟨nativeVisits firstPoints target observe boundary 0,
    tailFirst, tailSecond, ?_, ?_⟩
  · exact firstPrefix
  · rw [common]
    exact secondPrefix

end Cryptopals.Fault66IndexedStageCausality
