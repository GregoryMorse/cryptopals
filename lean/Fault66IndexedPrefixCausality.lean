import Fault66IndexedHostPremises

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A reached indexed trace prefix uses only earlier sampled table slots.
The output function is shared across the full run. This deterministic fact is
separate from uniformity of the source coordinates. -/
namespace Cryptopals.Fault66IndexedPrefixCausality

open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66PrefixChildPartition

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem host_trace_take_eq_of_prior_keys
    (frames : List Nat → SourceFrame)
    (first second : List Nat → Fin (order - 1))
    (outputs : World)
    (remaining : Nat) (start : List Nat) (count : Nat)
    (bounded : count ≤ remaining)
    (same : ∀ history,
      history.length < start.length + count →
        first history = second history) :
    (hostTrace frames first outputs remaining start).take count =
      (hostTrace frames second outputs remaining start).take count := by
  induction remaining generalizing start count with
  | zero =>
      have countZero : count = 0 := Nat.eq_zero_of_le_zero bounded
      subst count
      simp
  | succ previous ih =>
      cases count with
      | zero => simp
      | succ shorter =>
          have atStart : first start = second start :=
            same start (by omega)
          let index := hostIndex (frames start) (first start) outputs
          have sameIndex : index =
              hostIndex (frames start) (second start) outputs := by
            simp only [index, atStart]
          have sameTail : ∀ history,
              history.length < (start ++ [index.val]).length + shorter →
                first history = second history := by
            intro history inside
            apply same history
            simp only [List.length_append, List.length_singleton] at inside
            omega
          have tail := ih (start ++ [index.val]) shorter
            (by omega) sameTail
          simpa only [hostTrace, sameIndex, List.take_succ_cons, index]
            using congrArg (List.cons index.val) tail

theorem indexed_trace_take_eq_of_prior_slots {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Fin 123)
    (count : Nat) (bounded : count ≤ attempts)
    (same : ∀ trial : Fin attempts,
      trial.val < count →
        sampledKey (first (slot stage trial) run) =
          sampledKey (second (slot stage trial) run)) :
    (indexedTrace frames first worlds run stage).take count =
      (indexedTrace frames second worlds run stage).take count := by
  unfold indexedTrace
  apply host_trace_take_eq_of_prior_keys
    (frames stage) (sampledKeys first run stage)
    (sampledKeys second run stage) (worlds run)
    attempts [] count bounded
  intro history inside
  have trialBound : history.length < attempts := by
    simp only [List.length_nil, Nat.zero_add] at inside
    omega
  have earlier : history.length < count := by
    simpa only [List.length_nil, Nat.zero_add] using inside
  simp only [sampledKeys, trialBound, dite_true]
  exact same ⟨history.length, trialBound⟩ earlier

theorem prefix_event_iff_take {Ω : Type*}
    (trace : Ω → List Nat) (run : Ω) (history : List Nat) :
    run ∈ prefixEvent trace history ↔
      (trace run).take history.length = history := by
  constructor
  · rintro ⟨suffix, same⟩
    rw [same]
    simp
  · intro same
    refine ⟨(trace run).drop history.length, ?_⟩
    calc
      trace run = (trace run).take history.length ++
          (trace run).drop history.length :=
        (List.take_append_drop history.length (trace run)).symm
      _ = history ++ (trace run).drop history.length := by
        rw [same]

theorem indexed_prefix_event_iff_of_prior_slots {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (first second : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Fin 123)
    (history : List Nat) (bounded : history.length ≤ attempts)
    (same : ∀ trial : Fin attempts,
      trial.val < history.length →
        sampledKey (first (slot stage trial) run) =
          sampledKey (second (slot stage trial) run)) :
    run ∈ prefixEvent
      (fun sample => indexedTrace frames first worlds sample stage) history ↔
    run ∈ prefixEvent
      (fun sample => indexedTrace frames second worlds sample stage) history := by
  have takeEq := indexed_trace_take_eq_of_prior_slots
    frames first second worlds run stage history.length bounded same
  constructor
  · intro reached
    apply (prefix_event_iff_take
      (fun sample => indexedTrace frames second worlds sample stage)
      run history).2
    rw [← takeEq]
    exact (prefix_event_iff_take
      (fun sample => indexedTrace frames first worlds sample stage)
      run history).1 reached
  · intro reached
    apply (prefix_event_iff_take
      (fun sample => indexedTrace frames first worlds sample stage)
      run history).2
    rw [takeEq]
    exact (prefix_event_iff_take
      (fun sample => indexedTrace frames second worlds sample stage)
      run history).1 reached

end Cryptopals.Fault66IndexedPrefixCausality
