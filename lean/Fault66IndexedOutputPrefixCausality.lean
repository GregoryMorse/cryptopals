import Fault66IndexedPriorQuerySet
import Fault66HostTraceQueryInvariance
import Fault66IndexedHostPremises
import Fault66IndexedPrefixCausality
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! For fixed earlier raw tables and supplied completed histories, the
current indexed trace prefix depends on the shared output function only at
the actual key-dependent prior query set. This deterministic statement is
one input to the finer reached-history output fiber; it does not yet prove
the complete earlier-stage reached event or a conditional output law. -/
namespace Cryptopals.Fault66IndexedOutputPrefixCausality

open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66HostTraceQueryInvariance
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66GlobalPriorPairs
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IndexedPrefixCausality

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev RawSource := Fin requests → RawTable

theorem host_trace_take_of_bounded
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (outputs : World)
    (remaining : Nat) (start : List Nat) (count : Nat)
    (bounded : count ≤ remaining) :
    (hostTrace frames keys outputs remaining start).take count =
      hostTrace frames keys outputs count start := by
  induction remaining generalizing start count with
  | zero =>
      have countZero : count = 0 := Nat.eq_zero_of_le_zero bounded
      subst count
      rfl
  | succ previous ih =>
      cases count with
      | zero => simp [hostTrace]
      | succ shorter =>
          let index := hostIndex (frames start) (keys start) outputs
          have tail := ih (start ++ [index.val]) shorter (by omega)
          simpa only [hostTrace, List.take_succ_cons, index] using
            congrArg (List.cons index.val) tail

theorem indexed_current_prefix_iff_of_prior_query_outputs
    (templates : Fin 123 → List Nat → SourceFrame)
    (raw : RawSource)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts)
    (first second : World)
    (agree : ∀ input ∈ priorQuerySet templates stage history.length
      completed history (priorRawView stage history.length raw),
      first input = second input) :
    let keys := sourceKeys raw
    let frames := globalFrames templates keys completed completedBound
    (hostTrace (frames stage) (keys stage) first attempts []).take
        history.length = history ↔
      (hostTrace (frames stage) (keys stage) second attempts []).take
        history.length = history := by
  intro keys frames
  have priorEq :
      globalPrior frames keys completed stage history =
        priorQuerySet templates stage history.length completed history
          (priorRawView stage history.length raw) := by
    calc
      _ = globalPrior templates keys completed stage history := by
        simpa only [frames] using
          global_prior_global_frames_eq templates keys completed
            completedBound stage history
      _ = priorQuerySet templates stage history.length completed history
            (priorRawView stage history.length raw) := by
        simpa only [keys] using
          global_prior_factors_through_prior_raw_view
            templates raw stage history.length bounded
            completed completedBound history (Nat.le_refl _)
  have traceEq :=
    fixed_trace_event_determined_by_global_prior
      frames keys completed stage history history.length
      first second (by
        intro input member
        apply agree input
        rw [← priorEq]
        exact member)
  rw [host_trace_take_of_bounded (frames stage) (keys stage)
    first attempts [] history.length bounded]
  rw [host_trace_take_of_bounded (frames stage) (keys stage)
    second attempts [] history.length bounded]
  exact traceEq

theorem indexed_current_prefix_iff_of_prior_raw_and_outputs
    (templates : Fin 123 → List Nat → SourceFrame)
    (firstRaw secondRaw : RawSource)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts)
    (samePrior : priorRawView stage history.length firstRaw =
      priorRawView stage history.length secondRaw)
    (firstWorld secondWorld : World)
    (agree : ∀ input ∈ priorQuerySet templates stage history.length
      completed history (priorRawView stage history.length firstRaw),
      firstWorld input = secondWorld input) :
    let firstKeys := sourceKeys firstRaw
    let secondKeys := sourceKeys secondRaw
    let frames := globalFrames templates firstKeys completed completedBound
    (hostTrace (frames stage) (firstKeys stage) firstWorld attempts []).take
        history.length = history ↔
      (hostTrace (frames stage) (secondKeys stage) secondWorld attempts []).take
        history.length = history := by
  intro firstKeys secondKeys frames
  have sameRaw : ∀ sourceSlot : Fin requests,
      sourceSlot.val < stage.val * attempts + history.length →
        firstRaw sourceSlot = secondRaw sourceSlot := by
    intro sourceSlot before
    exact congrFun samePrior ⟨sourceSlot, before⟩
  have sameKeys : ∀ candidateHistory : List Nat,
      candidateHistory.length < history.length →
        firstKeys stage candidateHistory =
          secondKeys stage candidateHistory := by
    intro candidateHistory inside
    have prefixBound : candidateHistory.length < attempts := by omega
    have before :
        (slot stage ⟨candidateHistory.length, prefixBound⟩).val <
          stage.val * attempts + history.length := by
      change stage.val * attempts + candidateHistory.length <
        stage.val * attempts + history.length
      omega
    exact source_keys_eq_of_prior_raw firstRaw secondRaw stage candidateHistory
      prefixBound (stage.val * attempts + history.length)
      before sameRaw
  have worldEq :
      (hostTrace (frames stage) (firstKeys stage) firstWorld
        attempts []).take history.length = history ↔
      (hostTrace (frames stage) (firstKeys stage) secondWorld
        attempts []).take history.length = history := by
    simpa only [firstKeys, frames] using
      indexed_current_prefix_iff_of_prior_query_outputs
        templates firstRaw completed completedBound stage history
        bounded firstWorld secondWorld agree
  have keyTake :
      (hostTrace (frames stage) (firstKeys stage) secondWorld
        attempts []).take history.length =
      (hostTrace (frames stage) (secondKeys stage) secondWorld
        attempts []).take history.length := by
    apply host_trace_take_eq_of_prior_keys
      (frames stage) (firstKeys stage) (secondKeys stage)
      secondWorld attempts [] history.length bounded
    intro candidateHistory inside
    exact sameKeys candidateHistory
      (by simpa only [List.length_nil, Nat.zero_add] using inside)
  exact worldEq.trans (by rw [keyTake])

end Cryptopals.Fault66IndexedOutputPrefixCausality
