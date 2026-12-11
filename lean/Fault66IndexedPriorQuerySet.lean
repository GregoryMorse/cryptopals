import Fault66DirectSampledTrace
import Fault66GlobalPriorPairs
import Fault66GlobalPriorFrames
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! On an indexed reached history, the actual earlier reserved raw tables fix
the sampled keys at every previously proposed input. Consequently the
key-dependent global prior query set is a function of the earlier raw tables
and the supplied completed histories. This is a deterministic source-specific
part of the reached-history fiber; fixing revealed output values is separate. -/
namespace Cryptopals.Fault66IndexedPriorQuerySet

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66GlobalPriorPairs
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66ProposedHistoryPairs

private abbrev order : Nat := challenge60Order
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev RawSource := Fin requests → RawTable

def PriorSlot (stage : Fin 123) (count : Nat) :=
  {sourceSlot : Fin requests //
    sourceSlot.val < stage.val * attempts + count}

def priorRawView (stage : Fin 123) (count : Nat)
    (raw : RawSource) : PriorSlot stage count → RawTable :=
  fun sourceSlot => raw sourceSlot.val

noncomputable def sourceKeys (raw : RawSource) :
    Fin 123 → List Nat → Fin (order - 1) :=
  sampledKeys (fun sourceSlot (_ : Unit) => raw sourceSlot) ()

theorem source_keys_eq_of_prior_raw
    (first second : RawSource) (stage : Fin 123)
    (history : List Nat) (bounded : history.length < attempts)
    (cutoff : Nat)
    (before : (slot stage ⟨history.length, bounded⟩).val < cutoff)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < cutoff →
        first sourceSlot = second sourceSlot) :
    sourceKeys first stage history =
      sourceKeys second stage history := by
  unfold sourceKeys
  rw [sampled_keys_at (fun sourceSlot (_ : Unit) => first sourceSlot)
      () stage history bounded,
    sampled_keys_at (fun sourceSlot (_ : Unit) => second sourceSlot)
      () stage history bounded]
  exact congrArg sampledKey
    (same (slot stage ⟨history.length, bounded⟩) before)

theorem history_pairs_eq_of_prior_raw
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : RawSource) (stage : Fin 123)
    (history : List Nat) (bounded : history.length ≤ attempts)
    (cutoff : Nat)
    (before : ∀ index : Nat, index < history.length →
      ∀ within : (history.take index).length < attempts,
        (slot stage ⟨(history.take index).length, within⟩).val < cutoff)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < cutoff →
        first sourceSlot = second sourceSlot) :
    historyPairs (frames stage) (sourceKeys first stage) history =
      historyPairs (frames stage) (sourceKeys second stage) history := by
  classical
  unfold historyPairs
  apply Finset.biUnion_congr rfl
  intro index member
  have indexBound : index < history.length := Finset.mem_range.mp member
  have takeBound : (history.take index).length < attempts := by
    have takeLe : (history.take index).length ≤ index :=
      List.length_take_le index history
    omega
  rw [source_keys_eq_of_prior_raw first second stage
    (history.take index) takeBound cutoff
    (before index indexBound takeBound) same]

theorem global_prior_eq_of_prior_raw
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : RawSource) (stage : Fin 123)
    (count : Nat) (countBound : count ≤ attempts)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (history : List Nat) (historyBound : history.length ≤ count)
    (same : ∀ sourceSlot : Fin requests,
      sourceSlot.val < stage.val * attempts + count →
        first sourceSlot = second sourceSlot) :
    globalPrior frames (sourceKeys first) completed stage history =
      globalPrior frames (sourceKeys second) completed stage history := by
  classical
  unfold globalPrior
  apply congrArg₂ (fun a b => a ∪ b)
  · unfold previousStagePairs
    apply Finset.biUnion_congr rfl
    intro previous member
    have earlier : previous.val < stage.val :=
      (Finset.mem_filter.mp member).2
    apply history_pairs_eq_of_prior_raw frames first second previous
      (completed previous) (completedBound previous)
      (stage.val * attempts + count)
    · intro index indexBound within
      have prior : (slot previous
          ⟨((completed previous).take index).length, within⟩).val <
          stage.val * attempts := by
        change previous.val * attempts +
          ((completed previous).take index).length <
            stage.val * attempts
        calc
          previous.val * attempts +
              ((completed previous).take index).length <
              previous.val * attempts + attempts :=
            Nat.add_lt_add_left within _
          _ = (previous.val + 1) * attempts := by ring
          _ ≤ stage.val * attempts :=
            Nat.mul_le_mul_right attempts (by omega)
      exact lt_of_lt_of_le prior (Nat.le_add_right _ _)
    · exact same
  · apply history_pairs_eq_of_prior_raw frames first second stage
      history (historyBound.trans countBound)
      (stage.val * attempts + count)
    · intro index indexBound within
      have takeLe : (history.take index).length ≤ index :=
        List.length_take_le index history
      change stage.val * attempts + (history.take index).length <
        stage.val * attempts + count
      omega
    · exact same

theorem global_prior_eq_of_prior_view
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (first second : RawSource) (stage : Fin 123)
    (count : Nat) (countBound : count ≤ attempts)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (history : List Nat) (historyBound : history.length ≤ count)
    (same : priorRawView stage count first =
      priorRawView stage count second) :
    globalPrior frames (sourceKeys first) completed stage history =
      globalPrior frames (sourceKeys second) completed stage history := by
  apply global_prior_eq_of_prior_raw frames first second stage count
    countBound completed completedBound history historyBound
  intro sourceSlot before
  exact congrFun same ⟨sourceSlot, before⟩

def extendPriorRaw (stage : Fin 123) (count : Nat)
    (view : PriorSlot stage count → RawTable) : RawSource :=
  fun sourceSlot =>
    if before : sourceSlot.val < stage.val * attempts + count then
      view ⟨sourceSlot, before⟩
    else fun _ => 0

theorem prior_raw_view_extend (stage : Fin 123) (count : Nat)
    (view : PriorSlot stage count → RawTable) :
    priorRawView stage count (extendPriorRaw stage count view) =
      view := by
  funext sourceSlot
  have same : (⟨sourceSlot.val, sourceSlot.property⟩ :
      PriorSlot stage count) = sourceSlot :=
    Subtype.eta sourceSlot sourceSlot.property
  simp [priorRawView, extendPriorRaw, sourceSlot.property, same]

noncomputable def priorQuerySet
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (stage : Fin 123) (count : Nat)
    (completed : Fin 123 → List Nat)
    (history : List Nat)
    (view : PriorSlot stage count → RawTable) :=
  globalPrior frames
    (sourceKeys (extendPriorRaw stage count view))
    completed stage history

theorem global_prior_factors_through_prior_raw_view
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (raw : RawSource) (stage : Fin 123)
    (count : Nat) (countBound : count ≤ attempts)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (history : List Nat) (historyBound : history.length ≤ count) :
    globalPrior frames (sourceKeys raw) completed stage history =
      priorQuerySet frames stage count completed history
        (priorRawView stage count raw) := by
  unfold priorQuerySet
  apply global_prior_eq_of_prior_view frames raw
    (extendPriorRaw stage count (priorRawView stage count raw))
    stage count countBound completed completedBound history historyBound
  exact (prior_raw_view_extend stage count
    (priorRawView stage count raw)).symm

theorem indexed_global_frame_prior_factors
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (raw : RawSource) (stage : Fin 123)
    (count : Nat) (countBound : count ≤ attempts)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (history : List Nat) (historyBound : history.length ≤ count) :
    (globalFrames templates (sourceKeys raw) completed
      completedBound stage history).prior =
      priorQuerySet templates stage count completed history
        (priorRawView stage count raw) := by
  rw [global_frames_prior_eq templates (sourceKeys raw) completed
    completedBound stage history (historyBound.trans countBound)]
  exact global_prior_factors_through_prior_raw_view
    templates raw stage count countBound completed completedBound
    history historyBound

end Cryptopals.Fault66IndexedPriorQuerySet
