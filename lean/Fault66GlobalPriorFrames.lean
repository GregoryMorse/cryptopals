import Fault66GlobalPriorPairs

set_option autoImplicit false
set_option Elab.async false

/-! Install the cross-stage proposed-input union as the `SourceFrame.prior`
field. Proposed inputs do not depend on that field, so the resulting frame
family is self-consistent without a recursive definition. -/
namespace Cryptopals.Fault66GlobalPriorFrames

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ProposedHistoryPairs
open Cryptopals.Fault66GlobalPriorPairs

private abbrev order : Nat := challenge60Order
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

noncomputable def withGlobalPrior
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat)
    (historyBound : history.length ≤ attempts) : SourceFrame :=
  { templates stage history with
    prior := globalPrior templates keys completed stage history
    priorCap := global_prior_cap templates keys completed stage history
      completedBound historyBound }

noncomputable def globalFrames
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts) :
    Fin 123 → List Nat → SourceFrame :=
  fun stage history =>
    if historyBound : history.length ≤ attempts then
      withGlobalPrior templates keys completed completedBound
        stage history historyBound
    else templates stage history

theorem global_frames_prior_eq
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat)
    (historyBound : history.length ≤ attempts) :
    (globalFrames templates keys completed completedBound
      stage history).prior =
        globalPrior templates keys completed stage history := by
  simp [globalFrames, historyBound, withGlobalPrior]

theorem global_frames_known_eq
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat) :
    (globalFrames templates keys completed completedBound
      stage history).known = (templates stage history).known := by
  by_cases historyBound : history.length ≤ attempts
  · simp [globalFrames, historyBound, withGlobalPrior]
  · simp [globalFrames, historyBound]

theorem global_frames_full_bits_eq
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat) :
    fullBits (globalFrames templates keys completed completedBound
      stage history) = fullBits (templates stage history) := by
  by_cases historyBound : history.length ≤ attempts
  · simp [globalFrames, historyBound, withGlobalPrior, fullBits]
  · simp [globalFrames, historyBound]

theorem global_frames_preserve_host_bits
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (secretBits : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = secretBits.take stage.val)
    (templateBits : ∀ (stage : Fin 123) history,
      secretBits = fullBits (templates stage history)) :
    (∀ (stage : Fin 123) history,
      (globalFrames templates keys completed completedBound
        stage history).known = secretBits.take stage.val) ∧
    (∀ (stage : Fin 123) history,
      secretBits = fullBits
        (globalFrames templates keys completed completedBound
          stage history)) := by
  constructor
  · intro stage history
    rw [global_frames_known_eq]
    exact templateKnown stage history
  · intro stage history
    rw [global_frames_full_bits_eq]
    exact templateBits stage history

theorem proposed_inputs_global_frames_eq
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat)
    (key : Fin (order - 1)) :
    proposedInputs (globalFrames templates keys completed completedBound
      stage history) key = proposedInputs (templates stage history) key := by
  by_cases historyBound : history.length ≤ attempts
  · simp [globalFrames, historyBound, withGlobalPrior,
      proposedInputs, fullBits]
  · simp [globalFrames, historyBound]

theorem history_pairs_global_frames_eq
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat) :
    historyPairs
      (globalFrames templates keys completed completedBound stage)
      (keys stage) history =
        historyPairs (templates stage) (keys stage) history := by
  classical
  unfold historyPairs
  apply Finset.biUnion_congr rfl
  intro index _
  exact proposed_inputs_global_frames_eq templates keys completed
    completedBound stage (history.take index) (keys stage (history.take index))

theorem global_prior_global_frames_eq
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat) :
    globalPrior
      (globalFrames templates keys completed completedBound)
      keys completed stage history =
        globalPrior templates keys completed stage history := by
  classical
  unfold globalPrior previousStagePairs
  congr 1
  · apply Finset.biUnion_congr rfl
    intro previous _
    exact history_pairs_global_frames_eq templates keys completed
      completedBound previous (completed previous)
  · exact history_pairs_global_frames_eq templates keys completed
      completedBound stage history

theorem global_frames_prior_self
    (templates : Fin 123 → List Nat → SourceFrame)
    (keys : Fin 123 → List Nat → Fin (order - 1))
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat)
    (historyBound : history.length ≤ attempts) :
    (globalFrames templates keys completed completedBound
      stage history).prior =
        globalPrior
          (globalFrames templates keys completed completedBound)
          keys completed stage history := by
  rw [global_frames_prior_eq templates keys completed completedBound
    stage history historyBound]
  exact (global_prior_global_frames_eq templates keys completed
    completedBound stage history).symm

end Cryptopals.Fault66GlobalPriorFrames
