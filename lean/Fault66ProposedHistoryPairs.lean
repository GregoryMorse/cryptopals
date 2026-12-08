import Fault66SourceTrialBridge
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Build the conservative prior pair set from every earlier proposed
candidate input. This includes pairs the host may not have queried, which
only makes later freshness harder to satisfy. Its size fits the already
certified collision budget on every bounded history. -/
namespace Cryptopals.Fault66ProposedHistoryPairs

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66SourcePairEnvelope
open Cryptopals.Fault66SourceTrialBridge

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point

noncomputable def proposedInputs (frame : SourceFrame)
    (key : Fin (order - 1)) : Finset (Point × Point) :=
  (proposedPairs frame.known (fullBits frame)).toFinset.image
    (fun test => inputPair test key)

theorem proposed_inputs_card_le (frame : SourceFrame)
    (key : Fin (order - 1)) :
    (proposedInputs frame key).card ≤ callsPerTrial := by
  classical
  calc
    (proposedInputs frame key).card ≤
        (proposedPairs frame.known (fullBits frame)).toFinset.card :=
      Finset.card_image_le
    _ ≤ callsPerTrial := proposed_pair_card_cap frame.known
      (fullBits frame) frame.knownLength frame.fullLength

noncomputable def historyPairs
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (history : List Nat) : Finset (Point × Point) :=
  (Finset.range history.length).biUnion
    (fun index => proposedInputs
      (frames (history.take index)) (keys (history.take index)))

theorem past_trial_pairs_in_history
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (history : List Nat) (index : Nat)
    (earlier : index < history.length) :
    proposedInputs (frames (history.take index))
      (keys (history.take index)) ⊆
        historyPairs frames keys history := by
  classical
  intro pair inTrial
  exact Finset.mem_biUnion.mpr
    ⟨index, Finset.mem_range.mpr earlier, inTrial⟩

theorem history_pairs_card_le
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (history : List Nat) :
    (historyPairs frames keys history).card ≤
      history.length * callsPerTrial := by
  classical
  calc
    (historyPairs frames keys history).card ≤
        ∑ index ∈ Finset.range history.length,
          (proposedInputs (frames (history.take index))
            (keys (history.take index))).card :=
      Finset.card_biUnion_le
    _ ≤ ∑ _index ∈ Finset.range history.length,
          callsPerTrial := by
      apply Finset.sum_le_sum
      intro index _
      exact proposed_inputs_card_le
        (frames (history.take index)) (keys (history.take index))
    _ = history.length * callsPerTrial := by simp

theorem bounded_history_prior_cap
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (history : List Nat)
    (bounded : history.length ≤ allocatedTrials) :
    (historyPairs frames keys history).card ≤
      allocatedTrials * callsPerTrial := by
  exact (history_pairs_card_le frames keys history).trans
    (Nat.mul_le_mul_right callsPerTrial bounded)

end Cryptopals.Fault66ProposedHistoryPairs
