import Fault66HostChoiceKeyRecovery
import Fault66ProposedHistoryPairs
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! A common recorded choice prefix determines every scalar key used on
that prefix, and hence the proposed pair set computed from those choices.
The two output functions may differ away from the recorded prefix. -/
namespace Cryptopals.Fault66ObservedPriorPairs

open Cryptopals.Fault66HostChoiceKeyRecovery
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66ProposedHistoryPairs
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample

theorem reached_choice_at
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (world : World) (remaining : Nat)
    (history : List Nat)
    (reached : ∃ tail,
      hostTrace frames keys world remaining [] = history ++ tail)
    (index : Nat) (inside : index < history.length) :
    ∃ tail, hostTrace frames keys world remaining [] =
      history.take index ++ history[index] :: tail := by
  obtain ⟨suffix, same⟩ := reached
  refine ⟨history.drop (index + 1) ++ suffix, ?_⟩
  have split : history = history.take index ++
      history[index] :: history.drop (index + 1) := by
    calc
      history = history.take index ++ history.drop index :=
        (List.take_append_drop index history).symm
      _ = _ := by rw [List.drop_eq_getElem_cons inside]
  calc
    hostTrace frames keys world remaining [] = history ++ suffix := same
    _ = (history.take index ++
        history[index] :: history.drop (index + 1)) ++ suffix := by
      rw [← split]
    _ = history.take index ++
        history[index] :: (history.drop (index + 1) ++ suffix) := by
      simp only [List.append_assoc, List.cons_append]

theorem reached_history_keys_agree
    (frames : List Nat → SourceFrame)
    (firstKeys secondKeys : List Nat → Fin (order - 1))
    (firstWorld secondWorld : World) (remaining : Nat)
    (history : List Nat) (lengthBound : history.length ≤ remaining)
    (firstReached : ∃ tail,
      hostTrace frames firstKeys firstWorld remaining [] =
        history ++ tail)
    (secondReached : ∃ tail,
      hostTrace frames secondKeys secondWorld remaining [] =
        history ++ tail)
    (index : Nat) (inside : index < history.length) :
    firstKeys (history.take index) =
      secondKeys (history.take index) := by
  have short : (history.take index).length < remaining := by
    simp only [List.length_take]
    omega
  have firstAt := decoded_key_at_reached_choice frames firstKeys
    firstWorld remaining [] (history.take index) history[index]
    short (reached_choice_at frames firstKeys firstWorld remaining
      history firstReached index inside)
  have secondAt := decoded_key_at_reached_choice frames secondKeys
    secondWorld remaining [] (history.take index) history[index]
    short (reached_choice_at frames secondKeys secondWorld remaining
      history secondReached index inside)
  simpa using firstAt.symm.trans secondAt

theorem reached_history_pairs_agree
    (frames : List Nat → SourceFrame)
    (firstKeys secondKeys : List Nat → Fin (order - 1))
    (firstWorld secondWorld : World) (remaining : Nat)
    (history : List Nat) (lengthBound : history.length ≤ remaining)
    (firstReached : ∃ tail,
      hostTrace frames firstKeys firstWorld remaining [] =
        history ++ tail)
    (secondReached : ∃ tail,
      hostTrace frames secondKeys secondWorld remaining [] =
        history ++ tail) :
    historyPairs frames firstKeys history =
      historyPairs frames secondKeys history := by
  unfold historyPairs
  apply Finset.biUnion_congr rfl
  intro index inRange
  rw [reached_history_keys_agree frames firstKeys secondKeys
    firstWorld secondWorld remaining history lengthBound
    firstReached secondReached index (Finset.mem_range.mp inRange)]

end Cryptopals.Fault66ObservedPriorPairs
