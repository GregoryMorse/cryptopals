import Fault66PrefixChildPartition
import Fault66FreshGoodMassLaw
import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false
set_option Elab.async false

/-! Prefix-child partition within one fixed prior-state event. This is the
state-dependent-frame route needed by the adaptive stage budget. -/
namespace Cryptopals.Fault66StateRestrictedPrefix

open MeasureTheory
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectWeightedStageEvent
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66FreshGoodMassLaw

def statePrefix {Ω : Type*} (state : Set Ω)
    (trace : Ω → List Nat) (history : List Nat) : Set Ω :=
  state ∩ prefixEvent trace history

theorem state_prefix_child_mass_at_most_parent
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsFiniteMeasure P]
    (state : Set Ω) (stateMeasurable : MeasurableSet state)
    (trace : Ω → List Nat) (history : List Nat) (n : Nat)
    (measurable : ∀ choice : Fin n,
      MeasurableSet (prefixEvent trace (history ++ [choice.val]))) :
    (∑ choice : Fin n,
      P.real (statePrefix state trace (history ++ [choice.val]))) ≤
        P.real (statePrefix state trace history) := by
  have pairwise : Pairwise (fun first second : Fin n =>
      Disjoint (statePrefix state trace (history ++ [first.val]))
        (statePrefix state trace (history ++ [second.val]))) := by
    intro first second different
    apply Set.disjoint_left.mpr
    intro run inFirst inSecond
    exact (Set.disjoint_left.mp
      (child_prefix_disjoint trace history n different))
        inFirst.2 inSecond.2
  have measurableChild : ∀ choice : Fin n,
      MeasurableSet (statePrefix state trace
        (history ++ [choice.val])) := by
    intro choice
    exact stateMeasurable.inter (measurable choice)
  have unionSubset :
      (⋃ choice : Fin n,
        statePrefix state trace (history ++ [choice.val])) ⊆
          statePrefix state trace history := by
    intro run inside
    obtain ⟨choice, inChild⟩ := Set.mem_iUnion.mp inside
    refine ⟨inChild.1, ?_⟩
    obtain ⟨tail, equal⟩ := inChild.2
    refine ⟨[choice.val] ++ tail, ?_⟩
    simpa only [List.append_assoc] using equal
  calc
    (∑ choice : Fin n,
      P.real (statePrefix state trace (history ++ [choice.val]))) =
        P.real (⋃ choice : Fin n,
          statePrefix state trace (history ++ [choice.val])) :=
      (measureReal_iUnion_fintype pairwise measurableChild).symm
    _ ≤ P.real (statePrefix state trace history) :=
      measureReal_mono unionSubset

theorem state_prefix_weighted_of_good_total
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsFiniteMeasure P]
    (state : Set Ω) (stateMeasurable : MeasurableSet state)
    (frames : List Nat → Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (trace : Ω → List Nat)
    (measurable : ∀ history,
      ∀ choice : Fin (choices frames history),
      MeasurableSet (prefixEvent trace (history ++ [choice.val])))
    (goodTotal : ∀ history,
      history.length <
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage →
      P.real (statePrefix state trace history) / 4097 ≤
        ∑ choice : Fin (choices frames history),
          if keep frames history choice.val then 0 else
            P.real (statePrefix state trace
              (history ++ [choice.val]))) :
    WeightedLaw P frames (statePrefix state trace) := by
  apply weighted_of_good_total_mass P frames (statePrefix state trace)
  · intro history _
    exact state_prefix_child_mass_at_most_parent P state stateMeasurable
      trace history (choices frames history) (measurable history)
  · exact goodTotal

end Cryptopals.Fault66StateRestrictedPrefix
