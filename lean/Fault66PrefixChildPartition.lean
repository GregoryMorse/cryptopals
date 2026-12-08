import Fault66FreshGoodMassLaw
import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! A realized choice tape gives a genuine prefix partition. This removes
the aggregate child-mass premise from the source law once `reached` is
defined by the tape; only event measurability is required. -/
namespace Cryptopals.Fault66PrefixChildPartition

open MeasureTheory
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectWeightedStageEvent
open Cryptopals.Fault66FreshGoodMassLaw
open Cryptopals.Fault66SourceTrialBridge

def prefixEvent {Ω : Type*} (trace : Ω → List Nat)
    (history : List Nat) : Set Ω :=
  {ω | ∃ suffix, trace ω = history ++ suffix}

theorem child_prefix_disjoint {Ω : Type*}
    (trace : Ω → List Nat) (history : List Nat) (n : Nat) :
    Pairwise (fun first second : Fin n =>
      Disjoint (prefixEvent trace (history ++ [first.val]))
        (prefixEvent trace (history ++ [second.val]))) := by
  intro first second different
  apply Set.disjoint_left.mpr
  intro ω hFirst hSecond
  obtain ⟨tailFirst, eqFirst⟩ := hFirst
  obtain ⟨tailSecond, eqSecond⟩ := hSecond
  have equalTails : first.val :: tailFirst =
      second.val :: tailSecond := by
    apply List.append_cancel_left
    simpa only [List.append_assoc, List.singleton_append] using
      eqFirst.symm.trans eqSecond
  have equalHeads : first.val = second.val := by
    have heads := congrArg List.head? equalTails
    simpa using heads
  exact different (Fin.ext equalHeads)

theorem child_prefix_mass_at_most_parent
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsFiniteMeasure P]
    (trace : Ω → List Nat)
    (history : List Nat) (n : Nat)
    (measurable : ∀ choice : Fin n,
      MeasurableSet (prefixEvent trace (history ++ [choice.val]))) :
    (∑ choice : Fin n,
      P.real (prefixEvent trace (history ++ [choice.val]))) ≤
        P.real (prefixEvent trace history) := by
  have unionSubset :
      (⋃ choice : Fin n,
        prefixEvent trace (history ++ [choice.val])) ⊆
          prefixEvent trace history := by
    intro ω member
    obtain ⟨choice, tail, equal⟩ := Set.mem_iUnion.mp member
    refine ⟨[choice.val] ++ tail, ?_⟩
    simpa only [List.append_assoc] using equal
  calc
    (∑ choice : Fin n,
      P.real (prefixEvent trace (history ++ [choice.val]))) =
        P.real (⋃ choice : Fin n,
          prefixEvent trace (history ++ [choice.val])) :=
            (measureReal_iUnion_fintype
              (child_prefix_disjoint trace history n) measurable).symm
    _ ≤ P.real (prefixEvent trace history) :=
      measureReal_mono unionSubset

theorem source_prefix_partition
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsFiniteMeasure P]
    (frames : List Nat → SourceFrame)
    (trace : Ω → List Nat)
    (measurable : ∀ history, ∀ choice : Fin (choices frames history),
      MeasurableSet (prefixEvent trace (history ++ [choice.val]))) :
    ∀ history,
      (∑ choice : Fin (choices frames history),
        P.real (prefixEvent trace (history ++ [choice.val]))) ≤
          P.real (prefixEvent trace history) := by
  intro history
  exact child_prefix_mass_at_most_parent P trace history
    (choices frames history) (measurable history)

theorem source_prefix_weighted
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsFiniteMeasure P]
    (frames : List Nat → SourceFrame) (trace : Ω → List Nat)
    (measurable : ∀ history, ∀ choice : Fin (choices frames history),
      MeasurableSet (prefixEvent trace (history ++ [choice.val])))
    (freshGood : ∀ history,
      history.length <
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage →
      ∀ choice : Fin (choices frames history),
      keep frames history choice.val = false →
        P.real (prefixEvent trace (history ++ [choice.val])) ≥
          P.real (prefixEvent trace history) /
            (choices frames history : ℝ)) :
    WeightedLaw P frames (prefixEvent trace) := by
  apply weighted_of_fresh_good_mass P frames (prefixEvent trace)
  · intro history _
    exact source_prefix_partition P frames trace measurable history
  · exact freshGood

theorem source_prefix_weighted_of_good_total
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsFiniteMeasure P]
    (frames : List Nat → SourceFrame) (trace : Ω → List Nat)
    (measurable : ∀ history, ∀ choice : Fin (choices frames history),
      MeasurableSet (prefixEvent trace (history ++ [choice.val])))
    (goodTotal : ∀ history,
      history.length <
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage →
      P.real (prefixEvent trace history) / 4097 ≤
        ∑ choice : Fin (choices frames history),
          if keep frames history choice.val then 0 else
            P.real (prefixEvent trace (history ++ [choice.val]))) :
    WeightedLaw P frames (prefixEvent trace) := by
  apply weighted_of_good_total_mass P frames (prefixEvent trace)
  · intro history _
    exact source_prefix_partition P frames trace measurable history
  · exact goodTotal

theorem trace_terminal {Ω : Type*}
    (trace : Ω → List Nat) (ω : Ω) :
    ω ∈ prefixEvent trace (trace ω) := by
  exact ⟨[], by simp⟩

end Cryptopals.Fault66PrefixChildPartition
