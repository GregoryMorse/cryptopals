import Timing32SourceRoundAtoms
import Timing32BinomialLaw

namespace Cryptopals.NoisyTimingBudget

open ProbabilityTheory MeasureTheory
open scoped unitInterval ProbabilityTheory

local instance : Zero Prop := ⟨False⟩
local instance : One Prop := ⟨True⟩

theorem lower_atom_event_real :
    (uniformOn (Set.univ : Set TimingPairAtom)).real
      {atom | timingPairAtomSample atom ∈ lowerTailEvent} =
        (lowerModelP : ℝ) := by
  rw [measureReal_def, lower_tail_atom_uniform_exact]
  norm_num [lowerModelP, exactLowerOnePairTail]


theorem upper_atom_event_real :
    (uniformOn (Set.univ : Set TimingPairAtom)).real
      {atom | timingPairAtomSample atom ∈ upperTailEvent} =
        (upperModelP : ℝ) := by
  rw [measureReal_def, upper_tail_atom_uniform_exact]
  norm_num [upperModelP, exactUpperOnePairTail]


def lowerAtomBad (atom : TimingPairAtom) : Prop :=
  timingPairAtomSample atom ∈ lowerTailEvent


def upperAtomBad (atom : TimingPairAtom) : Prop :=
  timingPairAtomSample atom ∈ upperTailEvent


set_option maxRecDepth 4096 in
set_option linter.constructorNameAsVariable false in
theorem lower_atom_bad_bernoulli :
    HasLaw lowerAtomBad (Ber(True, False, lowerModelP))
      (uniformOn (Set.univ : Set TimingPairAtom)) := by
  let event : Set TimingPairAtom := {atom | lowerAtomBad atom}
  have eventMeas : MeasurableSet event :=
    (Set.finite_univ.subset (Set.subset_univ _)).measurableSet
  have pEq : (⟨(uniformOn (Set.univ : Set TimingPairAtom)).real event,
      by simp⟩ : unitInterval) = lowerModelP := by
    apply Subtype.ext
    exact lower_atom_event_real
  have law := hasLaw_indicator_one_bernoulliMeasure
    (P := uniformOn (Set.univ : Set TimingPairAtom))
    (M := Prop) eventMeas.nullMeasurableSet
  have functionEq : event.indicator (1 : TimingPairAtom → Prop) =
      lowerAtomBad := by
    funext atom
    apply propext
    by_cases member : lowerAtomBad atom <;>
      simp [event, Set.indicator, member,
        show (1 : Prop) = True from rfl,
        show (0 : Prop) = False from rfl]
  rw [functionEq, pEq] at law
  exact law


set_option maxRecDepth 4096 in
set_option linter.constructorNameAsVariable false in
theorem upper_atom_bad_bernoulli :
    HasLaw upperAtomBad (Ber(True, False, upperModelP))
      (uniformOn (Set.univ : Set TimingPairAtom)) := by
  let event : Set TimingPairAtom := {atom | upperAtomBad atom}
  have eventMeas : MeasurableSet event :=
    (Set.finite_univ.subset (Set.subset_univ _)).measurableSet
  have pEq : (⟨(uniformOn (Set.univ : Set TimingPairAtom)).real event,
      by simp⟩ : unitInterval) = upperModelP := by
    apply Subtype.ext
    exact upper_atom_event_real
  have law := hasLaw_indicator_one_bernoulliMeasure
    (P := uniformOn (Set.univ : Set TimingPairAtom))
    (M := Prop) eventMeas.nullMeasurableSet
  have functionEq : event.indicator (1 : TimingPairAtom → Prop) =
      upperAtomBad := by
    funext atom
    apply propext
    by_cases member : upperAtomBad atom <;>
      simp [event, Set.indicator, member,
        show (1 : Prop) = True from rfl,
        show (0 : Prop) = False from rfl]
  rw [functionEq, pEq] at law
  exact law

end Cryptopals.NoisyTimingBudget
