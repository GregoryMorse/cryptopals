import Timing32FiniteTail
import Timing32SourcePair
import Mathlib.Probability.UniformOn

/-! A compact bridge from four bounded noise words to the exact finite
one-pair timing sample space, without enumerating its elements. -/
namespace Cryptopals.NoisyTimingBudget

open Finset ProbabilityTheory

theorem timing_pair_space_mem_iff (a b u v : ℕ) :
    ((⟨a, b⟩, ⟨u, v⟩) : (ℕ × ℕ) × (Σ _ : ℕ, ℕ)) ∈ timingPairSpace ↔
      a < 19 ∧ b < 19 ∧ u < 8001 ∧ v < 8001 := by
  simp [timingPairSpace, outlierPairSpace, jitterPairSpace]
  tauto

abbrev TimingPairAtom := (Fin 19 × Fin 19) × (Fin 8001 × Fin 8001)

def timingPairAtomSample (atom : TimingPairAtom) :
    (ℕ × ℕ) × (Σ _ : ℕ, ℕ) :=
  ⟨⟨atom.1.1.val, atom.1.2.val⟩,
    ⟨atom.2.1.val, atom.2.2.val⟩⟩

set_option linter.constructorNameAsVariable false in
noncomputable def timingPairAtomEquiv :
    TimingPairAtom ≃ {sample // sample ∈ timingPairSpace} where
  toFun atom := ⟨timingPairAtomSample atom, by
    simp [timingPairAtomSample, timingPairSpace,
      outlierPairSpace, jitterPairSpace]⟩
  invFun sample := by
    rcases sample with ⟨⟨⟨a, b⟩, ⟨u, v⟩⟩, inside⟩
    rw [timing_pair_space_mem_iff] at inside
    have bounds := inside
    exact ⟨⟨⟨a, bounds.1⟩, ⟨b, bounds.2.1⟩⟩,
      ⟨⟨u, bounds.2.2.1⟩, ⟨v, bounds.2.2.2⟩⟩⟩
  left_inv := by
    intro ⟨⟨a, b⟩, ⟨u, v⟩⟩
    rfl
  right_inv := by
    intro ⟨⟨⟨a, b⟩, ⟨u, v⟩⟩, inside⟩
    apply Subtype.ext
    rfl

theorem timing_pair_atom_card :
    Fintype.card TimingPairAtom = timingPairSpace.card := by
  rw [Fintype.card_congr timingPairAtomEquiv]
  exact Fintype.card_coe timingPairSpace

/-- A finite-space equivalence transports the count of any contained event.
Keeping this lemma abstract avoids elaborating the large concrete sample space
while constructing an inverse for a tail-event member. -/
private theorem card_pullback_finite_subset
    {α β : Type} [Fintype α] [DecidableEq α] [DecidableEq β]
    (space event : Finset β) (contained : event ⊆ space)
    (equiv : α ≃ {sample // sample ∈ space}) :
    (Finset.univ.filter fun atom : α => (equiv atom).val ∈ event).card =
      event.card := by
  apply Finset.card_bij (fun atom _ => (equiv atom).val)
  · intro atom member
    exact (Finset.mem_filter.mp member).2
  · intro atom₁ member₁ atom₂ member₂ equal
    exact equiv.injective (Subtype.ext equal)
  · intro sample member
    refine ⟨equiv.symm ⟨sample, contained member⟩, ?_, ?_⟩
    · simpa using member
    · simp


def timingPairAtomEvent (event : Finset ((ℕ × ℕ) × (Σ _ : ℕ, ℕ))) :
    Finset TimingPairAtom :=
  Finset.univ.filter fun atom => timingPairAtomSample atom ∈ event


theorem timing_pair_atom_event_card
    (event : Finset ((ℕ × ℕ) × (Σ _ : ℕ, ℕ)))
    (contained : event ⊆ timingPairSpace) :
    (timingPairAtomEvent event).card = event.card := by
  exact card_pullback_finite_subset timingPairSpace event contained
    timingPairAtomEquiv

theorem timing_pair_atom_uniform_event
    (event : Finset ((ℕ × ℕ) × (Σ _ : ℕ, ℕ))) :
    uniformOn (Set.univ : Set TimingPairAtom)
      {atom | timingPairAtomSample atom ∈ event} =
      ((timingPairAtomEvent event).card : ENNReal) /
        timingPairSpace.card := by
  classical
  have eventSet : {atom | timingPairAtomSample atom ∈ event} =
      (timingPairAtomEvent event : Set TimingPairAtom) := by
    ext atom
    simp [timingPairAtomEvent]
  rw [eventSet]
  rw [show (Set.univ : Set TimingPairAtom) =
    ((Finset.univ : Finset TimingPairAtom) : Set _) by ext; simp]
  rw [uniformOn_apply_finset]
  simp only [Finset.univ_inter, Finset.card_univ]
  rw [timing_pair_atom_card]

theorem lower_tail_atom_card :
    (timingPairAtomEvent lowerTailEvent).card = 6075960018 := by
  have subset : lowerTailEvent ⊆ timingPairSpace := by
    classical
    simpa only [lowerTailEvent] using
      (Finset.filter_subset
        (s := timingPairSpace)
        (p := fun sample =>
          pairedNoise ((sample.2.1 : ℤ) - 4000)
            ((sample.2.2 : ℤ) - 4000)
            (outlierValue sample.1.1) (outlierValue sample.1.2) ≤ -2500))
  rw [timing_pair_atom_event_card lowerTailEvent subset]
  exact lower_tail_event_card


theorem upper_tail_atom_card :
    (timingPairAtomEvent upperTailEvent).card = 6065232093 := by
  have subset : upperTailEvent ⊆ timingPairSpace := by
    classical
    simpa only [upperTailEvent] using
      (Finset.filter_subset
        (s := timingPairSpace)
        (p := fun sample =>
          2500 ≤ pairedNoise ((sample.2.1 : ℤ) - 4000)
            ((sample.2.2 : ℤ) - 4000)
            (outlierValue sample.1.1) (outlierValue sample.1.2)))
  rw [timing_pair_atom_event_card upperTailEvent subset]
  exact upper_tail_event_card


theorem lower_tail_atom_uniform_exact :
    uniformOn (Set.univ : Set TimingPairAtom)
      {atom | timingPairAtomSample atom ∈ lowerTailEvent} =
        (6075960018 : ENNReal) / 23109776361 := by
  rw [timing_pair_atom_uniform_event, lower_tail_atom_card,
    timing_pair_space_card]
  norm_num


theorem upper_tail_atom_uniform_exact :
    uniformOn (Set.univ : Set TimingPairAtom)
      {atom | timingPairAtomSample atom ∈ upperTailEvent} =
        (6065232093 : ENNReal) / 23109776361 := by
  rw [timing_pair_atom_uniform_event, upper_tail_atom_card,
    timing_pair_space_card]
  norm_num


def sourcePairAtom (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    TimingPairAtom :=
  let candidate := sourceQuery position round slot ⟨0, by decide⟩
  let control := sourceQuery position round slot ⟨1, by decide⟩
  ⟨⟨sourceOutlier table candidate, sourceOutlier table control⟩,
    ⟨sourceJitter table candidate, sourceJitter table control⟩⟩

theorem source_pair_atom_sample_eq (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    timingPairAtomSample (sourcePairAtom table position round slot) =
      sourcePairSample table position round slot := by
  rfl


theorem source_pair_lower_atom_iff (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    sourcePairNoise table position round slot ≤ -2500 ↔
      timingPairAtomSample (sourcePairAtom table position round slot) ∈
        lowerTailEvent := by
  rw [source_pair_atom_sample_eq]
  exact source_pair_lower_iff table position round slot


theorem source_pair_upper_atom_iff (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    2500 ≤ sourcePairNoise table position round slot ↔
      timingPairAtomSample (sourcePairAtom table position round slot) ∈
        upperTailEvent := by
  rw [source_pair_atom_sample_eq]
  exact source_pair_upper_iff table position round slot

end Cryptopals.NoisyTimingBudget
