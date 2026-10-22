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

def timingPairAtomEvent (event : Finset ((ℕ × ℕ) × (Σ _ : ℕ, ℕ))) :
    Finset TimingPairAtom :=
  Finset.univ.filter fun atom => timingPairAtomSample atom ∈ event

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

end Cryptopals.NoisyTimingBudget
