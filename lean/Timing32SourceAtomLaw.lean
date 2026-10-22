import Timing32PairBridge
import Timing32SourceStreams

/-! The four accepted source words for one candidate/control comparison,
ordered as (candidate/control, jitter/outlier), form the typed pair atom. -/
namespace Cryptopals.NoisyTimingBudget

open ProbabilityTheory


private theorem finite_uniform_equiv_hasLaw
    {α β : Type} [Fintype α] [Fintype β]
    [MeasurableSpace α] [MeasurableSpace β]
    [MeasurableSingletonClass α] [MeasurableSingletonClass β]
    (equiv : α ≃ β) (measurable : Measurable equiv) :
    HasLaw equiv (uniformOn (Set.univ : Set β))
      (uniformOn (Set.univ : Set α)) := by
  refine ⟨measurable.aemeasurable, ?_⟩
  apply MeasureTheory.Measure.ext_of_singleton
  intro b
  rw [MeasureTheory.Measure.map_apply measurable (measurableSet_singleton b)]
  have preimage : equiv ⁻¹' {b} = {equiv.symm b} := by
    ext a
    exact equiv.eq_symm_apply.symm
  rw [preimage, uniformOn_univ, uniformOn_univ]
  simp only [MeasureTheory.Measure.count_singleton]
  rw [Fintype.card_congr equiv]

abbrev SourcePairFourTable (position : Fin 20) (round : Fin 1025)
    (slot : Fin 256) :=
  ∀ sideWord : Fin 2 × Fin 2,
    Fin (sourceWideBound (sourcePairWordDraw position round slot sideWord))


def sourcePairFourTable (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    SourcePairFourTable position round slot :=
  fun sideWord => table (sourcePairWordDraw position round slot sideWord)


theorem source_pair_four_table_law (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256) :
    HasLaw (fun table : SourceResidueTable =>
      sourcePairFourTable table position round slot)
      (uniformOn (Set.univ : Set (SourcePairFourTable position round slot)))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have law := source_pair_four_law position round slot
  rw [← bounded_uniform_table_is_pi
    (fun sideWord : Fin 2 × Fin 2 =>
      sourceWideBound (sourcePairWordDraw position round slot sideWord))] at law
  exact law


theorem source_pair_four_jitter_bound (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256) (side : Fin 2) :
    sourceWideBound
      (sourcePairWordDraw position round slot (side, ⟨0, by decide⟩)) =
        8001 := by
  simpa only [sourcePairWordDraw, sourcePairDraw, sourceWideBound] using
    source_noise_jitter_bound (sourceQuery position round slot side)


theorem source_pair_four_outlier_bound (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256) (side : Fin 2) :
    sourceWideBound
      (sourcePairWordDraw position round slot (side, ⟨1, by decide⟩)) =
        19 := by
  simpa only [sourcePairWordDraw, sourcePairDraw, sourceWideBound] using
    source_noise_outlier_bound (sourceQuery position round slot side)


def sourcePairFourAtom (position : Fin 20) (round : Fin 1025)
    (slot : Fin 256) (four : SourcePairFourTable position round slot) :
    TimingPairAtom :=
  ⟨⟨(four (⟨0, by decide⟩, ⟨1, by decide⟩)).cast
      (source_pair_four_outlier_bound position round slot ⟨0, by decide⟩),
    (four (⟨1, by decide⟩, ⟨1, by decide⟩)).cast
      (source_pair_four_outlier_bound position round slot ⟨1, by decide⟩)⟩,
   ⟨(four (⟨0, by decide⟩, ⟨0, by decide⟩)).cast
      (source_pair_four_jitter_bound position round slot ⟨0, by decide⟩),
    (four (⟨1, by decide⟩, ⟨0, by decide⟩)).cast
      (source_pair_four_jitter_bound position round slot ⟨1, by decide⟩)⟩⟩


def sourcePairAtomFour (position : Fin 20) (round : Fin 1025)
    (slot : Fin 256) (atom : TimingPairAtom) :
    SourcePairFourTable position round slot :=
  fun sideWord =>
    match sideWord with
    | (0, 0) => atom.2.1.cast
      (source_pair_four_jitter_bound position round slot ⟨0, by decide⟩).symm
    | (0, 1) => atom.1.1.cast
      (source_pair_four_outlier_bound position round slot ⟨0, by decide⟩).symm
    | (1, 0) => atom.2.2.cast
      (source_pair_four_jitter_bound position round slot ⟨1, by decide⟩).symm
    | (1, 1) => atom.1.2.cast
      (source_pair_four_outlier_bound position round slot ⟨1, by decide⟩).symm


theorem source_pair_four_atom_left_inv (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256)
    (four : SourcePairFourTable position round slot) :
    sourcePairAtomFour position round slot
        (sourcePairFourAtom position round slot four) = four := by
  funext sideWord
  rcases sideWord with ⟨side, word⟩
  fin_cases side <;> fin_cases word <;>
    simp [sourcePairAtomFour, sourcePairFourAtom]


theorem source_pair_four_atom_right_inv (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256) (atom : TimingPairAtom) :
    sourcePairFourAtom position round slot
        (sourcePairAtomFour position round slot atom) = atom := by
  rcases atom with ⟨⟨o₀, o₁⟩, ⟨j₀, j₁⟩⟩
  simp [sourcePairFourAtom, sourcePairAtomFour]


def sourcePairFourEquiv (position : Fin 20) (round : Fin 1025)
    (slot : Fin 256) :
    SourcePairFourTable position round slot ≃ TimingPairAtom where
  toFun := sourcePairFourAtom position round slot
  invFun := sourcePairAtomFour position round slot
  left_inv := source_pair_four_atom_left_inv position round slot
  right_inv := source_pair_four_atom_right_inv position round slot


theorem source_pair_atom_from_four (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    sourcePairAtom table position round slot =
      sourcePairFourAtom position round slot
        (sourcePairFourTable table position round slot) := by
  rfl


theorem source_pair_atom_law (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256) :
    HasLaw (fun table : SourceResidueTable =>
      sourcePairAtom table position round slot)
      (uniformOn (Set.univ : Set TimingPairAtom))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have fourLaw := source_pair_four_table_law position round slot
  have atomLaw := finite_uniform_equiv_hasLaw
    (sourcePairFourEquiv position round slot) (by fun_prop)
  have composed := atomLaw.fun_comp fourLaw
  have same : (fun table : SourceResidueTable =>
      sourcePairFourEquiv position round slot
        (sourcePairFourTable table position round slot)) =
      (fun table => sourcePairAtom table position round slot) := by
    funext table
    exact (source_pair_atom_from_four table position round slot).symm
  rw [same] at composed
  exact composed


theorem source_pair_lower_atom_probability_exact (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256) :
    uniformOn (Set.univ : Set SourceResidueTable)
      {table | timingPairAtomSample
        (sourcePairAtom table position round slot) ∈ lowerTailEvent} =
        (6075960018 : ENNReal) / 23109776361 := by
  calc
    _ = uniformOn (Set.univ : Set TimingPairAtom)
        {atom | timingPairAtomSample atom ∈ lowerTailEvent} :=
          (source_pair_atom_law position round slot).measure_eq
            (p := fun atom => timingPairAtomSample atom ∈ lowerTailEvent)
            ((Set.finite_univ.subset (Set.subset_univ _)).measurableSet)
    _ = _ := lower_tail_atom_uniform_exact


theorem source_pair_upper_atom_probability_exact (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256) :
    uniformOn (Set.univ : Set SourceResidueTable)
      {table | timingPairAtomSample
        (sourcePairAtom table position round slot) ∈ upperTailEvent} =
        (6065232093 : ENNReal) / 23109776361 := by
  calc
    _ = uniformOn (Set.univ : Set TimingPairAtom)
        {atom | timingPairAtomSample atom ∈ upperTailEvent} :=
          (source_pair_atom_law position round slot).measure_eq
            (p := fun atom => timingPairAtomSample atom ∈ upperTailEvent)
            ((Set.finite_univ.subset (Set.subset_univ _)).measurableSet)
    _ = _ := upper_tail_atom_uniform_exact

end Cryptopals.NoisyTimingBudget
