import Timing32SourcePair
import Mathlib.Probability.UniformOn

/-! The ideal accepted residue table is a finite product of its individual
bounded uniform draws, despite the bound depending on the draw index. -/
namespace Cryptopals.NoisyTimingBudget

open Finset MeasureTheory ProbabilityTheory

set_option maxRecDepth 4096 in
theorem source_ideal_table_is_pi :
    uniformOn (Set.univ : Set SourceResidueTable) =
      Measure.pi (fun draw : SourceDraw =>
        uniformOn (Set.univ : Set (Fin (sourceWideBound draw)))) := by
  classical
  refine (Measure.pi_eq fun t ht => ?_).symm
  lift t to (draw : SourceDraw) → Finset (Fin (sourceWideBound draw))
    using by simp [Set.toFinite]
  have lhs : uniformOn (Set.univ : Set SourceResidueTable)
      (Fintype.piFinset t : Set SourceResidueTable) =
      (Fintype.piFinset t).card / Fintype.card SourceResidueTable := by
    rw [show (Set.univ : Set SourceResidueTable) =
      ((Finset.univ : Finset SourceResidueTable) : Set SourceResidueTable) by
        ext; simp]
    rw [uniformOn_apply_finset]
    simp only [Finset.univ_inter, Finset.card_univ]
  have cell (draw : SourceDraw) :
      uniformOn (Set.univ : Set (Fin (sourceWideBound draw)))
        (↑(t draw) : Set (Fin (sourceWideBound draw))) =
        (t draw).card / Fintype.card (Fin (sourceWideBound draw)) := by
    rw [show (Set.univ : Set (Fin (sourceWideBound draw))) =
      ((Finset.univ : Finset (Fin (sourceWideBound draw))) : Set _) by
        ext; simp]
    rw [uniformOn_apply_finset]
    simp only [Finset.univ_inter, Finset.card_univ]
  simp only [← Fintype.coe_piFinset]
  rw [lhs]
  simp_rw [cell]
  rw [Fintype.card_piFinset, Fintype.card_pi]
  simp only [Nat.cast_prod]
  exact (ENNReal.prod_div_distrib_of_ne_top (s := Finset.univ)
    (f := fun draw => ((t draw).card : ENNReal))
    (g := fun draw => (Fintype.card (Fin (sourceWideBound draw)) : ENNReal))
    (by intro draw _; simp)).symm

set_option linter.style.haveILetI false in
theorem source_ideal_coordinates_independent :
    iIndepFun (fun draw (table : SourceResidueTable) => table draw)
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  rw [source_ideal_table_is_pi]
  haveI (draw : SourceDraw) :
      IsProbabilityMeasure (uniformOn (Set.univ : Set (Fin (sourceWideBound draw)))) :=
    isProbabilityMeasure_uniformOn (Set.toFinite Set.univ)
      ⟨⟨0, (source_wide_bound_range draw).1⟩, Set.mem_univ _⟩
  exact iIndepFun_pi (X := fun _ => id) (by intro; fun_prop)

set_option linter.style.haveILetI false in
theorem source_ideal_coordinate_law (draw : SourceDraw) :
    HasLaw (fun table : SourceResidueTable => table draw)
      (uniformOn (Set.univ : Set (Fin (sourceWideBound draw))))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  rw [source_ideal_table_is_pi]
  haveI (index : SourceDraw) :
      IsProbabilityMeasure (uniformOn (Set.univ : Set (Fin (sourceWideBound index)))) :=
    isProbabilityMeasure_uniformOn (Set.toFinite Set.univ)
      ⟨⟨0, (source_wide_bound_range index).1⟩, Set.mem_univ _⟩
  exact ⟨(measurable_pi_apply draw).aemeasurable,
    (measurePreserving_eval
    (fun index : SourceDraw =>
      uniformOn (Set.univ : Set (Fin (sourceWideBound index)))) draw).map_eq⟩

/-- The extra two draws are the final verifier's jitter and outlier flag. -/
abbrev SourcePairNoiseVisit :=
  ((((Fin 20 × Fin 1025) × Fin 256) × Fin 2) × Fin 2)

def sourcePairDraw (visit : SourcePairNoiseVisit) : SourceDraw :=
  .inl (noiseDrawVisit
    ⟨sourceQuery visit.1.1.1.1 visit.1.1.1.2 visit.1.1.2 visit.1.2,
      visit.2⟩)

theorem source_pair_draw_injective : Function.Injective sourcePairDraw := by
  intro a b equal
  rcases a with ⟨⟨⟨⟨p₁, r₁⟩, s₁⟩, c₁⟩, w₁⟩
  rcases b with ⟨⟨⟨⟨p₂, r₂⟩, s₂⟩, c₂⟩, w₂⟩
  have same : noiseDrawVisit
      ⟨sourceQuery p₁ r₁ s₁ c₁, w₁⟩ =
      noiseDrawVisit ⟨sourceQuery p₂ r₂ s₂ c₂, w₂⟩ := by
    exact Sum.inl.inj equal
  rcases source_noise_coordinate_injective _ _ _ _ same with ⟨queryEq, wordEq⟩
  rcases source_query_injective _ _ _ _ _ _ _ _ queryEq with
    ⟨positionEq, roundEq, slotEq, sideEq⟩
  exact Prod.ext
    (Prod.ext (Prod.ext (Prod.ext positionEq roundEq) slotEq) sideEq)
    wordEq

/-- Every potential candidate/control noise word is independent on the
ideal table; the query/coordinate map has no collisions. -/
theorem source_pair_words_independent :
    iIndepFun
      (fun visit (table : SourceResidueTable) => table (sourcePairDraw visit))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  exact source_ideal_coordinates_independent.precomp source_pair_draw_injective

def sourcePairWordDraw (position : Fin 20) (round : Fin 1025)
    (slot : Fin 256) (sideWord : Fin 2 × Fin 2) : SourceDraw :=
  sourcePairDraw ⟨⟨⟨⟨position, round⟩, slot⟩, sideWord.1⟩, sideWord.2⟩

theorem source_pair_word_draw_injective (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256) :
    Function.Injective (sourcePairWordDraw position round slot) := by
  intro a b equal
  have same :
      (⟨⟨⟨⟨position, round⟩, slot⟩, a.1⟩, a.2⟩ : SourcePairNoiseVisit) =
      ⟨⟨⟨⟨position, round⟩, slot⟩, b.1⟩, b.2⟩ :=
    source_pair_draw_injective equal
  exact Prod.ext
    (congrArg (fun visit : SourcePairNoiseVisit => visit.1.2) same)
    (congrArg (fun visit : SourcePairNoiseVisit => visit.2) same)

/-- A candidate/control observation consists of four independent bounded
draws, with bounds 8,001 and 19 for each side. -/
theorem source_pair_four_law (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256) :
    HasLaw
      (fun table : SourceResidueTable =>
        fun sideWord : Fin 2 × Fin 2 =>
          table (sourcePairWordDraw position round slot sideWord))
      (Measure.pi fun sideWord : Fin 2 × Fin 2 =>
        uniformOn (Set.univ : Set
          (Fin (sourceWideBound (sourcePairWordDraw position round slot sideWord)))))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have independent := source_ideal_coordinates_independent.precomp
    (source_pair_word_draw_injective position round slot)
  exact independent.hasLaw_pi (fun sideWord =>
    source_ideal_coordinate_law (sourcePairWordDraw position round slot sideWord))

abbrev SourceCandidateVisit := Fin 1025 × (Fin 2 × Fin 2)

def sourceCandidateDraw (position : Fin 20)
    (slots : Fin 1025 → Fin 256) (visit : SourceCandidateVisit) : SourceDraw :=
  sourcePairWordDraw position visit.1 (slots visit.1) visit.2

theorem source_candidate_draw_injective (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    Function.Injective (sourceCandidateDraw position slots) := by
  intro a b equal
  have same :
      (⟨⟨⟨⟨position, a.1⟩, slots a.1⟩, a.2.1⟩, a.2.2⟩ :
        SourcePairNoiseVisit) =
      ⟨⟨⟨⟨position, b.1⟩, slots b.1⟩, b.2.1⟩, b.2.2⟩ :=
    source_pair_draw_injective equal
  exact Prod.ext
    (congrArg (fun visit : SourcePairNoiseVisit => visit.1.1.1.2) same)
    (Prod.ext
      (congrArg (fun visit : SourcePairNoiseVisit => visit.1.2) same)
      (congrArg (fun visit : SourcePairNoiseVisit => visit.2) same))

/-- For any predetermined candidate visit slot in each of the 1,025 rounds,
all four noise draws per pair have their joint product law. This holds for
every slot sequence, including the inverse of any realized shuffle order. -/
theorem source_candidate_rounds_law (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    HasLaw
      (fun table : SourceResidueTable =>
        fun visit : SourceCandidateVisit =>
          table (sourceCandidateDraw position slots visit))
      (Measure.pi fun visit : SourceCandidateVisit =>
        uniformOn (Set.univ : Set
          (Fin (sourceWideBound (sourceCandidateDraw position slots visit)))))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have independent := source_ideal_coordinates_independent.precomp
    (source_candidate_draw_injective position slots)
  exact independent.hasLaw_pi (fun visit =>
    source_ideal_coordinate_law (sourceCandidateDraw position slots visit))

end Cryptopals.NoisyTimingBudget
