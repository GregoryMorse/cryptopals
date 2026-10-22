import Timing32SourceProduct

/-! The two source entropy streams are disjoint projections of the accepted
ideal table: potential noise words and potential Fisher–Yates words are
independent, even though the noise law has alternating bounds. -/
namespace Cryptopals.NoisyTimingBudget

open Finset MeasureTheory ProbabilityTheory

abbrev SourceNoiseStream :=
  ∀ draw : Fin 20992002, Fin (sourceWideBound (.inl draw))

abbrev SourceShuffleStream :=
  ∀ draw : Fin 5227500, Fin (sourceWideBound (.inr draw))

set_option maxRecDepth 4096 in
/-- A finite dependent table of bounded residues has the product of its
uniform coordinate laws. This avoids expanding any astronomical table. -/
theorem bounded_uniform_table_is_pi
    {I : Type*} [Fintype I] (bounds : I → ℕ) :
    uniformOn (Set.univ : Set (∀ index : I, Fin (bounds index))) =
      Measure.pi (fun index : I =>
        uniformOn (Set.univ : Set (Fin (bounds index)))) := by
  classical
  refine (Measure.pi_eq fun t ht => ?_).symm
  lift t to (index : I) → Finset (Fin (bounds index))
    using by simp [Set.toFinite]
  have lhs : uniformOn (Set.univ : Set (∀ index : I, Fin (bounds index)))
      (Fintype.piFinset t : Set (∀ index : I, Fin (bounds index))) =
      (Fintype.piFinset t).card /
        Fintype.card (∀ index : I, Fin (bounds index)) := by
    rw [show (Set.univ : Set (∀ index : I, Fin (bounds index))) =
      ((Finset.univ : Finset (∀ index : I, Fin (bounds index))) : Set _) by
        ext; simp]
    rw [uniformOn_apply_finset]
    simp only [Finset.univ_inter, Finset.card_univ]
  have cell (index : I) :
      uniformOn (Set.univ : Set (Fin (bounds index)))
        (↑(t index) : Set (Fin (bounds index))) =
        (t index).card / Fintype.card (Fin (bounds index)) := by
    rw [show (Set.univ : Set (Fin (bounds index))) =
      ((Finset.univ : Finset (Fin (bounds index))) : Set _) by
        ext; simp]
    rw [uniformOn_apply_finset]
    simp only [Finset.univ_inter, Finset.card_univ]
  simp only [← Fintype.coe_piFinset]
  rw [lhs]
  simp_rw [cell]
  rw [Fintype.card_piFinset, Fintype.card_pi]
  simp only [Nat.cast_prod]
  exact (ENNReal.prod_div_distrib_of_ne_top (s := Finset.univ)
    (f := fun index => ((t index).card : ENNReal))
    (g := fun index => (Fintype.card (Fin (bounds index)) : ENNReal))
    (by intro index _; simp)).symm

def sourceNoiseStream (table : SourceResidueTable) : SourceNoiseStream :=
  fun draw => table (.inl draw)

def sourceShuffleStream (table : SourceResidueTable) : SourceShuffleStream :=
  fun draw => table (.inr draw)

theorem source_noise_stream_law :
    HasLaw sourceNoiseStream
      (uniformOn (Set.univ : Set SourceNoiseStream))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have independent := source_ideal_coordinates_independent.precomp
    (fun (_a _b : Fin 20992002) equal => Sum.inl.inj equal)
  have law := independent.hasLaw_pi (fun draw =>
    source_ideal_coordinate_law (.inl draw))
  rw [← bounded_uniform_table_is_pi
    (fun draw : Fin 20992002 => sourceWideBound (.inl draw))] at law
  exact law

theorem source_shuffle_stream_law :
    HasLaw sourceShuffleStream
      (uniformOn (Set.univ : Set SourceShuffleStream))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have independent := source_ideal_coordinates_independent.precomp
    (fun (_a _b : Fin 5227500) equal => Sum.inr.inj equal)
  have law := independent.hasLaw_pi (fun draw =>
    source_ideal_coordinate_law (.inr draw))
  rw [← bounded_uniform_table_is_pi
    (fun draw : Fin 5227500 => sourceWideBound (.inr draw))] at law
  exact law

private noncomputable def noiseIndices : Finset SourceDraw :=
  by
    classical
    exact Finset.univ.filter fun draw => match draw with
      | .inl _ => True
      | .inr _ => False

private noncomputable def shuffleIndices : Finset SourceDraw :=
  by
    classical
    exact Finset.univ.filter fun draw => match draw with
      | .inl _ => False
      | .inr _ => True

private theorem streams_disjoint : Disjoint noiseIndices shuffleIndices := by
  apply Finset.disjoint_left.mpr
  intro draw hn hs
  cases draw <;> simp [noiseIndices, shuffleIndices] at hn hs

private def noiseProjection
    (restricted : (draw : noiseIndices) → Fin (sourceWideBound draw.val)) :
    SourceNoiseStream :=
  fun draw => restricted ⟨.inl draw, by simp [noiseIndices]⟩

private def shuffleProjection
    (restricted : (draw : shuffleIndices) → Fin (sourceWideBound draw.val)) :
    SourceShuffleStream :=
  fun draw => restricted ⟨.inr draw, by simp [shuffleIndices]⟩

private theorem noise_projection_measurable : Measurable noiseProjection := by
  fun_prop

private theorem shuffle_projection_measurable : Measurable shuffleProjection := by
  fun_prop

theorem source_noise_shuffle_independent :
    IndepFun sourceNoiseStream sourceShuffleStream
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have restricted := iIndepFun.indepFun_finset noiseIndices shuffleIndices
    streams_disjoint source_ideal_coordinates_independent
    (by intro draw; exact measurable_pi_apply draw)
  have mapped := restricted.comp noise_projection_measurable
    shuffle_projection_measurable
  exact mapped

/-- The complete ideal source execution is a product of a uniform noise
stream and a uniform bounded Fisher–Yates draw stream. In particular, order
selection cannot bias the timing samples. -/
theorem source_streams_joint_law :
    HasLaw
      (fun table : SourceResidueTable =>
        (sourceNoiseStream table, sourceShuffleStream table))
      ((uniformOn (Set.univ : Set SourceNoiseStream)).prod
        (uniformOn (Set.univ : Set SourceShuffleStream)))
      (uniformOn (Set.univ : Set SourceResidueTable)) :=
  source_noise_shuffle_independent.hasLaw_prod
    source_noise_stream_law source_shuffle_stream_law

end Cryptopals.NoisyTimingBudget
