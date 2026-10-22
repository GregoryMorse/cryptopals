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

def sourceNoiseStream (table : SourceResidueTable) : SourceNoiseStream :=
  fun draw => table (.inl draw)

def sourceShuffleStream (table : SourceResidueTable) : SourceShuffleStream :=
  fun draw => table (.inr draw)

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

end Cryptopals.NoisyTimingBudget
