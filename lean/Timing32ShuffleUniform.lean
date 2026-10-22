import Timing32ShuffleNoiseLaw
import Mathlib.Probability.UniformOn

/-! Turn the existing finite Fisher–Yates relabeling count into an exact
uniform-table probability law. The order can be arbitrary; independence
from the noise table is the premise needed for a random source order. -/
namespace Cryptopals.NoisyTimingBudget

open Finset ProbabilityTheory

theorem shuffle_uniform_event
    {Sample Candidate : Type*}
    [Fintype Sample] [MeasurableSpace Sample]
    [MeasurableSingletonClass Sample] [Fintype Candidate]
    (orders : Fin 1025 → (Fin 256 ≃ Candidate))
    (event : Finset (Fin 1025 → Candidate → Sample)) :
    uniformOn (Set.univ : Set (Fin 1025 → Fin 256 → Sample))
      {raw | shuffleNoiseEquiv orders raw ∈ event} =
    uniformOn (Set.univ : Set (Fin 1025 → Candidate → Sample))
      (event : Set (Fin 1025 → Candidate → Sample)) := by
  classical
  let rawEvent : Finset (Fin 1025 → Fin 256 → Sample) :=
    Finset.univ.filter fun raw => shuffleNoiseEquiv orders raw ∈ event
  have rawSet : {raw | shuffleNoiseEquiv orders raw ∈ event} =
      (rawEvent : Set (Fin 1025 → Fin 256 → Sample)) := by
    ext raw
    simp [rawEvent]
  have rawMeasure :
      uniformOn (Set.univ : Set (Fin 1025 → Fin 256 → Sample))
        {raw | shuffleNoiseEquiv orders raw ∈ event} =
      (rawEvent.card : ENNReal) /
        Fintype.card (Fin 1025 → Fin 256 → Sample) := by
    rw [rawSet]
    rw [show (Set.univ : Set (Fin 1025 → Fin 256 → Sample)) =
      ((Finset.univ : Finset (Fin 1025 → Fin 256 → Sample)) : Set _) by
        ext; simp]
    rw [uniformOn_apply_finset]
    simp only [Finset.univ_inter, Finset.card_univ]
  have targetMeasure :
      uniformOn (Set.univ : Set (Fin 1025 → Candidate → Sample))
        (event : Set (Fin 1025 → Candidate → Sample)) =
      (event.card : ENNReal) /
        Fintype.card (Fin 1025 → Candidate → Sample) := by
    rw [show (Set.univ : Set (Fin 1025 → Candidate → Sample)) =
      ((Finset.univ : Finset (Fin 1025 → Candidate → Sample)) : Set _) by
        ext; simp]
    rw [uniformOn_apply_finset]
    simp only [Finset.univ_inter, Finset.card_univ]
  rw [rawMeasure, targetMeasure]
  have eventCard : rawEvent.card = event.card :=
    shuffle_noise_event_card orders event
  have tableCard :
      Fintype.card (Fin 1025 → Fin 256 → Sample) =
        Fintype.card (Fin 1025 → Candidate → Sample) :=
    Fintype.card_congr (shuffleNoiseEquiv orders)
  rw [eventCard, tableCard]

end Cryptopals.NoisyTimingBudget
