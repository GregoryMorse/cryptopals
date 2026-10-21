import Mathlib.Data.Finset.Card
import Mathlib.Data.Fintype.Pi
import Mathlib.Algebra.BigOperators.Intervals

/-! Fisher–Yates order is independent of the virtual service's fresh noise.
For any fixed order in each round, relabeling the 256 observation slots by
candidate is a bijection on the entire 1,025-round noise table. Thus a
uniform table keeps the same law after any independently selected shuffle.
The source-to-table coupling remains a separate refinement obligation. -/
namespace Cryptopals.NoisyTimingBudget

variable {Sample Candidate : Type*}

/-- The order maps visit slots to candidate labels. Candidate `c` receives
the noise previously at the inverse image of `c` in that round. -/
def shuffleNoiseEquiv (orders : Fin 1025 → (Fin 256 ≃ Candidate)) :
    (Fin 1025 → Fin 256 → Sample) ≃ (Fin 1025 → Candidate → Sample) where
  toFun raw round candidate := raw round ((orders round).symm candidate)
  invFun indexed round slot := indexed round (orders round slot)
  left_inv raw := by
    funext round slot
    simp
  right_inv indexed := by
    funext round candidate
    simp

/-- Every event about candidate-indexed observations has exactly as many
preimages among raw slot-indexed tables. No numerical table is enumerated. -/
theorem shuffle_noise_event_card [Fintype Sample] [DecidableEq Sample]
    [Fintype Candidate]
    (orders : Fin 1025 → (Fin 256 ≃ Candidate))
    (event : Finset (Fin 1025 → Candidate → Sample)) :
    ((Finset.univ.filter fun raw => shuffleNoiseEquiv orders raw ∈ event).card) =
      event.card := by
  classical
  apply Finset.card_equiv (shuffleNoiseEquiv orders)
  intro raw
  simp

/-- Summing over any finite collection of independently chosen shuffle
orders leaves the event proportion unchanged. -/
theorem shuffle_noise_event_count_over_orders [Fintype Sample]
    [DecidableEq Sample] [Fintype Candidate]
    (ordersPool : Finset (Fin 1025 → (Fin 256 ≃ Candidate)))
    (event : Finset (Fin 1025 → Candidate → Sample)) :
    (ordersPool.sum fun orders =>
      (Finset.univ.filter fun raw => shuffleNoiseEquiv orders raw ∈ event).card) =
      ordersPool.card * event.card := by
  classical
  simp only [shuffle_noise_event_card, Finset.sum_const, nsmul_eq_mul]
  rfl

/-- Repeated orders give arbitrary rational weights, so the same statement
does not require Fisher–Yates itself to generate a uniform permutation. -/
theorem shuffle_noise_event_count_weighted [Fintype Sample]
    [DecidableEq Sample] [Fintype Candidate]
    (weightedOrders : List (Fin 1025 → (Fin 256 ≃ Candidate)))
    (event : Finset (Fin 1025 → Candidate → Sample)) :
    (weightedOrders.map fun orders =>
      (Finset.univ.filter fun raw => shuffleNoiseEquiv orders raw ∈ event).card).sum =
      weightedOrders.length * event.card := by
  classical
  induction weightedOrders with
  | nil => simp
  | cons orders rest ih =>
    simp only [List.map_cons, List.sum_cons, List.length_cons]
    rw [shuffle_noise_event_card, ih]
    simp [add_mul, add_comm]

end Cryptopals.NoisyTimingBudget
