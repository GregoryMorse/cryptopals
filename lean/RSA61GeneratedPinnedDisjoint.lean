import GeneratedRSA61Search

set_option autoImplicit false
set_option Elab.async false

/-! The bounded generated search and the pinned host RSA pair use
different smooth-predecessor families. This prevents a false cost join
between the generated selector and the fixed host output. -/
namespace Cryptopals.RSA61GeneratedPinnedDisjoint

open Cryptopals.GeneratedRSA61Search
open Cryptopals.ConcreteDuplicateRSA61Inputs

theorem candidate_predecessor_multiple (base : List Nat)
    (pair : Nat × Nat) :
    (2 :: base).prod ∣ candidate base pair - 1 := by
  refine ⟨pair.1 * pair.2, ?_⟩
  simp [candidate, List.prod_append, List.prod_cons, mul_assoc]

private theorem pinned_p_not_multiple_pbase :
    ¬ (2 :: baseP).prod ∣ p - 1 := by
  rw [baseP_value]
  decide +kernel

private theorem pinned_q_not_multiple_pbase :
    ¬ (2 :: baseP).prod ∣ q - 1 := by
  rw [baseP_value]
  decide +kernel

private theorem pinned_p_not_multiple_qbase :
    ¬ (2 :: baseQ).prod ∣ p - 1 := by
  rw [baseQ_value]
  decide +kernel

private theorem pinned_q_not_multiple_qbase :
    ¬ (2 :: baseQ).prod ∣ q - 1 := by
  rw [baseQ_value]
  decide +kernel

theorem generated_p_ne_pinned_p (pair : Nat × Nat) :
    candidate baseP pair ≠ p := by
  intro equal
  have multiple := candidate_predecessor_multiple baseP pair
  rw [equal] at multiple
  exact pinned_p_not_multiple_pbase multiple

theorem generated_p_ne_pinned_q (pair : Nat × Nat) :
    candidate baseP pair ≠ q := by
  intro equal
  have multiple := candidate_predecessor_multiple baseP pair
  rw [equal] at multiple
  exact pinned_q_not_multiple_pbase multiple

theorem generated_q_ne_pinned_p (pair : Nat × Nat) :
    candidate baseQ pair ≠ p := by
  intro equal
  have multiple := candidate_predecessor_multiple baseQ pair
  rw [equal] at multiple
  exact pinned_p_not_multiple_qbase multiple

theorem generated_q_ne_pinned_q (pair : Nat × Nat) :
    candidate baseQ pair ≠ q := by
  intro equal
  have multiple := candidate_predecessor_multiple baseQ pair
  rw [equal] at multiple
  exact pinned_q_not_multiple_qbase multiple

end Cryptopals.RSA61GeneratedPinnedDisjoint
