import Confinement58

/-! The order-two host scan checks candidates in ascending order. Candidate 5
    is the first whose subgroup element is nonidentity. -/
namespace Cryptopals.Confinement58Selection

open Cryptopals.Kangaroo Cryptopals.ModularArithmetic

set_option maxRecDepth 16384 in
theorem candidate2_is_identity :
    powMod 2 ((fieldModulus - 1) / 2) fieldModulus = 1 := by
  norm_num [powMod, fieldModulus]

set_option maxRecDepth 16384 in
theorem candidate3_is_identity :
    powMod 3 ((fieldModulus - 1) / 2) fieldModulus = 1 := by
  norm_num [powMod, fieldModulus]

theorem candidate4_is_identity :
    powMod 4 ((fieldModulus - 1) / 2) fieldModulus = 1 := by
  rw [show 4 = 2 * 2 by decide, product_power, candidate2_is_identity]
  norm_num [fieldModulus]

theorem order_two_first_successful_candidate :
    powMod 2 ((fieldModulus - 1) / 2) fieldModulus = 1 ∧
    powMod 3 ((fieldModulus - 1) / 2) fieldModulus = 1 ∧
    powMod 4 ((fieldModulus - 1) / 2) fieldModulus = 1 ∧
    (powMod 5 ((fieldModulus - 1) / 2) fieldModulus) % fieldModulus ≠ 1 ∧
    powMod (powMod 5 ((fieldModulus - 1) / 2) fieldModulus) 2 fieldModulus = 1 := by
  refine ⟨candidate2_is_identity, candidate3_is_identity,
    candidate4_is_identity, ?_, ?_⟩
  · rw [Confinement58.witness2_from_host_candidate]
    exact Confinement58.witness2_nonidentity
  · rw [Confinement58.witness2_from_host_candidate]
    exact Confinement58.witness2_period

end Cryptopals.Confinement58Selection
