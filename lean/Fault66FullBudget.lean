import ConcreteChallenge60Base
import Fault66HazardTree

set_option autoImplicit false

/-! A full-width allocation for the challenge curve's 125-bit canonical
scalars. The leading bit is given and the public point resolves the final bit,
so at most 123 fault probes must succeed. The finite tree theorem assumes
that at least one of every 512 uniform choices stops at every reached
history. This strong cardinality premise is not implied by SHA-256 output
uniformity; Fault66IdealHazardCounterexample records a concrete full-width
trace whose idealized per-coordinate success bound is below 1/512. -/
namespace Cryptopals.Fault66FullBudget

set_option maxRecDepth 10000
set_option exponentiation.threshold 100000

theorem challenge_base_order_has_125_bits :
    2 ^ 124 < Cryptopals.ConcreteCurve.challenge60Order ∧
      Cryptopals.ConcreteCurve.challenge60Order < 2 ^ 125 := by decide

theorem canonical_scalar_below_125_bits (secret : Nat)
    (canonical : secret < Cryptopals.ConcreteCurve.challenge60Order) :
    secret < 2 ^ 125 :=
  lt_trans canonical challenge_base_order_has_125_bits.2

theorem full_length_conditional_search_budget :
    Cryptopals.Reliability.MeetsUnionBound 123 511 512 (1024 * 59) 128 := by
  unfold Cryptopals.Reliability.MeetsUnionBound
  have fifth : 5 * 511 ^ 1024 <= 512 ^ 1024 := by decide +kernel
  have repeated := Nat.pow_le_pow_left fifth 59
  have factors : 5 ^ 59 * 511 ^ (1024 * 59) <=
      512 ^ (1024 * 59) := by
    calc
      5 ^ 59 * 511 ^ (1024 * 59) =
          (5 * 511 ^ 1024) ^ 59 := by
            rw [Nat.mul_pow, Nat.pow_mul]
      _ <= (512 ^ 1024) ^ 59 := repeated
      _ = 512 ^ (1024 * 59) := by rw [Nat.pow_mul]
  have allocation : 123 * 2 ^ 128 <= 5 ^ 59 := by decide
  calc
    123 * 511 ^ (1024 * 59) * 2 ^ 128 =
        (123 * 2 ^ 128) * 511 ^ (1024 * 59) :=
      Nat.mul_right_comm _ _ _
    _ <= 5 ^ 59 * 511 ^ (1024 * 59) :=
      Nat.mul_le_mul_right _ allocation
    _ <= 512 ^ (1024 * 59) := factors

theorem full_length_coordinate_allocation :
    123 * (1024 * 59) <= 2 ^ 23 - 1 := by decide

theorem full_length_adaptive_tree_budget
    (continues : List (Fin 512) -> Fin 512 -> Bool)
    (hazard : forall history,
      ((Finset.univ : Finset (Fin 512)).filter
        (fun choice => continues history choice = true)).card <= 511) :
    123 * Cryptopals.Fault66HazardTree.failureCount continues
      (1024 * 59) [] * 2 ^ 128 <= 512 ^ (1024 * 59) := by
  have count := Cryptopals.Fault66HazardTree.failure_count_le
    continues hazard (1024 * 59) []
  have weighted := Nat.mul_le_mul_left 123 count
  have scaled := Nat.mul_le_mul_right (2 ^ 128) weighted
  exact scaled.trans full_length_conditional_search_budget

end Cryptopals.Fault66FullBudget
