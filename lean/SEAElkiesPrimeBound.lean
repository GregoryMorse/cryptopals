import Mathlib.Data.ZMod.Basic
import Mathlib.Tactic

set_option autoImplicit false

/-! The accepted Elkies logarithm divisions themselves restrict the
characteristic. This is stronger than the `d<p` condition needed for the
subsequent exponential: the odd divisor list crosses `p` if `p<2d+1`.
No assumption about the paper's quotient theorem is used. -/
namespace Cryptopals.SEAElkiesPrimeBound

theorem accepted_divisions_bound_characteristic
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (accepted : ∀ k, 0 < k → k < d →
      (((2 * k + 1) * (2 * k + 2) : ℕ) : ZMod p) ≠ 0) :
    2 * d < p := by
  by_contra tooSmall
  have odd : p % 2 = 1 :=
    (Fact.out : Nat.Prime p).eq_two_or_odd.resolve_left (by omega)
  let k := (p - 1) / 2
  have hk : 0 < k := by dsimp [k]; omega
  have within : k < d := by dsimp [k] at *; omega
  have hp : 2 * k + 1 = p := by dsimp [k]; omega
  have guard := accepted k hk within
  rw [hp] at guard
  simp at guard

theorem accepted_distinct_auxiliary_below_characteristic
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (different : p ≠ 2 * d + 1)
    (accepted : ∀ k, 0 < k → k < d →
      (((2 * k + 1) * (2 * k + 2) : ℕ) : ZMod p) ≠ 0) :
    2 * d + 1 < p := by
  have bound := accepted_divisions_bound_characteristic
    p d characteristic accepted
  omega

end Cryptopals.SEAElkiesPrimeBound
