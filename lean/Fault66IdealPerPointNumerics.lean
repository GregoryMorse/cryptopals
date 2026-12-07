import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false
set_option exponentiation.threshold 500000

/-! A numerical lemma for a precisely stated *ideal* fault model. If one
candidate needs `safe` distinct independent 6-bit outputs to avoid zero
and one other distinct output to equal zero, its success fraction is
`63^safe / 64^(safe+1)`. For at most 264 safe requirements this exceeds
`1/4096`. This says nothing about point availability, distinctness of
actual curve-pair inputs, reuse across candidates, or deterministic SHA. -/
namespace Cryptopals.Fault66IdealPerPointNumerics

def idealSuccessMass (safe : Nat) : Nat := 63 ^ safe
def idealTotalMass (safe : Nat) : Nat := 64 ^ (safe + 1)

set_option maxHeartbeats 0 in
theorem threshold_264 :
    64 ^ 265 ≤ 4096 * 63 ^ 264 := by
  decide +kernel

theorem ideal_fraction_at_least_one_in_4096 (safe : Nat)
    (bound : safe ≤ 264) :
    idealTotalMass safe ≤ 4096 * idealSuccessMass safe := by
  let delta := 264 - safe
  have sum : safe + delta = 264 := by dsimp [delta]; omega
  have shifted : safe + 1 + delta = 265 := by omega
  have monotone : 63 ^ delta ≤ 64 ^ delta :=
    Nat.pow_le_pow_left (by decide) delta
  by_contra opposite
  have small : 4096 * 63 ^ safe < 64 ^ (safe + 1) := by
    unfold idealTotalMass idealSuccessMass at opposite
    omega
  have raised := Nat.mul_lt_mul_of_pos_right small
    (by positivity : 0 < 63 ^ delta)
  have enlarged := Nat.mul_le_mul_left (64 ^ (safe + 1)) monotone
  have impossible : 4096 * 63 ^ 264 < 64 ^ 265 := by
    calc
      4096 * 63 ^ 264 = (4096 * 63 ^ safe) * 63 ^ delta := by
        rw [← sum, pow_add]
        ring
      _ < 64 ^ (safe + 1) * 63 ^ delta := raised
      _ ≤ 64 ^ (safe + 1) * 64 ^ delta := enlarged
      _ = 64 ^ 265 := by rw [← pow_add, shifted]
  exact (Nat.not_lt_of_ge threshold_264) impossible

end Cryptopals.Fault66IdealPerPointNumerics
