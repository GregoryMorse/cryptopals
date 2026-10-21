import RC4ReferenceL1Core
import Mathlib.Tactic

/-! Relate the integer histogram certificate to the real-valued
    perturbation term in the fixed-reference likelihood proof. -/
namespace Cryptopals.RC4ReferenceL1Real

open Cryptopals.RC4ReferenceL1Core

abbrev Byte := Fin 256

private theorem cast_abs_difference (a b : Nat) :
    |(a : ℝ) - b| = (((a - b) + (b - a) : Nat) : ℝ) := by
  rcases le_total a b with h | h
  · have hr : (a : ℝ) ≤ b := by exact_mod_cast h
    have hz : a - b = 0 := Nat.sub_eq_zero_of_le h
    rw [abs_sub_comm, abs_of_nonneg (sub_nonneg.mpr hr), hz]
    simp [Nat.cast_sub h]
  · have hr : (b : ℝ) ≤ a := by exact_mod_cast h
    have hz : b - a = 0 := Nat.sub_eq_zero_of_le h
    rw [abs_of_nonneg (sub_nonneg.mpr hr), hz]
    simp [Nat.cast_sub h]

theorem normalized_xor_l1 (counts : Byte → Nat) (n : Nat)
    (positive : 0 < n) (delta : Byte) :
    (∑ value : Byte,
      |(counts value : ℝ) / n -
        (counts (value ^^^ delta) : ℝ) / n|) =
      (xorL1 counts delta : ℝ) / n := by
  have hn : (0 : ℝ) < n := Nat.cast_pos.mpr positive
  unfold xorL1
  simp_rw [← sub_div, abs_div, abs_of_pos hn,
    cast_abs_difference]
  rw [← Finset.sum_div, ← Nat.cast_sum]

theorem normalized_xor_l1_le (counts : Byte → Nat) (n limit : Nat)
    (positive : 0 < n) (delta : Byte)
    (bound : xorL1 counts delta ≤ limit) :
    (∑ value : Byte,
      |(counts value : ℝ) / n -
        (counts (value ^^^ delta) : ℝ) / n|) ≤
      (limit : ℝ) / n := by
  rw [normalized_xor_l1 counts n positive delta]
  exact div_le_div_of_nonneg_right (by exact_mod_cast bound)
    (Nat.cast_nonneg _)

end Cryptopals.RC4ReferenceL1Real
