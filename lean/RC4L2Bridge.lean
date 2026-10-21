import RC4L2Core
import RC4L2Math

/-! Bridges the exact natural-number XOR-distance certificate to the
real-valued score-moment bound. The reference counts are empirical. -/
namespace Cryptopals.RC4L2Bridge

open Cryptopals.RC4L2Core Cryptopals.RC4L2Math

noncomputable section

abbrev Byte := Fin 256

theorem nat_absolute_difference_square (a b : Nat) :
    (((a-b)+(b-a) : Nat) : ℝ)^2 = ((a : ℝ)-b)^2 := by
  rcases le_total a b with h | h
  · have z : a-b = 0 := Nat.sub_eq_zero_of_le h
    have hreal : (a : ℝ) ≤ b := by exact_mod_cast h
    simp only [z, zero_add, Nat.cast_sub h]
    nlinarith
  · have z : b-a = 0 := Nat.sub_eq_zero_of_le h
    simp only [z, add_zero, Nat.cast_sub h]

theorem xor_l2_real (row : Byte → Nat) (shift : Byte) :
    (xorL2 row shift : ℝ) =
      ∑ value : Byte, ((row (value ^^^ shift) : ℝ)-row value)^2 := by
  simp only [xorL2, Nat.cast_sum, Nat.cast_pow]
  apply Finset.sum_congr rfl
  intro value _
  rw [nat_absolute_difference_square]
  ring

theorem reference_mean_le_l2 (row : Byte → Nat) (shift : Byte)
    (M : ℝ) (T : Nat) (positive : ∀ value, 0 < row value)
    (upper : ∀ value, (row value : ℝ) ≤ M)
    (total : (∑ value : Byte, row value) = T) (Tpositive : 0 < T) :
    (∑ value : Byte, ((row value : ℝ)/T) *
      ((RC4ScoreMoment.roundedWeight (row (value ^^^ shift)) (row value) : ℝ)/
        (2 : ℝ)^64)) ≤
      -(xorL2 row shift : ℝ)/(8*M*T) + 1/(2 : ℝ)^64 := by
  have bound := rounded_sum_le_l2 row shift M positive upper
  rw [← xor_l2_real, ← Nat.cast_sum, total] at bound
  have realT : (0 : ℝ) < T := by exact_mod_cast Tpositive
  have mPositive : 0 < M := lt_of_lt_of_le (by exact_mod_cast positive 0) (upper 0)
  calc
    _ = (∑ value : Byte, (row value : ℝ) *
      ((RC4ScoreMoment.roundedWeight (row (value ^^^ shift)) (row value) : ℝ)/
        (2 : ℝ)^64))/T := by
      rw [Finset.sum_div]
      apply Finset.sum_congr rfl
      intro value _
      ring
    _ ≤ (-(xorL2 row shift : ℝ)/(8*M) + (T : ℝ)/(2 : ℝ)^64)/T :=
      div_le_div_of_nonneg_right bound realT.le
    _ = _ := by
      ring_nf
      rw [mul_inv_cancel₀ (ne_of_gt realT)]
      ring

end
end Cryptopals.RC4L2Bridge
