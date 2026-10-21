import RC4L2Bridge
import RC4L2Variance

/-! Converts pointwise rounded-score square estimates into a reference-row
second-moment estimate, using the exact XOR-distance certificate. -/
namespace Cryptopals.RC4L2VarianceBridge

open Cryptopals.RC4L2Math Cryptopals.RC4L2Core Cryptopals.RC4L2Bridge
open Cryptopals.RC4ScoreMoment

noncomputable section

abbrev Byte := Fin 256

theorem reference_second_le_l2 (row : Byte → Nat) (shift : Byte)
    (m M : ℝ) (T : Nat)
    (hm : 0 < m) (spread : M ≤ 2*m)
    (lower : ∀ value, m ≤ (row value : ℝ))
    (upper : ∀ value, (row value : ℝ) ≤ M)
    (total : (∑ value : Byte, row value) = T) (Tpositive : 0 < T) :
    (∑ value : Byte, ((row value : ℝ)/T) *
      ((roundedWeight (row (value ^^^ shift)) (row value) : ℝ)/
        (2 : ℝ)^64)^2) ≤
      (shapeCap m M)^2*(xorL2 row shift : ℝ)/(m*T) +
        2/(2 : ℝ)^64 + 1/(2 : ℝ)^128 := by
  have bound :
      (∑ value : Byte, (row value : ℝ) *
        ((roundedWeight (row (value ^^^ shift)) (row value) : ℝ)/
          (2 : ℝ)^64)^2) ≤
      (shapeCap m M)^2*
        (∑ value : Byte, ((row (value ^^^ shift) : ℝ)-row value)^2)/m +
      (2/(2 : ℝ)^64 + 1/(2 : ℝ)^128)*
        (∑ value : Byte, (row value : ℝ)) := by
    calc
      _ ≤ ∑ value : Byte,
          ((shapeCap m M)^2*
            ((row (value ^^^ shift) : ℝ)-row value)^2/m +
            (2/(2 : ℝ)^64+1/(2 : ℝ)^128)*(row value : ℝ)) := by
        apply Finset.sum_le_sum
        intro value _
        exact rounded_weighted_square_le_l2 _ _ m M hm
          (lower (value ^^^ shift)) (lower value)
          (upper (value ^^^ shift)) (upper value) spread
      _ = _ := by
        simp only [Finset.sum_add_distrib, ← Finset.sum_div, ← Finset.mul_sum]
  rw [← xor_l2_real, ← Nat.cast_sum, total] at bound
  have realT : (0 : ℝ) < T := by exact_mod_cast Tpositive
  calc
    _ = (∑ value : Byte, (row value : ℝ) *
      ((roundedWeight (row (value ^^^ shift)) (row value) : ℝ)/
        (2 : ℝ)^64)^2)/T := by
      rw [Finset.sum_div]
      apply Finset.sum_congr rfl
      intro value _
      ring
    _ ≤ ((shapeCap m M)^2*(xorL2 row shift : ℝ)/m +
      (2/(2 : ℝ)^64+1/(2 : ℝ)^128)*(T : ℝ))/T :=
        div_le_div_of_nonneg_right bound realT.le
    _ = _ := by
      ring_nf
      rw [mul_inv_cancel₀ (ne_of_gt realT)]
      ring

end
end Cryptopals.RC4L2VarianceBridge
