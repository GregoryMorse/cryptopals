import RC4ReferenceAffinity

/-! Bounds for scoring RC4 ciphertexts against a fixed positive reference
    distribution. The published reference counts remain external data. -/
namespace Cryptopals.RC4FixedReference

open Cryptopals.RC4Affinity

abbrev Byte := Fin 256

theorem root_ratio_lipschitz
    (x y m : ℝ) (x_positive : 0 < x) (y_nonnegative : 0 ≤ y)
    (m_positive : 0 < m) (mx : m ≤ x ^ 2) (my : m ≤ y ^ 2) :
    |y / x - 1| ≤ |y ^ 2 - x ^ 2| / (2 * m) := by
  have xy : m ≤ x * y := by
    rcases le_total x y with h | h
    · nlinarith [mul_nonneg (le_of_lt x_positive) (sub_nonneg.mpr h)]
    · nlinarith [mul_nonneg y_nonnegative (sub_nonneg.mpr h)]
  have factor : 2 * m ≤ x * (y + x) := by nlinarith
  have ratio : |y / x - 1| = |y - x| / x := by
    have h : y / x - 1 = (y - x) / x := by
      field_simp
    rw [h, abs_div, abs_of_pos x_positive]
  have difference : |y ^ 2 - x ^ 2| = |y - x| * (y + x) := by
    have h : y ^ 2 - x ^ 2 = (y - x) * (y + x) := by ring
    rw [h, abs_mul, abs_of_nonneg (by linarith : 0 ≤ y + x)]
  rw [ratio, difference]
  apply (div_le_div_iff₀ x_positive (by linarith : 0 < 2 * m)).mpr
  nlinarith [mul_nonneg (abs_nonneg (y - x)) (sub_nonneg.mpr factor)]

theorem sqrt_ratio_lipschitz
    (a b m : ℝ) (m_positive : 0 < m)
    (ma : m ≤ a) (mb : m ≤ b) :
    |Real.sqrt (b / a) - 1| ≤ |b - a| / (2 * m) := by
  have a_positive : 0 < a := lt_of_lt_of_le m_positive ma
  have b_positive : 0 < b := lt_of_lt_of_le m_positive mb
  have h := root_ratio_lipschitz (Real.sqrt a) (Real.sqrt b) m
    (Real.sqrt_pos.2 a_positive) (Real.sqrt_nonneg b) m_positive
    (by rw [Real.sq_sqrt (le_of_lt a_positive)]; exact ma)
    (by rw [Real.sq_sqrt (le_of_lt b_positive)]; exact mb)
  simpa [Real.sqrt_div (le_of_lt b_positive) a,
    Real.sq_sqrt (le_of_lt a_positive),
    Real.sq_sqrt (le_of_lt b_positive)] using h

noncomputable def scoreMoment (p q : Byte → ℝ) (delta : Byte) : ℝ :=
  ∑ value : Byte, p value *
    Real.sqrt (q (value ^^^ delta) / q value)

private theorem reference_weight_identity
    (a b : ℝ) (a_positive : 0 < a) (b_nonnegative : 0 ≤ b) :
    a * Real.sqrt (b / a) = Real.sqrt (a * b) := by
  rw [Real.sqrt_div b_nonnegative a,
    Real.sqrt_mul (le_of_lt a_positive)]
  have root_positive := Real.sqrt_pos.2 a_positive
  have square := Real.sq_sqrt (le_of_lt a_positive)
  field_simp
  calc
    a * Real.sqrt b = (Real.sqrt a) ^ 2 * Real.sqrt b := by rw [square]
    _ = Real.sqrt b * (Real.sqrt a) ^ 2 := by ring

theorem fixed_reference_moment_bound
    (p q : Byte → ℝ) (delta : Byte) (m epsilon : ℝ)
    (m_positive : 0 < m) (epsilon_nonnegative : 0 ≤ epsilon)
    (q_lower : ∀ value, m ≤ q value)
    (p_normalized : (∑ value : Byte, p value) = 1)
    (q_normalized : (∑ value : Byte, q value) = 1)
    (close : ∀ value, |p value - q value| ≤ epsilon) :
    scoreMoment p q delta ≤ affinity q delta +
      epsilon / (2 * m) *
        (∑ value : Byte, |q (value ^^^ delta) - q value|) := by
  let weight : Byte → ℝ := fun value =>
    Real.sqrt (q (value ^^^ delta) / q value)
  have weight_bound (value : Byte) :
      |weight value - 1| ≤
        |q (value ^^^ delta) - q value| / (2 * m) := by
    exact sqrt_ratio_lipschitz (q value) (q (value ^^^ delta)) m
      m_positive (q_lower value) (q_lower (value ^^^ delta))
  have reference_sum :
      (∑ value : Byte, q value * weight value) = affinity q delta := by
    unfold affinity
    apply Finset.sum_congr rfl
    intro value _
    exact reference_weight_identity _ _
      (lt_of_lt_of_le m_positive (q_lower value))
      (le_trans (le_of_lt m_positive) (q_lower (value ^^^ delta)))
  have correction_sum :
      (∑ value : Byte, (p value - q value) * (weight value - 1)) =
        scoreMoment p q delta - affinity q delta := by
    have zero : (∑ value : Byte, (p value - q value)) = 0 := by
      rw [Finset.sum_sub_distrib, p_normalized, q_normalized]
      ring
    change (∑ value : Byte, (p value - q value) * (weight value - 1)) =
      (∑ value : Byte, p value * weight value) - affinity q delta
    rw [← reference_sum]
    simp only [sub_mul, mul_sub, Finset.sum_sub_distrib]
    have hp : (∑ value : Byte, p value * 1) = 1 := by
      simpa using p_normalized
    have hq : (∑ value : Byte, q value * 1) = 1 := by
      simpa using q_normalized
    rw [hp, hq]
    linarith
  have per_value (value : Byte) :
      (p value - q value) * (weight value - 1) ≤
        epsilon / (2 * m) *
          |q (value ^^^ delta) - q value| := by
    have hclose := close value
    have hweight := weight_bound value
    have product := mul_le_mul_of_nonneg_right hclose
      (abs_nonneg (weight value - 1))
    have product' := mul_le_mul_of_nonneg_left hweight epsilon_nonnegative
    calc
      _ ≤ |p value - q value| * |weight value - 1| := by
        simpa [abs_mul] using
          (le_abs_self ((p value - q value) * (weight value - 1)))
      _ ≤ epsilon * |weight value - 1| := product
      _ ≤ epsilon *
          (|q (value ^^^ delta) - q value| / (2 * m)) := product'
      _ = epsilon / (2 * m) *
          |q (value ^^^ delta) - q value| := by ring
  have sum_bound := Finset.sum_le_sum
    (fun value (_ : value ∈ (Finset.univ : Finset Byte)) => per_value value)
  rw [correction_sum, ← Finset.mul_sum] at sum_bound
  linarith

end Cryptopals.RC4FixedReference
