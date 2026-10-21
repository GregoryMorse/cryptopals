import RC4ScoreMoment

/-! Algebraic bridge from squared XOR count differences to the first
fixed-reference score moment. The pinned table bounds are separate. -/
namespace Cryptopals.RC4L2Math

open Cryptopals.RC4ScoreMoment

noncomputable section

abbrev Byte := Fin 256

def excess (a b : ℝ) : ℝ := (a-b)*(a+3*b)/(4*(a+b))

theorem excess_pair (a b : ℝ) (positive : a+b ≠ 0) :
    excess a b + excess b a = -(a-b)^2/(2*(a+b)) := by
  unfold excess
  rw [show b+a=a+b by ring, ← add_div]
  apply (div_eq_div_iff (mul_ne_zero (by norm_num) positive)
    (mul_ne_zero (by norm_num) positive)).mpr
  ring

theorem ceiling_upper (top bottom : Int) (positive : 0 < bottom) :
    ((-((-top)/bottom) : Int) : ℝ) ≤ (top : ℝ)/(bottom : ℝ)+1 := by
  have quotient := Int.mul_ediv_add_emod (-top) bottom
  have remainder := Int.emod_lt_of_pos (-top) positive
  have identity : (-((-top)/bottom))*bottom = top+(-top % bottom) := by
    nlinarith [quotient]
  have bound : (-((-top)/bottom))*bottom ≤ top+bottom := by
    rw [identity]
    omega
  have realPositive : (0 : ℝ) < bottom := by exact_mod_cast positive
  have rhs : (top : ℝ)/(bottom : ℝ)+1 =
      ((top : ℝ)+(bottom : ℝ))/(bottom : ℝ) := by
    field_simp
  rw [rhs]
  apply (le_div_iff₀ realPositive).mpr
  exact_mod_cast bound

theorem rounded_weight_upper (a b : Nat) (ha : 0 < a) (hb : 0 < b) :
    (roundedWeight a b : ℝ)/(2 : ℝ)^64 ≤
      excess (a : ℝ) (b : ℝ)/(b : ℝ) + 1/(2 : ℝ)^64 := by
  have denominatorPositive : (0 : Int) < 4*(b : Int)*((a : Int)+b) := by positivity
  have upper := ceiling_upper
    ((2 : Int)^64*((a : Int)-b)*((a : Int)+3*b))
    (4*(b : Int)*((a : Int)+b)) denominatorPositive
  change (roundedWeight a b : ℝ) ≤ _ at upper
  conv at upper =>
    rhs
    simp only [Int.cast_mul, Int.cast_pow, Int.cast_sub, Int.cast_add,
      Int.cast_natCast, Int.cast_ofNat]
  unfold excess
  have bNonzero : (b : ℝ) ≠ 0 := by positivity
  have sumNonzero : (a : ℝ)+(b : ℝ) ≠ 0 := by positivity
  field_simp at upper ⊢
  nlinarith [upper]

theorem rounded_weight_lower (a b : Nat) (ha : 0 < a) (hb : 0 < b) :
    excess (a : ℝ) (b : ℝ)/(b : ℝ) ≤
      (roundedWeight a b : ℝ)/(2 : ℝ)^64 := by
  have denominatorPositive : (0 : Int) < 4*(b : Int)*((a : Int)+b) := by positivity
  have lower := signed_ceiling_division_dominates
    ((2 : Int)^64*((a : Int)-b)*((a : Int)+3*b))
    (4*(b : Int)*((a : Int)+b)) denominatorPositive
  change _ ≤ (roundedWeight a b : ℝ) at lower
  conv at lower =>
    lhs
    simp only [Int.cast_mul, Int.cast_pow, Int.cast_sub, Int.cast_add,
      Int.cast_natCast, Int.cast_ofNat]
  unfold excess
  have bNonzero : (b : ℝ) ≠ 0 := by positivity
  have sumNonzero : (a : ℝ)+(b : ℝ) ≠ 0 := by positivity
  field_simp at lower ⊢
  nlinarith [lower]

theorem square_of_rounded_interval (x f ε : ℝ)
    (epsilonNonnegative : 0 ≤ ε) (lower : x ≤ f) (upper : f ≤ x+ε) :
    f^2 ≤ x^2+2*ε*|x|+ε^2 := by
  have error : |f-x| ≤ ε := by rw [abs_of_nonneg (by linarith)]; linarith
  have absolute : |f| ≤ |x|+ε := by
    calc
      |f| = |x+(f-x)| := congrArg abs (by ring)
      _ ≤ |x|+|f-x| := abs_add_le _ _
      _ ≤ |x|+ε := add_le_add_right error _
  have square := (sq_le_sq₀ (abs_nonneg f) (by positivity)).mpr absolute
  nlinarith [sq_abs f, sq_abs x]

theorem rounded_weight_square_upper (a b : Nat) (ha : 0 < a) (hb : 0 < b) :
    ((roundedWeight a b : ℝ)/(2 : ℝ)^64)^2 ≤
      (excess (a : ℝ) (b : ℝ)/(b : ℝ))^2 +
      2/(2 : ℝ)^64 * |excess (a : ℝ) (b : ℝ)/(b : ℝ)| +
      1/(2 : ℝ)^128 := by
  have result := square_of_rounded_interval _ _ (1/(2 : ℝ)^64)
    (by positivity) (rounded_weight_lower a b ha hb)
    (rounded_weight_upper a b ha hb)
  convert result using 1; ring_nf

theorem sum_excess_pair (row : Byte → ℝ) (shift : Byte)
    (positive : ∀ value, 0 < row value) :
    (∑ value : Byte, excess (row (value ^^^ shift)) (row value)) =
      -(∑ value : Byte,
        (row (value ^^^ shift)-row value)^2 /
          (4*(row (value ^^^ shift)+row value))) := by
  let f : Byte → ℝ := fun value => excess (row (value ^^^ shift)) (row value)
  have swapped :
      (∑ value : Byte, excess (row value) (row (value ^^^ shift))) =
        ∑ value : Byte, f value := by
    calc
      _ = ∑ value : Byte, f (value ^^^ shift) := by
        apply Finset.sum_congr rfl
        intro value _
        dsimp [f]
        have inv := (RC4Affinity.xorEquiv shift).left_inv value
        change value ^^^ shift ^^^ shift = value at inv
        rw [inv]
      _ = ∑ value : Byte, f value := RC4Affinity.sum_shift f shift
  have paired :
      2*(∑ value : Byte, f value) =
        ∑ value : Byte,
          (excess (row (value ^^^ shift)) (row value) +
            excess (row value) (row (value ^^^ shift))) := by
    rw [Finset.sum_add_distrib, swapped]
    dsimp [f]
    ring
  calc
    (∑ value : Byte, f value) =
        (1/2 : ℝ)*(∑ value : Byte,
          (excess (row (value ^^^ shift)) (row value) +
            excess (row value) (row (value ^^^ shift)))) := by linarith [paired]
    _ = -(∑ value : Byte,
        (row (value ^^^ shift)-row value)^2 /
          (4*(row (value ^^^ shift)+row value))) := by
      rw [Finset.mul_sum, ← Finset.sum_neg_distrib]
      apply Finset.sum_congr rfl
      intro value _
      have pair := excess_pair (row (value ^^^ shift)) (row value)
        (by linarith [positive (value ^^^ shift), positive value])
      rw [pair]
      have hs : row (value ^^^ shift)+row value ≠ 0 := by
        linarith [positive (value ^^^ shift), positive value]
      field_simp [hs]; ring

theorem sum_excess_le_l2 (row : Byte → ℝ) (shift : Byte) (M : ℝ)
    (positive : ∀ value, 0 < row value)
    (upper : ∀ value, row value ≤ M) :
    (∑ value : Byte, excess (row (value ^^^ shift)) (row value)) ≤
      -(∑ value : Byte, (row (value ^^^ shift)-row value)^2)/(8*M) := by
  have mPositive : 0 < M := lt_of_lt_of_le (positive 0) (upper 0)
  have pointwise (value : Byte) :
      (row (value ^^^ shift)-row value)^2/(8*M) ≤
        (row (value ^^^ shift)-row value)^2/
          (4*(row (value ^^^ shift)+row value)) := by
    have aPositive := positive (value ^^^ shift)
    have bPositive := positive value
    have denominator : row (value ^^^ shift)+row value ≤ 2*M := by
      linarith [upper (value ^^^ shift), upper value]
    apply (div_le_div_iff₀ (by positivity : (0 : ℝ) < 8*M)
      (by positivity : (0 : ℝ) < 4*(row (value ^^^ shift)+row value))).mpr
    exact mul_le_mul_of_nonneg_left (by linarith :
      4*(row (value ^^^ shift)+row value) ≤ 8*M) (sq_nonneg _)
  calc
    _ = -(∑ value : Byte,
        (row (value ^^^ shift)-row value)^2 /
          (4*(row (value ^^^ shift)+row value))) :=
      sum_excess_pair row shift positive
    _ ≤ -(∑ value : Byte,
        (row (value ^^^ shift)-row value)^2/(8*M)) := by
      exact neg_le_neg (Finset.sum_le_sum (fun value _ => pointwise value))
    _ = _ := by rw [← Finset.sum_div]; ring

theorem rounded_sum_upper (row : Byte → Nat) (shift : Byte)
    (positive : ∀ value, 0 < row value) :
    (∑ value : Byte, (row value : ℝ) *
      ((roundedWeight (row (value ^^^ shift)) (row value) : ℝ)/(2 : ℝ)^64)) ≤
    (∑ value : Byte, excess (row (value ^^^ shift)) (row value)) +
      (∑ value : Byte, (row value : ℝ))/(2 : ℝ)^64 := by
  calc
    _ ≤ ∑ value : Byte,
        (excess (row (value ^^^ shift)) (row value) +
          (row value : ℝ)/(2 : ℝ)^64) := by
      apply Finset.sum_le_sum
      intro value _
      have upper := rounded_weight_upper (row (value ^^^ shift)) (row value)
        (positive (value ^^^ shift)) (positive value)
      have positiveReal : (0 : ℝ) ≤ row value := Nat.cast_nonneg _
      have product := mul_le_mul_of_nonneg_left upper positiveReal
      have nonzero : (row value : ℝ) ≠ 0 := by exact_mod_cast (positive value).ne'
      convert product using 1; field_simp [nonzero]
    _ = _ := by rw [Finset.sum_add_distrib, ← Finset.sum_div]

theorem rounded_sum_le_l2 (row : Byte → Nat) (shift : Byte) (M : ℝ)
    (positive : ∀ value, 0 < row value)
    (upper : ∀ value, (row value : ℝ) ≤ M) :
    (∑ value : Byte, (row value : ℝ) *
      ((roundedWeight (row (value ^^^ shift)) (row value) : ℝ)/(2 : ℝ)^64)) ≤
      -(∑ value : Byte,
        ((row (value ^^^ shift) : ℝ)-row value)^2)/(8*M) +
          (∑ value : Byte, (row value : ℝ))/(2 : ℝ)^64 := by
  exact (rounded_sum_upper row shift positive).trans
    (add_le_add_left (sum_excess_le_l2 (fun value => (row value : ℝ)) shift M
      (fun value => by exact_mod_cast positive value) upper) _)

end
end Cryptopals.RC4L2Math
