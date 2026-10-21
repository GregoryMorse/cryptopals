import RC4BernoulliMGF
import RC4FixedReferenceTail

/-! Direct score-moment calibration avoids per-bin population closeness.
False qualification is bounded for every byte law. Calibration rejection
is not part of that selective event and needs a separate completeness law.
-/
namespace Cryptopals.RC4ScoreMoment

noncomputable section

open Finset
open RC4Affinity

abbrev Byte := Fin 256

def rootUpper (a b : ℝ) : ℝ := (a^2 + 6*a*b + b^2) / (4*b*(a+b))

theorem root_upper_positive (a b : ℝ) (ha : 0 < a) (hb : 0 < b) :
    0 < rootUpper a b := by
  unfold rootUpper
  positivity

theorem root_upper_square_error (a b : ℝ) (ha : 0 < a) (hb : 0 < b) :
    (rootUpper a b)^2 - a/b = (a-b)^4 / (16*b^2*(a+b)^2) := by
  unfold rootUpper
  have sum : a+b ≠ 0 := by positivity
  field_simp
  ring

theorem sqrt_le_root_upper (a b : ℝ) (ha : 0 < a) (hb : 0 < b) :
    Real.sqrt (a/b) ≤ rootUpper a b := by
  apply Real.sqrt_le_iff.mpr
  refine ⟨(root_upper_positive a b ha hb).le, ?_⟩
  have error := root_upper_square_error a b ha hb
  have nonnegative : 0 ≤ (a-b)^4 / (16*b^2*(a+b)^2) := by positivity
  linarith

def roundedWeight (a b : Nat) : Int :=
  -(-((2 : Int)^64*((a : Int)-b)*((a : Int)+3*b)) /
    (4*(b : Int)*((a : Int)+b)))

theorem signed_ceiling_division_dominates (top bottom : Int) (positive : 0 < bottom) :
    (top : ℝ)/(bottom : ℝ) ≤ ((-((-top)/bottom) : Int) : ℝ) := by
  apply (div_le_iff₀ (by exact_mod_cast positive : (0 : ℝ) < bottom)).mpr
  have division := Int.ediv_mul_le (-top) positive.ne'
  have integerBound : top ≤ (-((-top)/bottom))*bottom := by nlinarith
  exact_mod_cast integerBound

theorem rounded_weight_dominates (a b : Nat) (ha : 0 < a) (hb : 0 < b) :
    Real.sqrt ((a : ℝ)/(b : ℝ)) ≤ 1 + (roundedWeight a b : ℝ)/(2 : ℝ)^64 := by
  have positive : 0 < 4*(b : Int)*((a : Int)+b) := by positivity
  have bound := signed_ceiling_division_dominates
    ((2 : Int)^64*((a : Int)-b)*((a : Int)+3*b))
    (4*(b : Int)*((a : Int)+b)) positive
  have root := sqrt_le_root_upper (a : ℝ) (b : ℝ) (by positivity) (by positivity)
  have identity : rootUpper (a : ℝ) (b : ℝ) = 1 +
      ((2 : ℝ)^64*((a : ℝ)-b)*((a : ℝ)+3*b) / (4*(b : ℝ)*((a : ℝ)+b))) / (2 : ℝ)^64 := by
    unfold rootUpper
    have bn : (b : ℝ) ≠ 0 := by positivity
    have sn : (a : ℝ)+b ≠ 0 := by positivity
    field_simp
    ring
  rw [identity] at root
  conv at bound =>
    lhs
    simp only [Int.cast_mul, Int.cast_pow, Int.cast_sub, Int.cast_add,
      Int.cast_natCast, Int.cast_ofNat]
  change _ ≤ (roundedWeight a b : ℝ) at bound
  have scalePositive : (0 : ℝ) ≤ (2 : ℝ)^64 := by positivity
  exact root.trans (by linarith [div_le_div_of_nonneg_right bound scalePositive])

def mean (p f : Byte → ℝ) : ℝ := ∑ value : Byte, p value * f value

theorem mean_bounds (p f : Byte → ℝ) (b : ℝ)
    (nonnegative : ∀ value, 0 ≤ p value) (normalized : (∑ value : Byte, p value) = 1)
    (bounded : ∀ value, |f value| ≤ b) : |mean p f| ≤ b := by
  unfold mean
  calc
    |∑ value : Byte, p value * f value| ≤ ∑ value : Byte, |p value * f value| :=
      Finset.abs_sum_le_sum_abs _ _
    _ = ∑ value : Byte, p value * |f value| := by
      simp only [abs_mul, abs_of_nonneg (nonnegative _)]
    _ ≤ ∑ value : Byte, p value * b :=
      Finset.sum_le_sum (fun value _ => mul_le_mul_of_nonneg_left (bounded value) (nonnegative value))
    _ = b := by rw [← Finset.sum_mul, normalized, one_mul]

theorem centered_second_moment (p f : Byte → ℝ)
    (normalized : (∑ value : Byte, p value) = 1) :
    mean p (fun value => (f value - mean p f)^2) =
      mean p (fun value => (f value)^2) - (mean p f)^2 := by
  calc
    _ = ∑ value : Byte, (p value * (f value)^2 -
        (2*mean p f)*(p value*f value) + (mean p f)^2*p value) := by
      apply Finset.sum_congr rfl
      intro value _
      ring
    _ = mean p (fun value => (f value)^2) - 2*mean p f*mean p f + (mean p f)^2 := by
      rw [Finset.sum_add_distrib, Finset.sum_sub_distrib,
        ← Finset.mul_sum, ← Finset.mul_sum, normalized, mul_one]
      rfl
    _ = _ := by ring

theorem centered_exponential_moment (p f : Byte → ℝ) (b v t : ℝ)
    (nonnegative : ∀ value, 0 ≤ p value) (normalized : (∑ value : Byte, p value) = 1)
    (bounded : ∀ value, |f value| ≤ b)
    (second : mean p (fun value => (f value)^2) ≤ v)
    (small : |t| * (2*b) ≤ 1) :
    mean p (fun value => Real.exp (t * (mean p f - f value))) ≤ Real.exp (v*t^2) := by
  have meanBound := mean_bounds p f b nonnegative normalized bounded
  have centeredBound (value : Byte) : |t * (mean p f - f value)| ≤ 1 := by
    rw [abs_mul]
    have triangle := abs_sub_le (mean p f) 0 (f value)
    simp only [sub_zero, zero_sub, abs_neg] at triangle
    exact (mul_le_mul_of_nonneg_left (triangle.trans (by linarith [bounded value]))
      (abs_nonneg t)).trans small
  have variance := centered_second_moment p f normalized
  have centeredZero : mean p (fun value => mean p f - f value) = 0 := by
    simp only [mean, mul_sub, Finset.sum_sub_distrib, ← Finset.sum_mul, normalized, one_mul]
    ring
  have first : mean p (fun value => Real.exp (t * (mean p f - f value))) ≤
      1 + v*t^2 := by
    calc
      _ ≤ mean p (fun value => 1 + t*(mean p f - f value) + (t*(mean p f - f value))^2) := by
        exact Finset.sum_le_sum (fun value _ => mul_le_mul_of_nonneg_left
          (RC4BernoulliTailBudget.exp_le_quadratic _ (centeredBound value)) (nonnegative value))
      _ = 1 + t*mean p (fun value => mean p f - f value) +
          t^2*mean p (fun value => (f value - mean p f)^2) := by
        simp only [mean, mul_add, mul_one, Finset.sum_add_distrib]
        rw [normalized, Finset.mul_sum, Finset.mul_sum]
        congr 1
        · congr 1; apply Finset.sum_congr rfl; intro value _; ring
        · apply Finset.sum_congr rfl; intro value _; ring
      _ ≤ 1 + v*t^2 := by rw [centeredZero, variance]; nlinarith [sq_nonneg (mean p f)]
  exact first.trans (by linarith [Real.add_one_le_exp (v*t^2)])

def upperBadMass (p f : Byte → ℝ) (n : Nat) (threshold : ℝ) : ℝ :=
  ∑ sample : Fin n → Byte,
    if threshold ≤ ∑ i : Fin n, f (sample i) then sampleWeight p sample else 0

theorem finite_exponential_markov (p f : Byte → ℝ) (n : Nat) (threshold t : ℝ)
    (nonnegative : ∀ value, 0 ≤ p value) (tilt : 0 ≤ t) :
    upperBadMass p f n threshold ≤
      Real.exp (-t*threshold) * (mean p (fun value => Real.exp (t*f value)))^n := by
  classical
  have weightPositive (sample : Fin n → Byte) : 0 ≤ sampleWeight p sample :=
    Finset.prod_nonneg (fun i _ => nonnegative (sample i))
  have exponentialProduct (sample : Fin n → Byte) :
      (∏ i : Fin n, Real.exp (t*f (sample i))) =
        Real.exp (t * ∑ i : Fin n, f (sample i)) := by
    rw [Finset.mul_sum, Real.exp_sum]
  calc
    upperBadMass p f n threshold ≤
        ∑ sample : Fin n → Byte, Real.exp (-t*threshold) *
          (sampleWeight p sample * ∏ i : Fin n, Real.exp (t*f (sample i))) := by
      apply Finset.sum_le_sum
      intro sample _
      rw [exponentialProduct]
      split_ifs with event
      · have exponent : 0 ≤ -t*threshold + t*(∑ i : Fin n, f (sample i)) :=
          by nlinarith
        have larger : 1 ≤ Real.exp (-t*threshold) *
            Real.exp (t*∑ i : Fin n, f (sample i)) := by
          rw [← Real.exp_add]
          exact Real.one_le_exp_iff.mpr exponent
        nlinarith [mul_nonneg (weightPositive sample) (sub_nonneg.mpr larger)]
      · exact mul_nonneg (Real.exp_pos _).le
          (mul_nonneg (weightPositive sample) (Real.exp_pos _).le)
    _ = Real.exp (-t*threshold) *
        (mean p (fun value => Real.exp (t*f value)))^n := by
      rw [← Finset.mul_sum]
      congr 1
      simp only [sampleWeight, ← Finset.prod_mul_distrib]
      exact (Fintype.sum_pow (fun value : Byte => p value * Real.exp (t*f value)) n).symm

theorem lower_mean_tail (p f : Byte → ℝ) (n : Nat) (b v epsilon t : ℝ)
    (nonnegative : ∀ value, 0 ≤ p value) (normalized : (∑ value : Byte, p value) = 1)
    (bounded : ∀ value, |f value| ≤ b)
    (second : mean p (fun value => (f value)^2) ≤ v)
    (tilt : 0 ≤ t) (small : |t| * (2*b) ≤ 1) :
    upperBadMass p (fun value => mean p f - f value) n (n*epsilon) ≤
      Real.exp (-t*(n*epsilon) + n*(v*t^2)) := by
  have markov := finite_exponential_markov p (fun value => mean p f - f value)
    n (n*epsilon) t nonnegative tilt
  have moment := centered_exponential_moment p f b v t nonnegative normalized bounded second small
  have momentPositive : 0 ≤ mean p (fun value => Real.exp (t*(mean p f - f value))) :=
    Finset.sum_nonneg (fun value _ => mul_nonneg (nonnegative value) (Real.exp_pos _).le)
  apply markov.trans
  calc
    _ ≤ Real.exp (-t*(n*epsilon)) * (Real.exp (v*t^2))^n :=
      mul_le_mul_of_nonneg_left (pow_le_pow_left₀ momentPositive moment n) (Real.exp_pos _).le
    _ = _ := by rw [← Real.exp_nat_mul, ← Real.exp_add]

theorem second_moment_exponential (p f : Byte → ℝ) (b v s : ℝ)
    (nonnegative : ∀ value, 0 ≤ p value) (normalized : (∑ value : Byte, p value) = 1)
    (bPositive : 0 ≤ b) (bounded : ∀ value, |f value| ≤ b)
    (large : v ≤ mean p (fun value => (f value)^2))
    (tilt : 0 ≤ s) (small : s*b^2 ≤ 1) :
    mean p (fun value => Real.exp (-s*(f value)^2)) ≤ Real.exp ((-s+s^2*b^2)*v) := by
  have squareBound (value : Byte) : (f value)^2 ≤ b^2 := by
    simpa only [sq_abs] using (sq_le_sq₀ (abs_nonneg _) bPositive).mpr (bounded value)
  have coefficient : -s+s^2*b^2 ≤ 0 := by nlinarith
  have pointwise (value : Byte) : Real.exp (-s*(f value)^2) ≤
      1 + (-s+s^2*b^2)*(f value)^2 := by
    have within : |-s*(f value)^2| ≤ 1 := by
      rw [abs_mul, abs_neg, abs_of_nonneg tilt, abs_of_nonneg (sq_nonneg _)]
      exact (mul_le_mul_of_nonneg_left (squareBound value) tilt).trans small
    have expBound := RC4BernoulliTailBudget.exp_le_quadratic _ within
    have fourth : (f value)^4 ≤ b^2*(f value)^2 := by
      nlinarith [mul_nonneg (sub_nonneg.mpr (squareBound value)) (sq_nonneg (f value))]
    nlinarith [mul_nonneg (sq_nonneg s) (sub_nonneg.mpr fourth)]
  calc
    _ ≤ mean p (fun value => 1 + (-s+s^2*b^2)*(f value)^2) :=
      Finset.sum_le_sum (fun value _ => mul_le_mul_of_nonneg_left (pointwise value) (nonnegative value))
    _ = 1 + (-s+s^2*b^2)*mean p (fun value => (f value)^2) := by
      simp only [mean, mul_add, mul_one, Finset.sum_add_distrib, normalized, Finset.mul_sum]
      congr 1
      apply Finset.sum_congr rfl
      intro value _
      ring
    _ ≤ 1 + (-s+s^2*b^2)*v := by nlinarith [mul_nonpos_of_nonpos_of_nonneg coefficient (sub_nonneg.mpr large)]
    _ ≤ Real.exp ((-s+s^2*b^2)*v) := by linarith [Real.add_one_le_exp ((-s+s^2*b^2)*v)]

theorem lower_second_moment_tail (p f : Byte → ℝ) (n : Nat) (b v eta s : ℝ)
    (nonnegative : ∀ value, 0 ≤ p value) (normalized : (∑ value : Byte, p value) = 1)
    (bPositive : 0 ≤ b) (bounded : ∀ value, |f value| ≤ b)
    (large : v ≤ mean p (fun value => (f value)^2))
    (tilt : 0 ≤ s) (small : s*b^2 ≤ 1) :
    upperBadMass p (fun value => -(f value)^2) n (-n*(v-eta)) ≤
      Real.exp (n*(-s*eta+s^2*b^2*v)) := by
  have markov := finite_exponential_markov p (fun value => -(f value)^2)
    n (-n*(v-eta)) s nonnegative tilt
  have moment := second_moment_exponential p f b v s nonnegative normalized bPositive bounded large tilt small
  have momentPositive : 0 ≤ mean p (fun value => Real.exp (s*(-(f value)^2))) :=
    Finset.sum_nonneg (fun value _ => mul_nonneg (nonnegative value) (Real.exp_pos _).le)
  apply markov.trans
  calc
    _ ≤ Real.exp (-s*(-n*(v-eta))) * (Real.exp ((-s+s^2*b^2)*v))^n := by
      apply mul_le_mul_of_nonneg_left _ (Real.exp_pos _).le
      apply pow_le_pow_left₀ momentPositive
      simpa only [mul_neg, neg_mul] using moment
    _ = _ := by
      rw [← Real.exp_nat_mul, ← Real.exp_add]
      congr 1
      ring

def guardAccepted (f : Byte → ℝ) (n : Nat) (h epsilon v eta : ℝ)
    (sample : Fin n → Byte) : Prop :=
  (∑ i : Fin n, f (sample i)) ≤ -(n : ℝ)*(h+epsilon) ∧
    (∑ i : Fin n, (f (sample i))^2) ≤ (n : ℝ)*(v-eta)

def acceptedMass (p f : Byte → ℝ) (n : Nat) (h epsilon v eta : ℝ) : ℝ := by
  classical
  exact ∑ sample : Fin n → Byte,
    if guardAccepted f n h epsilon v eta sample then sampleWeight p sample else 0

theorem false_guard_bound (p f : Byte → ℝ) (n : Nat) (b h epsilon v eta t s : ℝ)
    (nonnegative : ∀ value, 0 ≤ p value) (normalized : (∑ value : Byte, p value) = 1)
    (bPositive : 0 ≤ b) (bounded : ∀ value, |f value| ≤ b)
    (badMean : -h < mean p f) (tilt : 0 ≤ t) (small : |t| * (2*b) ≤ 1)
    (squareTilt : 0 ≤ s) (squareSmall : s*b^2 ≤ 1) :
    acceptedMass p f n h epsilon v eta ≤
      Real.exp (-t*(n*epsilon) + n*(v*t^2)) +
        Real.exp (n*(-s*eta+s^2*b^2*v)) := by
  classical
  by_cases variance : mean p (fun value => (f value)^2) ≤ v
  · have included : acceptedMass p f n h epsilon v eta ≤
        upperBadMass p (fun value => mean p f - f value) n (n*epsilon) := by
      apply Finset.sum_le_sum
      intro sample _
      by_cases accepted : guardAccepted f n h epsilon v eta sample
      · have first := accepted.1
        have event : n*epsilon ≤ ∑ i : Fin n, (mean p f - f (sample i)) := by
          rw [Finset.sum_sub_distrib, Finset.sum_const, Finset.card_fin, nsmul_eq_mul]
          have := Nat.cast_nonneg (α := ℝ) n
          nlinarith
        simp only [accepted, event, ↓reduceIte]
        exact le_rfl
      · simp only [accepted, ↓reduceIte]
        split_ifs
        · exact Finset.prod_nonneg (fun i _ => nonnegative (sample i))
        · exact le_rfl
    exact (included.trans (lower_mean_tail p f n b v epsilon t nonnegative normalized
      bounded variance tilt small)).trans (le_add_of_nonneg_right (Real.exp_pos _).le)
  · have included : acceptedMass p f n h epsilon v eta ≤
        upperBadMass p (fun value => -(f value)^2) n (-n*(v-eta)) := by
      apply Finset.sum_le_sum
      intro sample _
      by_cases accepted : guardAccepted f n h epsilon v eta sample
      · have event : -n*(v-eta) ≤ ∑ i : Fin n, -(f (sample i))^2 := by
          rw [Finset.sum_neg_distrib]
          linarith [accepted.2]
        simp only [accepted, event, ↓reduceIte]
        exact le_rfl
      · simp only [accepted, ↓reduceIte]
        split_ifs
        · exact Finset.prod_nonneg (fun i _ => nonnegative (sample i))
        · exact le_rfl
    exact (included.trans (lower_second_moment_tail p f n b v eta s nonnegative normalized
      bPositive bounded (le_of_lt (lt_of_not_ge variance)) squareTilt squareSmall)).trans
        (le_add_of_nonneg_left (Real.exp_pos _).le)

theorem upper_weights_bound_score_moment (p q f : Byte → ℝ) (shift : Byte)
    (nonnegative : ∀ value, 0 ≤ p value) (normalized : (∑ value : Byte, p value) = 1)
    (dominates : ∀ value, Real.sqrt (q (value ^^^ shift) / q value) ≤ 1 + f value) :
    RC4FixedReference.scoreMoment p q shift ≤ 1 + mean p f := by
  calc
    _ ≤ ∑ value : Byte, p value * (1 + f value) :=
      Finset.sum_le_sum (fun value _ => mul_le_mul_of_nonneg_left (dominates value) (nonnegative value))
    _ = _ := by simp only [mean, mul_add, mul_one, Finset.sum_add_distrib, normalized]

def varianceCap (position : Fin 2) : ℝ := if position = 0 then (1/2)^18 else (1/2)^19
def meanRadius (position : Fin 2) : ℝ := if position = 0 then (1/2)^21 else (1/2)^22
def varianceRadius (position : Fin 2) : ℝ := meanRadius position

theorem row_false_guard_100 (p f : Byte → ℝ) (n : Nat) (position : Fin 2)
    (budget : 100*2^27 ≤ n)
    (nonnegative : ∀ value, 0 ≤ p value) (normalized : (∑ value : Byte, p value) = 1)
    (bounded : ∀ value, |f value| ≤ 1/16)
    (badMean : -(1/2 : ℝ)^22 < mean p f) :
    acceptedMass p f n ((1/2)^22) (meanRadius position)
      (varianceCap position) (varianceRadius position) ≤ 2*Real.exp (-100) := by
  have bound := false_guard_bound p f n (1/16) ((1/2)^22) (meanRadius position)
    (varianceCap position) (varianceRadius position) (1/16) 16 nonnegative normalized
    (by norm_num) bounded badMean (by norm_num) (by norm_num) (by norm_num) (by norm_num)
  have nBound : (100*2^27 : ℝ) ≤ n := by exact_mod_cast budget
  have first : -(1/16 : ℝ)*(n*meanRadius position) +
      n*(varianceCap position*(1/16)^2) ≤ -100 := by
    fin_cases position <;> norm_num [meanRadius, varianceCap] <;> linarith
  have second : (n : ℝ)*(-(16 : ℝ)*varianceRadius position +
      16^2*(1/16)^2*varianceCap position) ≤ -100 := by
    fin_cases position <;> norm_num [varianceRadius, meanRadius, varianceCap] <;> linarith
  exact bound.trans (by nlinarith [Real.exp_le_exp.mpr first, Real.exp_le_exp.mpr second])

theorem calibration_union_budget_130 :
    1020*Real.exp (-100) ≤ (1/2 : ℝ)^130 := by
  have power : Real.exp (-(100 : ℝ)) = Real.exp (-1)^(100 : Nat) := by
    simpa using Real.exp_nat_mul (-1) 100
  rw [power]
  calc
    _ ≤ 1020*(3/8 : ℝ)^(100 : Nat) := by
      gcongr
      exact RC4BernoulliTailBudget.exp_neg_one_le_three_eighths
    _ ≤ _ := by norm_num

end
end Cryptopals.RC4ScoreMoment
