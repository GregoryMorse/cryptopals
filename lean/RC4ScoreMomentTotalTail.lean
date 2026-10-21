import RC4ScoreMomentReference

/-! Total-calibration tails. Population mean/second-moment interior bounds
are explicit premises; this file does not prove those bounds for RC4.
-/
namespace Cryptopals.RC4ScoreMomentTotalTail

open RC4ScoreMoment RC4Affinity
open Classical

noncomputable section

abbrev Byte := Fin 256

def radius (position : Fin 2) : ℝ := if position = 0 then (1/2)^22 else (1/2)^23

def minimumSamples : Nat := 100*2^29

theorem upper_mean_tail (p f : Byte → ℝ) (n : Nat) (b v epsilon t : ℝ)
    (nonnegative : ∀ value, 0 ≤ p value) (normalized : (∑ value : Byte, p value) = 1)
    (bounded : ∀ value, |f value| ≤ b)
    (second : mean p (fun value => (f value)^2) ≤ v)
    (tilt : 0 ≤ t) (small : |t| * (2*b) ≤ 1) :
    upperBadMass p (fun value => f value-mean p f) n (n*epsilon) ≤
      Real.exp (-t*(n*epsilon)+n*(v*t^2)) := by
  have negMean : mean p (fun value => -f value) = -mean p f := by
    simp only [mean, mul_neg, Finset.sum_neg_distrib]
  have same : (fun value => mean p (fun value => -f value)-(-f value)) =
      (fun value => f value-mean p f) := by
    funext value
    rw [negMean]
    ring
  have bound := lower_mean_tail p (fun value => -f value) n b v epsilon t
    nonnegative normalized (fun value => by simpa only [abs_neg] using bounded value)
    (by simpa only [neg_sq] using second) tilt small
  rw [same] at bound
  exact bound

theorem squared_upper_tail (p f : Byte → ℝ) (n : Nat) (b v epsilon t : ℝ)
    (nonnegative : ∀ value, 0 ≤ p value) (normalized : (∑ value : Byte, p value) = 1)
    (bNonnegative : 0 ≤ b) (bounded : ∀ value, |f value| ≤ b)
    (second : mean p (fun value => (f value)^2) ≤ v)
    (tilt : 0 ≤ t) (small : |t| * (2*b^2) ≤ 1) :
    upperBadMass p (fun value => (f value)^2-mean p (fun value => (f value)^2)) n (n*epsilon) ≤
      Real.exp (-t*(n*epsilon)+n*(b^2*v*t^2)) := by
  have squares (value : Byte) : (f value)^2 ≤ b^2 := by
    simpa only [sq_abs] using (sq_le_sq₀ (abs_nonneg _) bNonnegative).mpr (bounded value)
  have fourth : mean p (fun value => ((f value)^2)^2) ≤ b^2*v := by
    calc
      _ ≤ ∑ value : Byte, p value*(b^2*(f value)^2) := by
        exact Finset.sum_le_sum (fun value _ => mul_le_mul_of_nonneg_left
          (by nlinarith [mul_le_mul_of_nonneg_right (squares value) (sq_nonneg (f value))])
          (nonnegative value))
      _ = b^2*mean p (fun value => (f value)^2) := by
        simp only [mean, Finset.mul_sum]
        apply Finset.sum_congr rfl
        intro value _
        ring
      _ ≤ b^2*v := mul_le_mul_of_nonneg_left second (sq_nonneg b)
  exact upper_mean_tail p (fun value => (f value)^2) n (b^2) (b^2*v) epsilon t
    nonnegative normalized (fun value => by rw [abs_of_nonneg (sq_nonneg _)]; exact squares value)
    fourth tilt small

def rejectedMass (p f : Byte → ℝ) (n : Nat) (h epsilon v eta : ℝ) : ℝ :=
  ∑ sample : Fin n → Byte,
    if ¬guardAccepted f n h epsilon v eta sample then sampleWeight p sample else 0

theorem rejection_le_tails (p f : Byte → ℝ) (n : Nat) (h epsilon v : ℝ)
    (nonnegative : ∀ value, 0 ≤ p value)
    (meanInterior : mean p f ≤ -h-2*epsilon)
    (secondInterior : mean p (fun value => (f value)^2) ≤ v-2*epsilon) :
    rejectedMass p f n h epsilon v epsilon ≤
      upperBadMass p (fun value => f value-mean p f) n (n*epsilon) +
      upperBadMass p (fun value => (f value)^2-mean p (fun value => (f value)^2)) n (n*epsilon) := by
  unfold rejectedMass upperBadMass
  rw [← Finset.sum_add_distrib]
  apply Finset.sum_le_sum
  intro sample _
  have positive : 0 ≤ sampleWeight p sample :=
    Finset.prod_nonneg (fun i _ => nonnegative (sample i))
  by_cases accepted : guardAccepted f n h epsilon v epsilon sample
  · simp only [accepted, not_true_eq_false, ite_false]
    split_ifs <;> positivity
  · have event : n*epsilon ≤ ∑ i : Fin n, (f (sample i)-mean p f) ∨
        n*epsilon ≤ ∑ i : Fin n, ((f (sample i))^2-mean p (fun value => (f value)^2)) := by
      simp only [guardAccepted, not_and_or, not_le] at accepted
      simp only [Finset.sum_sub_distrib, Finset.sum_const, Finset.card_fin, nsmul_eq_mul]
      rcases accepted with first | second
      · left
        have bound := mul_le_mul_of_nonneg_left meanInterior (Nat.cast_nonneg (α := ℝ) n)
        nlinarith
      · right
        have bound := mul_le_mul_of_nonneg_left secondInterior (Nat.cast_nonneg (α := ℝ) n)
        nlinarith
    simp only [accepted, not_false_eq_true, ite_true]
    rcases event with first | second
    · simp only [first, ite_true]
      split_ifs <;> linarith
    · simp only [second, ite_true]
      split_ifs <;> linarith

theorem row_rejection_100 (p f : Byte → ℝ) (n : Nat) (position : Fin 2)
    (budget : minimumSamples ≤ n)
    (nonnegative : ∀ value, 0 ≤ p value) (normalized : (∑ value : Byte, p value) = 1)
    (bounded : ∀ value, |f value| ≤ 1/16)
    (meanInterior : mean p f ≤ -(1/2 : ℝ)^22-2*radius position)
    (secondInterior : mean p (fun value => (f value)^2) ≤ varianceCap position-2*radius position) :
    rejectedMass p f n ((1/2)^22) (radius position) (varianceCap position) (radius position) ≤
      2*Real.exp (-100) := by
  have radiusPositive : 0 ≤ radius position := by unfold radius; split_ifs <;> positivity
  have second : mean p (fun value => (f value)^2) ≤ varianceCap position := by linarith
  have firstBound := upper_mean_tail p f n (1/16) (varianceCap position) (radius position)
    (1/32) nonnegative normalized bounded second (by norm_num) (by norm_num)
  have squareBound := squared_upper_tail p f n (1/16) (varianceCap position) (radius position)
    8 nonnegative normalized (by norm_num) bounded second (by norm_num) (by norm_num)
  have nBound : (100*2^29 : ℝ) ≤ n := by exact_mod_cast budget
  have firstExponent : -(1/32 : ℝ)*(n*radius position)+n*(varianceCap position*(1/32)^2) ≤ -100 := by
    fin_cases position <;> norm_num [radius, varianceCap] <;> linarith
  have secondExponent : -(8 : ℝ)*(n*radius position)+n*((1/16)^2*varianceCap position*8^2) ≤ -100 := by
    fin_cases position <;> norm_num [radius, varianceCap] <;> linarith
  exact (rejection_le_tails p f n _ _ _ nonnegative meanInterior secondInterior).trans
    (by linarith [firstBound.trans (Real.exp_le_exp.mpr firstExponent),
      squareBound.trans (Real.exp_le_exp.mpr secondExponent)])

theorem row_false_guard_100 (p f : Byte → ℝ) (n : Nat) (position : Fin 2)
    (budget : minimumSamples ≤ n)
    (nonnegative : ∀ value, 0 ≤ p value) (normalized : (∑ value : Byte, p value) = 1)
    (bounded : ∀ value, |f value| ≤ 1/16)
    (badMean : -(1/2 : ℝ)^22 < mean p f) :
    acceptedMass p f n ((1/2)^22) (radius position) (varianceCap position) (radius position) ≤
      2*Real.exp (-100) := by
  have bound := false_guard_bound p f n (1/16) ((1/2)^22) (radius position)
    (varianceCap position) (radius position) (1/32) 8 nonnegative normalized
    (by norm_num) bounded badMean (by norm_num) (by norm_num) (by norm_num) (by norm_num)
  have nBound : (100*2^29 : ℝ) ≤ n := by exact_mod_cast budget
  have firstExponent : -(1/32 : ℝ)*(n*radius position)+n*(varianceCap position*(1/32)^2) ≤ -100 := by
    fin_cases position <;> norm_num [radius, varianceCap] <;> linarith
  have secondExponent : (n : ℝ)*(-(8 : ℝ)*radius position+8^2*(1/16)^2*varianceCap position) ≤ -100 := by
    fin_cases position <;> norm_num [radius, varianceCap] <;> linarith
  exact bound.trans (by linarith [Real.exp_le_exp.mpr firstExponent, Real.exp_le_exp.mpr secondExponent])

end
end Cryptopals.RC4ScoreMomentTotalTail
