import Mathlib.Tactic
import Mathlib.Algebra.Polynomial.OfFn

/-! Formal Newton inversion for the reversed monic modulus used by the
large-degree Schoof reducers. The constant term is one, so precision starts
at one coefficient. Each `B * (2 - A * B)` step squares its error and at
least doubles the number of correct low coefficients. -/

namespace Cryptopals.SchoofNewtonInverse

open Polynomial

variable {R : Type*} [CommRing R]

noncomputable def update (a inverse : R[X]) : R[X] :=
  inverse * (2 - a * inverse)

theorem update_error (a inverse : R[X]) :
    1 - a * update a inverse = (1 - a * inverse) ^ 2 := by
  unfold update
  ring

theorem precision_doubles (a inverse : R[X]) (width : ℕ)
    (correct : X ^ width ∣ 1 - a * inverse) :
    X ^ (2 * width) ∣ 1 - a * update a inverse := by
  rw [update_error]
  obtain ⟨error, equality⟩ := correct
  rw [equality]
  refine ⟨error ^ 2, ?_⟩
  ring

theorem initial_precision (a : R[X]) (constantOne : a.coeff 0 = 1) :
    X ^ 1 ∣ 1 - a * 1 := by
  simp only [pow_one, mul_one]
  apply X_dvd_iff.mpr
  simp [coeff_sub, constantOne]

noncomputable def truncate (width : ℕ) (value : R[X]) : R[X] :=
  value %ₘ X ^ width

noncomputable def lowCoefficients (width : ℕ) (value : R[X]) : R[X] :=
  by
    classical
    exact ofFn width (fun index => value.coeff index)

theorem truncate_eq_lowCoefficients [Nontrivial R]
    (width : ℕ) (value : R[X]) :
    truncate width value = lowCoefficients width value := by
  classical
  have lowDegree :
      (lowCoefficients width value).degree < ((X : R[X]) ^ width).degree := by
    simpa [lowCoefficients, degree_X_pow] using
      (ofFn_degree_lt (fun index : Fin width => value.coeff index))
  have divisible : X ^ width ∣ value - lowCoefficients width value := by
    apply X_pow_dvd_iff.mpr
    intro index low
    simp [lowCoefficients, coeff_sub,
      ofFn_coeff_eq_val_of_lt _ low]
  obtain ⟨quotient, decomposition⟩ := divisible
  have rebuilt : lowCoefficients width value + X ^ width * quotient = value := by
    linear_combination -decomposition
  have unique := div_modByMonic_unique quotient
    (lowCoefficients width value) (monic_X.pow width)
    ⟨rebuilt, lowDegree⟩
  simpa only [truncate] using unique.2

theorem natDegree_truncate_lt [Nontrivial R]
    (width : ℕ) (positive : 0 < width) (value : R[X]) :
    (truncate width value).natDegree < width := by
  classical
  rw [truncate_eq_lowCoefficients]
  simpa [lowCoefficients] using
    (ofFn_natDegree_lt positive (fun index : Fin width => value.coeff index))

theorem truncate_error (width : ℕ) (value : R[X]) :
    X ^ width ∣ value - truncate width value := by
  obtain ⟨quotient, equality⟩ :=
    dvd_modByMonic_sub value (X ^ width)
  refine ⟨-quotient, ?_⟩
  change value - value %ₘ X ^ width = X ^ width * -quotient
  calc
    value - value %ₘ X ^ width =
        -(value %ₘ X ^ width - value) := by ring
    _ = -(X ^ width * quotient) := by rw [equality]
    _ = X ^ width * -quotient := by ring

theorem truncate_left_factor (width : ℕ) (left right : R[X]) :
    truncate width (truncate width left * right) =
      truncate width (left * right) := by
  obtain ⟨lostHigh, equality⟩ := truncate_error width left
  unfold truncate
  apply modByMonic_eq_of_dvd_sub (monic_X.pow width)
  refine ⟨-(lostHigh * right), ?_⟩
  change left - left %ₘ X ^ width = X ^ width * lostHigh
    at equality
  calc
    (left %ₘ X ^ width) * right - left * right =
        -(left - left %ₘ X ^ width) * right := by ring
    _ = X ^ width * -(lostHigh * right) := by
      rw [equality]
      ring

theorem truncate_sub_right (width : ℕ) (left right : R[X]) :
    truncate width (left - truncate width right) =
      truncate width (left - right) := by
  obtain ⟨lostHigh, equality⟩ := truncate_error width right
  unfold truncate
  apply modByMonic_eq_of_dvd_sub (monic_X.pow width)
  refine ⟨lostHigh, ?_⟩
  change right - right %ₘ X ^ width = X ^ width * lostHigh
    at equality
  calc
    (left - right %ₘ X ^ width) - (left - right) =
        right - right %ₘ X ^ width := by ring
    _ = X ^ width * lostHigh := equality

theorem truncated_precision_doubles (a inverse : R[X]) (width : ℕ)
    (correct : X ^ width ∣ 1 - a * inverse) :
    X ^ (2 * width) ∣
      1 - a * truncate (2 * width) (update a inverse) := by
  obtain ⟨oldError, oldEquality⟩ :=
    precision_doubles a inverse width correct
  obtain ⟨lostHigh, lostEquality⟩ :=
    truncate_error (2 * width) (update a inverse)
  refine ⟨oldError + a * lostHigh, ?_⟩
  unfold truncate at lostEquality ⊢
  calc
    1 - a * (update a inverse %ₘ X ^ (2 * width)) =
        (1 - a * update a inverse) +
          a * (update a inverse - update a inverse %ₘ X ^ (2 * width)) := by ring
    _ = X ^ (2 * width) * (oldError + a * lostHigh) := by
      rw [oldEquality, lostEquality]
      ring

/-- Both hosts truncate the intermediate product before forming the
    correction. This is equivalent to truncating the algebraic Newton
    update once at the end. -/
noncomputable def sourceUpdate (a inverse : R[X]) (width : ℕ) : R[X] :=
  truncate width (inverse * (2 - truncate width (a * inverse)))

theorem sourceUpdate_eq_truncated_update (a inverse : R[X]) (width : ℕ) :
    sourceUpdate a inverse width = truncate width (update a inverse) := by
  unfold sourceUpdate truncate update
  apply modByMonic_eq_of_dvd_sub (monic_X.pow width)
  obtain ⟨lostHigh, lostEquality⟩ := truncate_error width (a * inverse)
  refine ⟨inverse * lostHigh, ?_⟩
  change inverse * (2 - (a * inverse %ₘ X ^ width)) -
    inverse * (2 - a * inverse) = X ^ width * (inverse * lostHigh)
  change a * inverse - a * inverse %ₘ X ^ width =
    X ^ width * lostHigh at lostEquality
  calc
    inverse * (2 - (a * inverse %ₘ X ^ width)) -
        inverse * (2 - a * inverse) =
        inverse * (a * inverse - a * inverse %ₘ X ^ width) := by ring
    _ = X ^ width * (inverse * lostHigh) := by
      rw [lostEquality]
      ring

theorem sourceUpdate_precision_doubles (a inverse : R[X]) (width : ℕ)
    (correct : X ^ width ∣ 1 - a * inverse) :
    X ^ (2 * width) ∣
      1 - a * sourceUpdate a inverse (2 * width) := by
  rw [sourceUpdate_eq_truncated_update]
  exact truncated_precision_doubles a inverse width correct

/-- The final iteration may stop at the requested width before a full
    doubling, exactly as both host loops do with `min(2*old, requested)`. -/
theorem sourceUpdate_precision_at_most_double
    (a inverse : R[X]) (oldWidth newWidth : ℕ)
    (fits : newWidth ≤ 2 * oldWidth)
    (correct : X ^ oldWidth ∣ 1 - a * inverse) :
    X ^ newWidth ∣ 1 - a * sourceUpdate a inverse newWidth := by
  rw [sourceUpdate_eq_truncated_update]
  obtain ⟨oldError, oldEquality⟩ :=
    precision_doubles a inverse oldWidth correct
  obtain ⟨lostHigh, lostEquality⟩ :=
    truncate_error newWidth (update a inverse)
  obtain ⟨extraPower, powerEquality⟩ :
      X ^ newWidth ∣ X ^ (2 * oldWidth) :=
        pow_dvd_pow (X : R[X]) fits
  refine ⟨extraPower * oldError + a * lostHigh, ?_⟩
  unfold truncate at lostEquality ⊢
  calc
    1 - a * (update a inverse %ₘ X ^ newWidth) =
        (1 - a * update a inverse) +
          a * (update a inverse - update a inverse %ₘ X ^ newWidth) := by ring
    _ = X ^ newWidth * (extraPower * oldError + a * lostHigh) := by
      rw [oldEquality, lostEquality, powerEquality]
      ring

/-- A cached reciprocal can answer any shorter request by taking its low
    coefficient prefix, without rerunning a Newton step. -/
theorem reciprocal_truncate (a inverse : R[X])
    (oldWidth requested : ℕ) (within : requested ≤ oldWidth)
    (correct : X ^ oldWidth ∣ 1 - a * inverse) :
    X ^ requested ∣ 1 - a * truncate requested inverse := by
  have smaller : X ^ requested ∣ 1 - a * inverse :=
    dvd_trans (pow_dvd_pow (X : R[X]) within) correct
  obtain ⟨oldError, oldEquality⟩ := smaller
  obtain ⟨lostHigh, lostEquality⟩ :=
    truncate_error requested inverse
  refine ⟨oldError + a * lostHigh, ?_⟩
  calc
    1 - a * truncate requested inverse =
        (1 - a * inverse) +
          a * (inverse - truncate requested inverse) := by ring
    _ = X ^ requested * (oldError + a * lostHigh) := by
      rw [oldEquality, lostEquality]
      ring

/-- A fuelled version of the hosts' doubling loop. The loop's branch
    `min(2*width, target)` allows its last iteration to be short. -/
noncomputable def iterate (a : R[X]) (target : ℕ) :
    ℕ → (ℕ × R[X]) → (ℕ × R[X])
  | 0, state => state
  | fuel + 1, state =>
      let next := min (2 * state.1) target
      iterate a target fuel (next, sourceUpdate a state.2 next)

theorem iterate_precision (a : R[X]) (target fuel width : ℕ)
    (inverse : R[X]) (correct : X ^ width ∣ 1 - a * inverse) :
    X ^ (iterate a target fuel (width, inverse)).1 ∣
      1 - a * (iterate a target fuel (width, inverse)).2 := by
  induction fuel generalizing width inverse with
  | zero => simpa [iterate] using correct
  | succ fuel ih =>
      simp only [iterate]
      apply ih
      exact sourceUpdate_precision_at_most_double a inverse width
        (min (2 * width) target) (min_le_left _ _) correct

theorem iterate_width_reaches_target (a : R[X]) (target fuel width : ℕ)
    (inverse : R[X]) (positive : 0 < width) (within : width ≤ target)
    (enough : target - width ≤ fuel) :
    (iterate a target fuel (width, inverse)).1 = target := by
  induction fuel generalizing width inverse with
  | zero =>
      have equal : width = target := by omega
      simp [iterate, equal]
  | succ fuel ih =>
      let next := min (2 * width) target
      have nextPositive : 0 < next := by dsimp [next]; omega
      have nextWithin : next ≤ target := by dsimp [next]; omega
      have nextEnough : target - next ≤ fuel := by
        dsimp [next]
        omega
      simpa only [iterate] using
        ih next (sourceUpdate a inverse next) nextPositive nextWithin nextEnough

/-- Starting from the inverse of the constant coefficient, at most `target`
    source-shaped iterations produce the requested reciprocal precision.
    The host loop may terminate earlier because it doubles the width. -/
theorem reciprocal_complete (a : R[X]) (target : ℕ)
    (targetPositive : 0 < target) (constantOne : a.coeff 0 = 1) :
    X ^ target ∣
      1 - a * (iterate a target target (1, 1)).2 := by
  have initial := initial_precision a constantOne
  have final := iterate_precision a target target 1 1 initial
  have width : (iterate a target target (1, 1)).1 = target :=
    iterate_width_reaches_target a target target 1 1
      (by omega) (by omega) (by omega)
  simpa only [width] using final

/-- An inverse modulo `X^width` is unique as a truncated coefficient
    sequence. Thus the bounded Newton loop computes the canonical reciprocal,
    independently of the particular doubling schedule. -/
theorem inverse_unique_mod_x_power (a first second : R[X]) (width : ℕ)
    (firstCorrect : X ^ width ∣ 1 - a * first)
    (secondCorrect : X ^ width ∣ 1 - a * second) :
    truncate width first = truncate width second := by
  obtain ⟨firstError, firstEquality⟩ := firstCorrect
  obtain ⟨secondError, secondEquality⟩ := secondCorrect
  unfold truncate
  apply modByMonic_eq_of_dvd_sub (monic_X.pow width)
  refine ⟨first * secondError - second * firstError, ?_⟩
  calc
    first - second = first * (1 - a * second) -
        second * (1 - a * first) := by ring
    _ = X ^ width * (first * secondError - second * firstError) := by
      rw [firstEquality, secondEquality]
      ring

end Cryptopals.SchoofNewtonInverse
