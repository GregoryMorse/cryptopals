import PaddingSourceSeek
import PaddingQuotientSpan48
import Mathlib.Tactic.Linarith

set_option autoImplicit false

/-! Integer geometry for a positive-width interval. This module only proves
window existence; it does not replace the source's sequential `seek`. -/
namespace Cryptopals.PaddingWindowThreshold48

open PaddingIntervals PaddingSourceSeek

theorem ceil_mul_bounds (a denominator : Int) (positive : 0 < denominator) :
    a ≤ ceilDiv a denominator * denominator ∧
      ceilDiv a denominator * denominator < a + denominator := by
  constructor
  · exact (ceiling_division a denominator _ positive).mp le_rfl
  · have prior : ¬ceilDiv a denominator ≤ ceilDiv a denominator - 1 := by omega
    have lower : ¬a ≤ (ceilDiv a denominator - 1) * denominator := by
      intro h
      exact prior ((ceiling_division a denominator _ positive).mpr h)
    nlinarith

/-- Sufficient cross-product gap for a quotient window to contain an integer
    multiplier. This avoids any probabilistic or oracle premise. -/
theorem window_nonempty_of_gap (lower upper modulus b quotient : Int)
    (positiveB : 0 < b) (positiveLower : 0 < lower)
    (ordered : lower ≤ upper)
    (gap : quotient * modulus * (upper - lower) ≥ lower * upper) :
    (window (lower, upper) modulus b quotient).first ≤
      (window (lower, upper) modulus b quotient).last := by
  let a := 2 * b + quotient * modulus
  let z := 3 * b - 1 + quotient * modulus
  let k := ceilDiv a upper
  have positiveUpper : 0 < upper := by omega
  have ceiling := (ceil_mul_bounds a upper positiveUpper).2
  have baseline : 0 ≤ b * (3 * upper - 2 * lower) - upper := by
    have nonnegative : 0 ≤ b - 1 := by omega
    nlinarith [mul_nonneg nonnegative (show 0 ≤ upper by omega)]
  have cross : lower * a + lower * upper ≤ upper * z := by
    dsimp [a, z]
    nlinarith
  have scaled : lower * (k * upper) < lower * (a + upper) :=
    mul_lt_mul_of_pos_left ceiling positiveLower
  have kBound : k * lower ≤ z := by
    by_contra notBound
    have strict : z < k * lower := by omega
    have scaledStrict := mul_lt_mul_of_pos_right strict positiveUpper
    nlinarith
  change k ≤ z / lower
  exact (Int.le_ediv_iff_mul_le positiveLower).mpr kBound

/-- At or beyond `ceil(3b / width)`, every quotient window is nonempty.
    The interval is the canonical prefix band and has positive width. -/
theorem window_nonempty_after_threshold (lower upper modulus b quotient : Int)
    (positiveB : 0 < b) (positiveWidth : lower < upper)
    (lowerBound : 2 * b ≤ lower) (upperBound : upper < 3 * b)
    (modulusBound : 3 * b ≤ modulus)
    (threshold : ceilDiv (3 * b) (upper - lower) ≤ quotient) :
    (window (lower, upper) modulus b quotient).first ≤
      (window (lower, upper) modulus b quotient).last := by
  have positiveDifference : 0 < upper - lower := by omega
  have positiveLower : 0 < lower := by omega
  have positiveModulus : 0 ≤ modulus := by omega
  have base := (ceil_mul_bounds (3 * b) (upper - lower) positiveDifference).1
  have scaled := mul_le_mul_of_nonneg_right threshold (by omega : 0 ≤ upper - lower)
  have quotientWidth : 3 * b ≤ quotient * (upper - lower) := by omega
  have byModulus := mul_le_mul_of_nonneg_right quotientWidth positiveModulus
  have byBase := mul_le_mul_of_nonneg_left modulusBound (by omega : 0 ≤ 3 * b)
  have upperProduct : lower * upper ≤ (3 * b) * (3 * b) := by
    calc
      lower * upper ≤ (3 * b) * upper :=
        mul_le_mul_of_nonneg_right (by omega) (by omega)
      _ ≤ (3 * b) * (3 * b) :=
        mul_le_mul_of_nonneg_left (by omega) (by omega)
  have gap : quotient * modulus * (upper - lower) ≥ lower * upper := by
    nlinarith
  exact window_nonempty_of_gap lower upper modulus b quotient
    positiveB positiveLower (by omega) gap

/-- At the threshold itself, any multiplier in the first guaranteed window
    scales the interval width by less than three moduli. This is the useful
    work bound behind a prospective constant-time quotient jump. -/
theorem threshold_window_width_bound (lower upper modulus b hit : Int)
    (positiveB : 0 < b) (positiveWidth : lower < upper)
    (lowerBound : 2 * b ≤ lower) (upperBound : upper < 3 * b)
    (modulusBound : 3 * b ≤ modulus)
    (hitWithin :
      (window (lower, upper) modulus b
        (ceilDiv (3 * b) (upper - lower))).first ≤ hit ∧
      hit ≤ (window (lower, upper) modulus b
        (ceilDiv (3 * b) (upper - lower))).last) :
    (upper - lower) * hit < 3 * modulus := by
  let width := upper - lower
  let quotient := ceilDiv (3 * b) width
  have positiveWidth' : 0 < width := by dsimp [width]; omega
  have positiveLower : 0 < lower := by omega
  have positiveUpper : 0 < upper := by omega
  have positiveModulus : 0 < modulus := by omega
  have ceiling := ceil_mul_bounds (3 * b) width positiveWidth'
  have quotientPositive : 0 ≤ quotient := by
    have bound := ceiling.1
    nlinarith
  have widthLess : width ≤ b := by dsimp [width]; omega
  have quotientWidthUpper : quotient * width < 4 * b := by
    have h := ceiling.2
    change quotient * width < 3 * b + width at h
    omega
  have numeratorPositive : 0 < 2 * b + quotient * modulus := by
    nlinarith [mul_nonneg quotientPositive (show 0 ≤ modulus by omega)]
  have hitLower : ceilDiv (2 * b + quotient * modulus) upper ≤ hit := by
    simpa only [window, quotient] using hitWithin.1
  have hitPositive : 0 ≤ hit := by
    have cannot : ¬ceilDiv (2 * b + quotient * modulus) upper ≤ 0 := by
      intro h
      have impossible := (ceiling_division _ upper 0 positiveUpper).mp h
      omega
    omega
  have hitUpper : hit ≤ (3 * b - 1 + quotient * modulus) / lower := by
    simpa only [window, quotient] using hitWithin.2
  have quotientTop : hit * lower ≤ 3 * b - 1 + quotient * modulus :=
    (Int.le_ediv_iff_mul_le positiveLower).mp hitUpper
  have topScaled := mul_le_mul_of_nonneg_right quotientTop
    (show 0 ≤ width by omega)
  have lowerScaled := mul_le_mul_of_nonneg_right lowerBound
    (show 0 ≤ hit * width from mul_nonneg hitPositive (by omega))
  have widthScaled := mul_le_mul_of_nonneg_right widthLess
    (show 0 ≤ 3 * b by omega)
  have modulusScaled := mul_le_mul_of_nonneg_left modulusBound
    (show 0 ≤ b by omega)
  have quotientScaled := mul_lt_mul_of_pos_right quotientWidthUpper positiveModulus
  by_contra notBound
  change ¬width * hit < 3 * modulus at notBound
  have lowerProduct : 3 * modulus ≤ width * hit := by omega
  have lowerProductScaled := mul_le_mul_of_nonneg_left lowerProduct
    (show 0 ≤ 2 * b by omega)
  nlinarith

/-- The raw explicit quotient enumeration at the first guaranteed window has
    at most four positions, provided the selected multiplier lies in it. -/
theorem threshold_window_proposals_le_four (lower upper modulus b hit : Int)
    (positiveB : 0 < b) (positiveWidth : lower < upper)
    (lowerBound : 2 * b ≤ lower) (upperBound : upper < 3 * b)
    (modulusBound : 3 * b ≤ modulus)
    (hitWithin :
      (window (lower, upper) modulus b
        (ceilDiv (3 * b) (upper - lower))).first ≤ hit ∧
      hit ≤ (window (lower, upper) modulus b
        (ceilDiv (3 * b) (upper - lower))).last) :
    PaddingRefinementWork47.quotientCount (lower, upper) hit modulus b ≤ 4 := by
  let width := upper - lower
  let quotient := ceilDiv (3 * b) width
  have positiveWidth' : 0 < width := by dsimp [width]; omega
  have positiveUpper : 0 < upper := by omega
  have positiveModulus : 0 < modulus := by omega
  have quotientPositive : 0 ≤ quotient := by
    have h := (ceil_mul_bounds (3 * b) width positiveWidth').1
    change 3 * b ≤ quotient * width at h
    nlinarith
  have numeratorPositive : 0 < 2 * b + quotient * modulus := by
    nlinarith [mul_nonneg quotientPositive (show 0 ≤ modulus by omega)]
  have hitLower : ceilDiv (2 * b + quotient * modulus) upper ≤ hit := by
    simpa only [window, quotient] using hitWithin.1
  have hitNonnegative : 0 ≤ hit := by
    have cannot : ¬ceilDiv (2 * b + quotient * modulus) upper ≤ 0 := by
      intro h
      have impossible := (ceiling_division _ upper 0 positiveUpper).mp h
      omega
    omega
  have count := PaddingQuotientSpan48.quotient_count_le_span_ratio
    (lower, upper) hit modulus b (by omega) hitNonnegative positiveModulus positiveB
  have widthBound := threshold_window_width_bound lower upper modulus b hit
    positiveB positiveWidth lowerBound upperBound modulusBound hitWithin
  have numeratorLt : width * hit + b - 1 < 4 * modulus := by
    change width * hit < 3 * modulus at widthBound
    omega
  have quotientLt : (width * hit + b - 1) / modulus < 4 :=
    (Int.ediv_lt_iff_lt_mul positiveModulus).mpr numeratorLt
  change PaddingRefinementWork47.quotientCount (lower, upper) hit modulus b ≤ 4
  exact count.trans (by change ((width * hit + b - 1) / modulus).toNat + 1 ≤ 4; omega)

theorem threshold_first_nonempty (lower upper modulus b : Int)
    (positiveB : 0 < b) (positiveWidth : lower < upper)
    (lowerBound : 2 * b ≤ lower) (upperBound : upper < 3 * b)
    (modulusBound : 3 * b ≤ modulus) :
    (window (lower, upper) modulus b
      (ceilDiv (3 * b) (upper - lower))).first ≤
      (window (lower, upper) modulus b
        (ceilDiv (3 * b) (upper - lower))).last := by
  exact window_nonempty_after_threshold lower upper modulus b
    (ceilDiv (3 * b) (upper - lower)) positiveB positiveWidth
    lowerBound upperBound modulusBound le_rfl

theorem threshold_first_proposals_le_four (lower upper modulus b : Int)
    (positiveB : 0 < b) (positiveWidth : lower < upper)
    (lowerBound : 2 * b ≤ lower) (upperBound : upper < 3 * b)
    (modulusBound : 3 * b ≤ modulus) :
    PaddingRefinementWork47.quotientCount (lower, upper)
      (window (lower, upper) modulus b
        (ceilDiv (3 * b) (upper - lower))).first modulus b ≤ 4 := by
  apply threshold_window_proposals_le_four lower upper modulus b _
    positiveB positiveWidth lowerBound upperBound modulusBound
  exact ⟨le_rfl, threshold_first_nonempty lower upper modulus b
    positiveB positiveWidth lowerBound upperBound modulusBound⟩

/-- A width-dependent target that never goes backward from the current
    quotient. -/
def guaranteedQuotient (lower upper b first : Int) : Int :=
  max first (ceilDiv (3 * b) (upper - lower))

def guaranteedFuel (lower upper b first : Int) : Nat :=
  (guaranteedQuotient lower upper b first - first + 1).toNat

theorem guaranteed_range (lower upper b first : Int) :
    first ≤ guaranteedQuotient lower upper b first ∧
      guaranteedQuotient lower upper b first <
        first + (guaranteedFuel lower upper b first : Int) := by
  have lower : first ≤ guaranteedQuotient lower upper b first := by
    simp [guaranteedQuotient]
  unfold guaranteedFuel
  omega

theorem seek_guaranteed_complete (lower upper modulus b first : Int)
    (positiveB : 0 < b) (positiveWidth : lower < upper)
    (lowerBound : 2 * b ≤ lower) (upperBound : upper < 3 * b)
    (modulusBound : 3 * b ≤ modulus) :
    (seek (lower, upper) modulus b first
      (guaranteedFuel lower upper b first)).answer ≠ none := by
  apply seek_complete (lower, upper) modulus b first
    (guaranteedQuotient lower upper b first)
    (guaranteedFuel lower upper b first)
    (guaranteed_range lower upper b first)
  exact window_nonempty_after_threshold lower upper modulus b
    (guaranteedQuotient lower upper b first)
    positiveB positiveWidth lowerBound upperBound modulusBound
    (by simp [guaranteedQuotient])

/-- If any target window is nonempty and lies inside the fuel range, the
    sequential source seek examines no more than its distance from `first`.
    This bounds the actual source's empty-window loop, not just a new policy. -/
theorem seek_windows_le_target (interval : Interval) (modulus b first target : Int)
    (fuel : Nat) (range : first ≤ target ∧ target < first + (fuel : Int))
    (nonempty : (window interval modulus b target).first ≤
      (window interval modulus b target).last) :
    (seek interval modulus b first fuel).windows ≤ (target - first + 1).toNat := by
  induction fuel generalizing first with
  | zero => omega
  | succ fuel ih =>
      rw [seek]
      dsimp only
      split
      · change 1 ≤ (target - first + 1).toNat
        omega
      · rename_i invalid
        have strict : first < target := by
          have unequal : first ≠ target := by
            intro same
            subst target
            exact invalid nonempty
          omega
        have later := ih (first + 1) ⟨by omega, by omega⟩
        change (seek interval modulus b (first + 1) fuel).windows + 1 ≤
          (target - first + 1).toNat
        omega

theorem seek_width_sensitive_windows (lower upper modulus b first : Int)
    (fuel : Nat) (positiveB : 0 < b) (positiveWidth : lower < upper)
    (lowerBound : 2 * b ≤ lower) (upperBound : upper < 3 * b)
    (modulusBound : 3 * b ≤ modulus)
    (enough : guaranteedFuel lower upper b first ≤ fuel) :
    (seek (lower, upper) modulus b first fuel).windows ≤
      guaranteedFuel lower upper b first := by
  have baseRange := guaranteed_range lower upper b first
  have range : first ≤ guaranteedQuotient lower upper b first ∧
      guaranteedQuotient lower upper b first < first + (fuel : Int) := by
    omega
  have nonempty := window_nonempty_after_threshold lower upper modulus b
    (guaranteedQuotient lower upper b first)
    positiveB positiveWidth lowerBound upperBound modulusBound
    (by simp [guaranteedQuotient])
  have result := seek_windows_le_target (lower, upper) modulus b first
    (guaranteedQuotient lower upper b first) fuel range nonempty
  simpa only [guaranteedFuel] using result

theorem guaranteed_fuel_le_source_budget (lower upper b first : Int)
    (positiveB : 0 < b) (positiveWidth : lower < upper)
    (lowerBound : 2 * b ≤ lower) (upperBound : upper < 3 * b)
    (firstPositive : 0 < first) :
    guaranteedFuel lower upper b first ≤ (3 * b).toNat := by
  let width := upper - lower
  have positiveWidth' : 0 < width := by dsimp [width]; omega
  have widthAtLeastOne : 1 ≤ width := by omega
  have thresholdLe : ceilDiv (3 * b) width ≤ 3 * b := by
    apply (ceiling_division (3 * b) width (3 * b) positiveWidth').mpr
    nlinarith [mul_nonneg (show 0 ≤ 3 * b by omega)
      (show 0 ≤ width - 1 by omega)]
  unfold guaranteedFuel guaranteedQuotient
  dsimp [width] at thresholdLe
  omega

/-- For the source's fixed `3b` window fuel, the actual sequential seek has
    a sharper width-dependent cap whenever its starting quotient is positive. -/
theorem source_seek_width_sensitive_windows (lower upper modulus b first : Int)
    (positiveB : 0 < b) (positiveWidth : lower < upper)
    (lowerBound : 2 * b ≤ lower) (upperBound : upper < 3 * b)
    (modulusBound : 3 * b ≤ modulus) (firstPositive : 0 < first) :
    (seek (lower, upper) modulus b first (3 * b).toNat).windows ≤
      guaranteedFuel lower upper b first := by
  exact seek_width_sensitive_windows lower upper modulus b first
    (3 * b).toNat positiveB positiveWidth lowerBound upperBound modulusBound
    (guaranteed_fuel_le_source_budget lower upper b first
      positiveB positiveWidth lowerBound upperBound firstPositive)

end Cryptopals.PaddingWindowThreshold48
