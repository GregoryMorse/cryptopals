import LllRationalNormalization62
import Mathlib.Tactic.Linarith

set_option autoImplicit false

/-! Exact quotient/remainder rounding used by both rational LLL routes.
Half cases are resolved away from zero, including negative numerators. -/
namespace Cryptopals.LllNearestInteger62

open LllRationalPair62

def magnitude (numerator denominator : Int) : Int :=
  numerator / denominator + if denominator ≤ 2 * (numerator % denominator) then 1 else 0

def round (a : Pair) : Int :=
  let result := magnitude |a.numerator| a.denominator
  if a.numerator < 0 then -result else result

theorem magnitude_nonnegative (n d : Int) (hn : 0 ≤ n) (hd : 0 < d) :
    0 ≤ magnitude n d := by
  have quotient := Int.ediv_nonneg hn hd.le
  unfold magnitude
  split <;> omega

theorem magnitude_error (n d : Int) (hd : 0 < d) :
    -d ≤ 2 * (n - magnitude n d * d) ∧
      2 * (n - magnitude n d * d) ≤ d := by
  have lower := Int.emod_nonneg n (ne_of_gt hd)
  have upper := Int.emod_lt_of_pos n hd
  have division := Int.emod_add_ediv_mul n d
  unfold magnitude
  split <;> constructor <;> nlinarith

theorem round_error_scaled (a : Pair) (hd : 0 < a.denominator) :
    -a.denominator ≤ 2 * (a.numerator - round a * a.denominator) ∧
      2 * (a.numerator - round a * a.denominator) ≤ a.denominator := by
  have error := magnitude_error |a.numerator| a.denominator hd
  by_cases negative : a.numerator < 0
  · simp only [round, negative, ite_true, abs_of_neg negative] at *
    constructor <;> nlinarith [error.1, error.2]
  · have nonnegative : 0 ≤ a.numerator := by omega
    simpa only [round, negative, ite_false, abs_of_nonneg nonnegative] using error

theorem round_error_half (a : Pair) (hd : 0 < a.denominator) :
    |value a - (round a : Rat)| ≤ (1 : Rat) / 2 := by
  have error := round_error_scaled a hd
  have positive : (0 : Rat) < (a.denominator : Rat) := by exact_mod_cast hd
  have lower : -(a.denominator : Rat) ≤
      2 * ((a.numerator : Rat) - (round a : Rat) * (a.denominator : Rat)) := by
    exact_mod_cast error.1
  have upper : 2 * ((a.numerator : Rat) - (round a : Rat) * (a.denominator : Rat)) ≤
      (a.denominator : Rat) := by exact_mod_cast error.2
  have difference : value a - (round a : Rat) =
      ((a.numerator : Rat) - (round a : Rat) * (a.denominator : Rat)) /
        (a.denominator : Rat) := by
    unfold value
    field_simp
  rw [difference]
  apply abs_le.mpr
  constructor
  · apply (le_div_iff₀ positive).mpr
    nlinarith
  · apply (div_le_iff₀ positive).mpr
    nlinarith

theorem round_minimizes_distance (a : Pair) (hd : 0 < a.denominator) (k : Int) :
    |value a - (round a : Rat)| ≤ |value a - (k : Rat)| := by
  have error := round_error_half a hd
  obtain ⟨lower, upper⟩ := abs_le.mp error
  rcases lt_trichotomy k (round a) with less | equal | greater
  · have gap : (k : Rat) + 1 ≤ (round a : Rat) := by
      exact_mod_cast (by omega : k + 1 ≤ round a)
    have nonnegative : 0 ≤ value a - (k : Rat) := by linarith
    rw [abs_of_nonneg nonnegative]
    exact error.trans (by linarith)
  · subst k
    exact le_rfl
  · have gap : (round a : Rat) + 1 ≤ (k : Rat) := by
      exact_mod_cast (by omega : round a + 1 ≤ k)
    have nonpositive : value a - (k : Rat) ≤ 0 := by linarith
    rw [abs_of_nonpos nonpositive]
    exact error.trans (by linarith)

theorem round_zero (d : Int) (hd : 0 < d) : round ⟨0, d⟩ = 0 := by
  have noTie : ¬d ≤ 0 := by omega
  simp [round, magnitude, noTie]

theorem round_negation (n d : Int) (hd : 0 < d) :
    round ⟨-n, d⟩ = -round ⟨n, d⟩ := by
  by_cases negative : n < 0
  · have positive : ¬ -n < 0 := by omega
    simp only [round, abs_neg, negative, positive, ite_true, ite_false, neg_neg]
  · by_cases zero : n = 0
    · subst n
      simp [round_zero d hd]
    · have opposite : -n < 0 := by omega
      simp only [round, abs_neg, negative, opposite, ite_true, ite_false]

theorem round_tie_away_from_zero (n d : Int)
    (tie : d = 2 * (|n| % d)) :
    round ⟨n, d⟩ =
      if n < 0 then -(|n| / d + 1) else |n| / d + 1 := by
  have reaches : d ≤ 2 * (|n| % d) := le_of_eq tie
  simp only [round, magnitude, reaches, ite_true]

theorem magnitude_truncated_division (n d : Int) (hn : 0 ≤ n) :
    magnitude n d = n.tdiv d + if d ≤ 2 * n.tmod d then 1 else 0 := by
  rw [Int.tdiv_eq_ediv_of_nonneg hn, Int.tmod_eq_emod_of_nonneg hn]
  rfl

end Cryptopals.LllNearestInteger62
