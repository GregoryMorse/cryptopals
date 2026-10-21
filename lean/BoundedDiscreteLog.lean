import Mathlib.Algebra.Field.Basic
import Mathlib.Data.Nat.Sqrt
import Mathlib.Tactic

/-! A deterministic baby-step/giant-step coverage certificate. The host
    dictionary and elliptic-curve arithmetic still need refinement proofs. -/
namespace Cryptopals.BoundedDiscreteLog

theorem quotient_remainder_covers_square (exponent width : Nat)
    (positive : 0 < width) (bounded : exponent < width * width) :
    exponent / width < width ∧ exponent % width < width ∧
      exponent = (exponent / width) * width + exponent % width := by
  constructor
  · exact (Nat.div_lt_iff_lt_mul positive).2 bounded
  constructor
  · exact Nat.mod_lt exponent positive
  · simpa [Nat.mul_comm, Nat.add_comm] using
      (Nat.mod_add_div exponent width).symm

theorem baby_giant_certificate {G : Type*} [AddCommGroup G]
    (base target : G) (exponent width : Nat)
    (positive : 0 < width) (bounded : exponent < width * width)
    (targetValue : target = exponent • base) :
    ∃ giant baby : Nat,
      giant < width ∧ baby < width ∧
        exponent = giant * width + baby ∧
        target - (giant * width) • base = baby • base := by
  obtain ⟨giantBound, babyBound, split⟩ :=
    quotient_remainder_covers_square exponent width positive bounded
  have splitSmul : exponent • base =
      ((exponent / width) * width) • base + (exponent % width) • base := by
    conv_lhs => rw [split]
    rw [add_nsmul]
  refine ⟨exponent / width, exponent % width, giantBound, babyBound, split, ?_⟩
  rw [targetValue, splitSmul]
  abel

theorem baby_giant_certificate_of_interval {G : Type*} [AddCommGroup G]
    (base target : G) (exponent upper width : Nat)
    (positive : 0 < width) (squareCovers : upper < width * width)
    (within : exponent ≤ upper) (targetValue : target = exponent • base) :
    ∃ giant baby : Nat,
      giant < width ∧ baby < width ∧
        exponent = giant * width + baby ∧
        target - (giant * width) • base = baby • base :=
  baby_giant_certificate base target exponent width positive
    (lt_of_le_of_lt within squareCovers) targetValue

theorem host_width_covers (upper : Nat) :
    0 < Nat.sqrt upper + 1 ∧
      upper < (Nat.sqrt upper + 1) * (Nat.sqrt upper + 1) := by
  constructor
  · omega
  · simpa only [Nat.succ_eq_add_one] using Nat.lt_succ_sqrt upper

theorem baby_giant_certificate_for_host_width {G : Type*} [AddCommGroup G]
    (base target : G) (exponent upper : Nat)
    (within : exponent ≤ upper) (targetValue : target = exponent • base) :
    let width := Nat.sqrt upper + 1
    ∃ giant baby : Nat,
      giant < width ∧ baby < width ∧
        exponent = giant * width + baby ∧
        target - (giant * width) • base = baby • base := by
  dsimp only
  exact baby_giant_certificate_of_interval base target exponent upper
    (Nat.sqrt upper + 1) (host_width_covers upper).1
    (host_width_covers upper).2 within targetValue

theorem host_nested_scan_contains_log {G : Type*} [AddCommGroup G]
    (base target : G) (exponent upper : Nat)
    (within : exponent ≤ upper) (targetValue : target = exponent • base) :
    let width := Nat.sqrt upper + 1
    ∃ giant ∈ List.range width, ∃ baby ∈ List.range width,
      exponent = giant * width + baby ∧
        target - (giant * width) • base = baby • base := by
  dsimp only
  obtain ⟨giant, baby, giantBound, babyBound, split, equation⟩ :=
    baby_giant_certificate_for_host_width base target exponent upper
      within targetValue
  exact ⟨giant, List.mem_range.mpr giantBound,
    baby, List.mem_range.mpr babyBound, split, equation⟩

/-- If the baby walk repeats before reaching its planned width, every point
    in the generated subgroup already occurs in the table. -/
theorem repeated_baby_covers_generated_subgroup {G : Type*} [AddCommGroup G]
    (base : G) (earlier later exponent : Nat)
    (repeated : earlier • base = later • base) (ordered : earlier < later) :
    ∃ baby < later, baby • base = exponent • base := by
  let period := later - earlier
  have periodPositive : 0 < period := by dsimp [period]; omega
  have periodLe : period ≤ later := by dsimp [period]; omega
  have split : later = earlier + period := by dsimp [period]; omega
  have periodZero : period • base = 0 := by
    have h : earlier • base + period • base = earlier • base + 0 := by
      rw [← add_nsmul, ← split, add_zero]
      exact repeated.symm
    exact add_left_cancel h
  have exponentSplit : exponent = exponent % period + period * (exponent / period) := by
    simpa [Nat.add_comm, Nat.mul_comm] using
      (Nat.mod_add_div exponent period).symm
  have multipleZero : (period * (exponent / period)) • base = 0 := by
    rw [mul_nsmul, periodZero]
    simp
  refine ⟨exponent % period, lt_of_lt_of_le
    (Nat.mod_lt exponent periodPositive) periodLe, ?_⟩
  rw [exponentSplit, add_nsmul, multipleZero]
  simp

theorem multiplicative_host_scan_contains_log {G : Type*} [CommGroup G]
    (base target : G) (exponent upper : Nat)
    (within : exponent ≤ upper) (targetValue : target = base ^ exponent) :
    let width := Nat.sqrt upper + 1
    ∃ giant ∈ List.range width, ∃ baby ∈ List.range width,
      exponent = giant * width + baby ∧
        target / base ^ (giant * width) = base ^ baby := by
  dsimp only
  let width := Nat.sqrt upper + 1
  obtain ⟨giantBound, babyBound, split⟩ :=
    quotient_remainder_covers_square exponent width
      (host_width_covers upper).1
      (lt_of_le_of_lt within (host_width_covers upper).2)
  have powerSplit : base ^ exponent =
      base ^ ((exponent / width) * width) * base ^ (exponent % width) := by
    conv_lhs => rw [split]
    rw [pow_add]
  refine ⟨exponent / width, List.mem_range.mpr giantBound,
    exponent % width, List.mem_range.mpr babyBound, split, ?_⟩
  rw [targetValue, powerSplit]
  exact mul_div_cancel_left _ _

/-- The multiplicative host searches a zero-based interval after dividing out
    the published lower-bound power. This certificate covers that exact shift. -/
theorem multiplicative_shifted_interval_scan_contains_log {G : Type*}
    [CommGroup G] (base target : G) (lower upper exponent : Nat)
    (bounds : lower ≤ exponent ∧ exponent ≤ upper)
    (targetValue : target = base ^ exponent) :
    let width := Nat.sqrt (upper - lower) + 1
    ∃ giant ∈ List.range width, ∃ baby ∈ List.range width,
      exponent = lower + (giant * width + baby) ∧
        target / base ^ lower / base ^ (giant * width) = base ^ baby := by
  dsimp only
  have within : exponent - lower ≤ upper - lower := Nat.sub_le_sub_right bounds.2 lower
  have shifted : target / base ^ lower = base ^ (exponent - lower) := by
    rw [targetValue]
    have split : exponent = lower + (exponent - lower) := by omega
    conv_lhs => lhs; rw [split]
    rw [pow_add]
    exact mul_div_cancel_left _ _
  obtain ⟨giant, giantIn, baby, babyIn, decomposition, equation⟩ :=
    multiplicative_host_scan_contains_log base (target / base ^ lower)
      (exponent - lower) (upper - lower) within shifted
  refine ⟨giant, giantIn, baby, babyIn, ?_, equation⟩
  omega

theorem repeated_multiplicative_baby_covers_subgroup {G : Type*} [CommGroup G]
    (base : G) (earlier later exponent : Nat)
    (repeated : base ^ earlier = base ^ later) (ordered : earlier < later) :
    ∃ baby < later, base ^ baby = base ^ exponent := by
  let period := later - earlier
  have periodPositive : 0 < period := by dsimp [period]; omega
  have periodLe : period ≤ later := by dsimp [period]; omega
  have split : later = earlier + period := by dsimp [period]; omega
  have periodOne : base ^ period = 1 := by
    have h : base ^ earlier * base ^ period = base ^ earlier * 1 := by
      rw [← pow_add, ← split, mul_one]
      exact repeated.symm
    exact mul_left_cancel h
  have exponentSplit : exponent = exponent % period + period * (exponent / period) := by
    simpa [Nat.add_comm, Nat.mul_comm] using
      (Nat.mod_add_div exponent period).symm
  have multipleOne : base ^ (period * (exponent / period)) = 1 := by
    rw [pow_mul, periodOne]
    simp
  refine ⟨exponent % period, lt_of_lt_of_le
    (Nat.mod_lt exponent periodPositive) periodLe, ?_⟩
  rw [exponentSplit, pow_add, multipleOne]
  simp

end Cryptopals.BoundedDiscreteLog
