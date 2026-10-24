import LllRationalPair62
import SubgroupArithmetic57
import Mathlib.Data.Int.GCD
import Mathlib.Data.Rat.Lemmas
import Mathlib.Tactic.NormNum

set_option autoImplicit false

/-! Source-shaped normalization of integer rational pairs. The program uses
the already verified handwritten Euclidean loop, not a gcd primitive. -/
namespace Cryptopals.LllRationalNormalization62

open LllRationalPair62

def positivePair (numerator denominator : Int) : Pair :=
  if denominator < 0 then ⟨-numerator, -denominator⟩ else ⟨numerator, denominator⟩

def common (a : Pair) : Int :=
  SubgroupArithmetic57.gcdLoop a.numerator.natAbs a.denominator.natAbs

def cancel (a : Pair) : Pair :=
  ⟨a.numerator / common a, a.denominator / common a⟩

def normalize (numerator denominator : Int) : Option Pair :=
  if denominator = 0 then none else some (cancel (positivePair numerator denominator))

theorem positive_pair_denominator (n d : Int) (hd : d ≠ 0) :
    0 < (positivePair n d).denominator := by
  by_cases negative : d < 0
  · simp [positivePair, negative]
  · simpa [positivePair, negative] using (by omega : 0 < d)

theorem positive_pair_value (n d : Int) :
    value (positivePair n d) = (n : Rat) / (d : Rat) := by
  by_cases negative : d < 0 <;> simp [positivePair, negative, value]

theorem common_eq_gcd (a : Pair) :
    common a = (a.numerator.gcd a.denominator : Int) := by
  simp only [common, SubgroupArithmetic57.gcd_loop_correct, Int.gcd_def]

theorem common_positive (a : Pair) (hd : a.denominator ≠ 0) :
    0 < common a := by
  rw [common_eq_gcd]
  exact_mod_cast Int.gcd_pos_of_ne_zero_right a.numerator hd

theorem cancel_denominator_positive (a : Pair) (hd : 0 < a.denominator) :
    0 < (cancel a).denominator := by
  change 0 < a.denominator / common a
  rw [common_eq_gcd]
  exact Int.ediv_pos_of_pos_of_dvd hd (by omega) (Int.gcd_dvd_right ..)

theorem cancel_coprime (a : Pair) (hd : a.denominator ≠ 0) :
    (cancel a).numerator.gcd (cancel a).denominator = 1 := by
  simp only [cancel, common_eq_gcd]
  exact Int.gcd_ediv_gcd_ediv_gcd (Int.gcd_pos_of_ne_zero_right _ hd)

theorem cancel_reconstruction (a : Pair) :
    scale (cancel a) (common a) = a := by
  cases a with
  | mk n d =>
    simp only [scale, cancel, common_eq_gcd]
    congr 1
    · exact Int.ediv_mul_cancel (Int.gcd_dvd_left n d)
    · exact Int.ediv_mul_cancel (Int.gcd_dvd_right n d)

theorem cancel_value (a : Pair) (hd : 0 < a.denominator) :
    value (cancel a) = value a := by
  have nonzero : common a ≠ 0 := ne_of_gt (common_positive a (ne_of_gt hd))
  have denominator : (cancel a).denominator ≠ 0 :=
    ne_of_gt (cancel_denominator_positive a hd)
  calc
    value (cancel a) = value (scale (cancel a) (common a)) :=
      (scale_value _ _ denominator nonzero).symm
    _ = value a := congrArg value (cancel_reconstruction a)

theorem normalize_rejects_zero (n : Int) : normalize n 0 = none := by
  simp [normalize]

theorem normalize_correct (n d : Int) (hd : d ≠ 0) :
    ∃ a, normalize n d = some a ∧ 0 < a.denominator ∧
      a.numerator.gcd a.denominator = 1 ∧ value a = (n : Rat) / (d : Rat) := by
  have positive := positive_pair_denominator n d hd
  refine ⟨cancel (positivePair n d), by simp [normalize, hd],
    cancel_denominator_positive _ positive,
    cancel_coprime _ (ne_of_gt positive), ?_⟩
  rw [cancel_value _ positive, positive_pair_value]

theorem normalized_pair_fixed (a : Pair) (hd : 0 < a.denominator)
    (coprime : a.numerator.gcd a.denominator = 1) :
    normalize a.numerator a.denominator = some a := by
  have nonnegative : ¬a.denominator < 0 := by omega
  have nonzero : a.denominator ≠ 0 := ne_of_gt hd
  simp only [normalize, nonzero, ite_false, positivePair, nonnegative,
    cancel, common_eq_gcd, coprime, Nat.cast_one, Int.ediv_one]

theorem normalize_idempotent (n d : Int) (a : Pair)
    (result : normalize n d = some a) :
    normalize a.numerator a.denominator = some a := by
  have nonzero : d ≠ 0 := by
    intro zero
    simp [zero, normalize] at result
  obtain ⟨b, output, positive, coprime, _⟩ := normalize_correct n d nonzero
  have equal : b = a := Option.some.inj (output.symm.trans result)
  subst b
  exact normalized_pair_fixed a positive coprime

theorem normalized_pair_unique (a b : Pair)
    (ha : 0 < a.denominator) (hb : 0 < b.denominator)
    (ca : a.numerator.gcd a.denominator = 1)
    (cb : b.numerator.gcd b.denominator = 1)
    (equal : value a = value b) : a = b := by
  have components := Rat.div_int_inj ha hb
    (by simpa only [Nat.Coprime, Int.gcd_def] using ca)
    (by simpa only [Nat.Coprime, Int.gcd_def] using cb) equal
  cases a
  cases b
  cases components.1
  cases components.2
  rfl

theorem normalize_eq_some_iff (n d : Int) (a : Pair) :
    normalize n d = some a ↔ d ≠ 0 ∧ 0 < a.denominator ∧
      a.numerator.gcd a.denominator = 1 ∧ value a = (n : Rat) / (d : Rat) := by
  constructor
  · intro result
    have nonzero : d ≠ 0 := by
      intro zero
      simp [zero, normalize] at result
    obtain ⟨b, output, positive, coprime, law⟩ := normalize_correct n d nonzero
    have equal : b = a := Option.some.inj (output.symm.trans result)
    subst b
    exact ⟨nonzero, positive, coprime, law⟩
  · rintro ⟨nonzero, positive, coprime, law⟩
    obtain ⟨b, output, pb, cb, lb⟩ := normalize_correct n d nonzero
    rw [normalized_pair_unique b a pb positive cb coprime (lb.trans law.symm)] at output
    exact output

def normalizedAdd (a b : Pair) : Option Pair :=
  let result := add a b
  normalize result.numerator result.denominator

def normalizedMul (a b : Pair) : Option Pair :=
  let result := mul a b
  normalize result.numerator result.denominator

def normalizedDiv (a b : Pair) : Option Pair :=
  let result := div a b
  normalize result.numerator result.denominator

theorem normalized_add_correct (a b : Pair)
    (ha : a.denominator ≠ 0) (hb : b.denominator ≠ 0) :
    ∃ c, normalizedAdd a b = some c ∧ 0 < c.denominator ∧
      c.numerator.gcd c.denominator = 1 ∧ value c = value a + value b := by
  obtain ⟨c, output, positive, coprime, law⟩ :=
    normalize_correct (add a b).numerator (add a b).denominator (mul_ne_zero ha hb)
  refine ⟨c, output, positive, coprime, ?_⟩
  exact law.trans (add_value a b ha hb)

theorem normalized_mul_correct (a b : Pair)
    (ha : a.denominator ≠ 0) (hb : b.denominator ≠ 0) :
    ∃ c, normalizedMul a b = some c ∧ 0 < c.denominator ∧
      c.numerator.gcd c.denominator = 1 ∧ value c = value a * value b := by
  obtain ⟨c, output, positive, coprime, law⟩ :=
    normalize_correct (mul a b).numerator (mul a b).denominator (mul_ne_zero ha hb)
  refine ⟨c, output, positive, coprime, ?_⟩
  exact law.trans (mul_value a b ha hb)

theorem normalized_div_correct (a b : Pair)
    (ha : a.denominator ≠ 0) (hb : b.denominator ≠ 0)
    (bn : b.numerator ≠ 0) :
    ∃ c, normalizedDiv a b = some c ∧ 0 < c.denominator ∧
      c.numerator.gcd c.denominator = 1 ∧ value c = value a / value b := by
  obtain ⟨c, output, positive, coprime, law⟩ :=
    normalize_correct (div a b).numerator (div a b).denominator (mul_ne_zero ha bn)
  refine ⟨c, output, positive, coprime, ?_⟩
  exact law.trans (div_value a b ha hb bn)

theorem normalized_div_rejects_zero (a b : Pair) (bn : b.numerator = 0) :
    normalizedDiv a b = none := by
  simp [normalizedDiv, div, bn, normalize]

def normalizedNeg (a : Pair) : Option Pair :=
  normalize (-a.numerator) a.denominator

def normalizedSub (a b : Pair) : Option Pair :=
  normalizedAdd a (neg b)

theorem normalized_neg_correct (a : Pair) (ha : a.denominator ≠ 0) :
    ∃ c, normalizedNeg a = some c ∧ 0 < c.denominator ∧
      c.numerator.gcd c.denominator = 1 ∧ value c = -value a := by
  obtain ⟨c, output, positive, coprime, law⟩ :=
    normalize_correct (-a.numerator) a.denominator ha
  exact ⟨c, output, positive, coprime, law.trans (neg_value a)⟩

theorem normalized_sub_correct (a b : Pair)
    (ha : a.denominator ≠ 0) (hb : b.denominator ≠ 0) :
    ∃ c, normalizedSub a b = some c ∧ 0 < c.denominator ∧
      c.numerator.gcd c.denominator = 1 ∧ value c = value a - value b := by
  obtain ⟨c, output, positive, coprime, law⟩ := normalized_add_correct a (neg b) ha hb
  refine ⟨c, output, positive, coprime, ?_⟩
  simpa only [neg_value, sub_eq_add_neg] using law

theorem normalized_equality_iff (a b : Pair)
    (ha : 0 < a.denominator) (hb : 0 < b.denominator)
    (ca : a.numerator.gcd a.denominator = 1)
    (cb : b.numerator.gcd b.denominator = 1) : a = b ↔ value a = value b := by
  exact ⟨congrArg value, normalized_pair_unique a b ha hb ca cb⟩

theorem cancellation_truncated_division (a : Pair) :
    a.numerator.tdiv (common a) = (cancel a).numerator ∧
      a.denominator.tdiv (common a) = (cancel a).denominator := by
  simp only [cancel, common_eq_gcd]
  exact ⟨Int.tdiv_eq_ediv_of_dvd (Int.gcd_dvd_left ..),
    Int.tdiv_eq_ediv_of_dvd (Int.gcd_dvd_right ..)⟩

end Cryptopals.LllRationalNormalization62
