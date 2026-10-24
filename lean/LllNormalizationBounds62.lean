import LllRawPairBounds62

set_option autoImplicit false

/-! Sign correction and handwritten-gcd cancellation cannot increase raw
integer magnitude bounds. Both the C# direct subtraction and Python's
extra normalized negation are covered, with canonical output agreement. -/
namespace Cryptopals.LllNormalizationBounds62

open LllRationalPair62 LllRationalNormalization62 LllRawPairBounds62

def pythonSub (first second : Pair) : Option Pair :=
  (normalizedNeg second).bind (fun negative => normalizedAdd first negative)

theorem abs_le_abs_positive_multiple (value factor : Int) (positive : 0 < factor) :
    |value| ≤ |value * factor| := by
  rw [abs_mul, abs_of_pos positive]
  exact le_mul_of_one_le_right (abs_nonneg value) (by omega)

theorem positive_pair_height (numerator denominator : Int) (bits : Nat)
    (bounded : Height ⟨numerator, denominator⟩ bits) : Height (positivePair numerator denominator) bits := by
  by_cases negative : denominator < 0 <;> simpa only [positivePair, negative, ite_true, ite_false,
    Height, abs_neg] using bounded

theorem cancellation_magnitudes (pair : Pair) (nonzero : pair.denominator ≠ 0) :
    |(cancel pair).numerator| ≤ |pair.numerator| ∧ |(cancel pair).denominator| ≤ |pair.denominator| := by
  have positive := common_positive pair nonzero
  have reconstruction := cancel_reconstruction pair
  have numerator := congrArg Pair.numerator reconstruction
  have denominator := congrArg Pair.denominator reconstruction
  change (cancel pair).numerator * common pair = pair.numerator at numerator
  change (cancel pair).denominator * common pair = pair.denominator at denominator
  constructor
  · have bounded := abs_le_abs_positive_multiple (cancel pair).numerator (common pair) positive
    rwa [numerator] at bounded
  · have bounded := abs_le_abs_positive_multiple (cancel pair).denominator (common pair) positive
    rwa [denominator] at bounded

theorem cancel_height (pair : Pair) (nonzero : pair.denominator ≠ 0) (bits : Nat)
    (bounded : Height pair bits) : Height (cancel pair) bits := by
  have magnitudes := cancellation_magnitudes pair nonzero
  exact ⟨le_trans magnitudes.1 bounded.1, le_trans magnitudes.2 bounded.2⟩

theorem common_le_denominator (pair : Pair) (positive : 0 < pair.denominator) : common pair ≤ pair.denominator := by
  have gcdPositive := common_positive pair (ne_of_gt positive)
  have quotientPositive := cancel_denominator_positive pair positive
  have reconstruction := congrArg Pair.denominator (cancel_reconstruction pair)
  change (cancel pair).denominator * common pair = pair.denominator at reconstruction
  calc
    common pair ≤ (cancel pair).denominator * common pair :=
      le_mul_of_one_le_left (le_of_lt gcdPositive) (by omega)
    _ = pair.denominator := reconstruction

theorem normalize_height (numerator denominator : Int) (result : Pair) (bits : Nat)
    (computed : normalize numerator denominator = some result) (bounded : Height ⟨numerator, denominator⟩ bits) :
    Height result bits := by
  have nonzero := ((normalize_eq_some_iff numerator denominator result).mp computed).1
  have output : cancel (positivePair numerator denominator) = result := by
    unfold LllRationalNormalization62.normalize at computed
    simpa only [nonzero, ite_false, Option.some.injEq] using computed
  rw [← output]
  exact cancel_height _ (ne_of_gt (positive_pair_denominator numerator denominator nonzero)) bits
    (positive_pair_height numerator denominator bits bounded)

theorem normalized_add_bounded (first second : Pair) (firstBits secondBits : Nat)
    (firstValid : first.denominator ≠ 0) (secondValid : second.denominator ≠ 0)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    ∃ result, normalizedAdd first second = some result ∧ Height result (firstBits + secondBits + 1) ∧
      0 < result.denominator ∧ result.numerator.gcd result.denominator = 1 ∧ value result = value first + value second := by
  obtain ⟨result, computed, positive, coprime, law⟩ := normalized_add_correct first second firstValid secondValid
  exact ⟨result, computed, normalize_height _ _ result _ computed (add_height first second _ _ firstBound secondBound),
    positive, coprime, law⟩

theorem normalized_mul_bounded (first second : Pair) (firstBits secondBits : Nat)
    (firstValid : first.denominator ≠ 0) (secondValid : second.denominator ≠ 0)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    ∃ result, normalizedMul first second = some result ∧ Height result (firstBits + secondBits) ∧
      0 < result.denominator ∧ result.numerator.gcd result.denominator = 1 ∧ value result = value first * value second := by
  obtain ⟨result, computed, positive, coprime, law⟩ := normalized_mul_correct first second firstValid secondValid
  exact ⟨result, computed, normalize_height _ _ result _ computed (mul_height first second _ _ firstBound secondBound),
    positive, coprime, law⟩

theorem normalized_div_bounded (first second : Pair) (firstBits secondBits : Nat)
    (firstValid : first.denominator ≠ 0) (secondValid : second.denominator ≠ 0) (numeratorValid : second.numerator ≠ 0)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    ∃ result, normalizedDiv first second = some result ∧ Height result (firstBits + secondBits) ∧
      0 < result.denominator ∧ result.numerator.gcd result.denominator = 1 ∧ value result = value first / value second := by
  obtain ⟨result, computed, positive, coprime, law⟩ := normalized_div_correct first second firstValid secondValid numeratorValid
  exact ⟨result, computed, normalize_height _ _ result _ computed (div_height first second _ _ firstBound secondBound),
    positive, coprime, law⟩

theorem normalized_neg_bounded (pair : Pair) (bits : Nat) (valid : pair.denominator ≠ 0) (bounded : Height pair bits) :
    ∃ result, normalizedNeg pair = some result ∧ Height result bits ∧
      0 < result.denominator ∧ result.numerator.gcd result.denominator = 1 ∧ value result = -value pair := by
  obtain ⟨result, computed, positive, coprime, law⟩ := normalized_neg_correct pair valid
  exact ⟨result, computed, normalize_height _ _ result _ computed (neg_height pair bits bounded), positive, coprime, law⟩

theorem normalized_sub_bounded (first second : Pair) (firstBits secondBits : Nat)
    (firstValid : first.denominator ≠ 0) (secondValid : second.denominator ≠ 0)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    ∃ result, normalizedSub first second = some result ∧ Height result (firstBits + secondBits + 1) ∧
      0 < result.denominator ∧ result.numerator.gcd result.denominator = 1 ∧ value result = value first - value second := by
  obtain ⟨result, computed, bounded, positive, coprime, law⟩ := normalized_add_bounded first (neg second)
    firstBits secondBits firstValid secondValid firstBound (neg_height second secondBits secondBound)
  exact ⟨result, computed, bounded, positive, coprime, by simpa only [neg_value, sub_eq_add_neg] using law⟩

theorem python_sub_bounded (first second : Pair) (firstBits secondBits : Nat)
    (firstValid : first.denominator ≠ 0) (secondValid : second.denominator ≠ 0)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    ∃ result, pythonSub first second = some result ∧ Height result (firstBits + secondBits + 1) ∧
      0 < result.denominator ∧ result.numerator.gcd result.denominator = 1 ∧ value result = value first - value second := by
  obtain ⟨negative, negComputed, negBound, negPositive, _, negLaw⟩ := normalized_neg_bounded second secondBits secondValid secondBound
  obtain ⟨result, computed, bounded, positive, coprime, law⟩ := normalized_add_bounded first negative
    firstBits secondBits firstValid (ne_of_gt negPositive) firstBound negBound
  refine ⟨result, ?_, bounded, positive, coprime, ?_⟩
  · simp only [pythonSub, negComputed, Option.bind_some, computed]
  · simpa only [negLaw, sub_eq_add_neg] using law

theorem python_sub_eq_direct (first second : Pair)
    (firstValid : first.denominator ≠ 0) (secondValid : second.denominator ≠ 0) :
    pythonSub first second = normalizedSub first second := by
  obtain ⟨negative, negComputed, negPositive, _, negLaw⟩ := normalized_neg_correct second secondValid
  obtain ⟨result, computed, positive, coprime, law⟩ := normalized_add_correct first negative firstValid (ne_of_gt negPositive)
  obtain ⟨direct, directComputed, directPositive, directCoprime, directLaw⟩ := normalized_sub_correct first second firstValid secondValid
  have sameValue : value result = value direct := by rw [law, negLaw, directLaw, sub_eq_add_neg]
  have same := normalized_pair_unique result direct positive directPositive coprime directCoprime sameValue
  simp only [pythonSub, negComputed, Option.bind_some, computed, directComputed, same]

end Cryptopals.LllNormalizationBounds62
