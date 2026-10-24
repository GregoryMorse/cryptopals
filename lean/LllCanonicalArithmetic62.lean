import LllScalarWork62

set_option autoImplicit false

/-! Bridge the actual normalized integer-pair operations to canonical
rational fields. Representation bounds therefore compose at every scalar
node of the source expression, including both manual subtraction routes. -/
namespace Cryptopals.LllCanonicalArithmetic62

open LllRationalPair62 LllRationalNormalization62 LllRawPairBounds62
open LllNormalizationBounds62 LllScalarWork62

theorem canonical_value (value : Rat) : LllRationalPair62.value (canonical value) = value := by
  exact value.num_div_den

theorem denominator_positive (value : Rat) : 0 < (canonical value).denominator := by
  change (0 : Int) < (value.den : Int)
  exact_mod_cast value.den_pos

theorem canonical_coprime (value : Rat) : (canonical value).numerator.gcd (canonical value).denominator = 1 := by
  simpa only [canonical, Int.gcd_def, Int.natAbs_natCast, Nat.Coprime] using value.reduced

theorem normalized_is_canonical (pair : Pair) (target : Rat)
    (positive : 0 < pair.denominator) (coprime : pair.numerator.gcd pair.denominator = 1)
    (law : value pair = target) : pair = canonical target := by
  exact normalized_pair_unique pair (canonical target) positive (denominator_positive target)
    coprime (canonical_coprime target) (law.trans (canonical_value target).symm)

theorem add_computes (left right : Rat) :
    normalizedAdd (canonical left) (canonical right) = some (canonical (left + right)) := by
  obtain ⟨pair, computed, positive, coprime, law⟩ := normalized_add_correct (canonical left) (canonical right)
    (ne_of_gt (denominator_positive left)) (ne_of_gt (denominator_positive right))
  have same := normalized_is_canonical pair (left + right) positive coprime (by simpa only [canonical_value] using law)
  simpa only [same] using computed

theorem mul_computes (left right : Rat) :
    normalizedMul (canonical left) (canonical right) = some (canonical (left * right)) := by
  obtain ⟨pair, computed, positive, coprime, law⟩ := normalized_mul_correct (canonical left) (canonical right)
    (ne_of_gt (denominator_positive left)) (ne_of_gt (denominator_positive right))
  have same := normalized_is_canonical pair (left * right) positive coprime (by simpa only [canonical_value] using law)
  simpa only [same] using computed

theorem div_computes (left right : Rat) (nonzero : right ≠ 0) :
    normalizedDiv (canonical left) (canonical right) = some (canonical (left / right)) := by
  have numerator : (canonical right).numerator ≠ 0 := Rat.num_ne_zero.mpr nonzero
  obtain ⟨pair, computed, positive, coprime, law⟩ := normalized_div_correct (canonical left) (canonical right)
    (ne_of_gt (denominator_positive left)) (ne_of_gt (denominator_positive right)) numerator
  have same := normalized_is_canonical pair (left / right) positive coprime (by simpa only [canonical_value] using law)
  simpa only [same] using computed

theorem neg_computes (input : Rat) : normalizedNeg (canonical input) = some (canonical (-input)) := by
  obtain ⟨pair, computed, positive, coprime, law⟩ := normalized_neg_correct (canonical input)
    (ne_of_gt (denominator_positive input))
  have same := normalized_is_canonical pair (-input) positive coprime (by simpa only [canonical_value] using law)
  simpa only [same] using computed

theorem sub_computes (left right : Rat) :
    normalizedSub (canonical left) (canonical right) = some (canonical (left - right)) := by
  obtain ⟨pair, computed, positive, coprime, law⟩ := normalized_sub_correct (canonical left) (canonical right)
    (ne_of_gt (denominator_positive left)) (ne_of_gt (denominator_positive right))
  have same := normalized_is_canonical pair (left - right) positive coprime (by simpa only [canonical_value] using law)
  simpa only [same] using computed

theorem python_sub_computes (left right : Rat) :
    pythonSub (canonical left) (canonical right) = some (canonical (left - right)) := by
  rw [python_sub_eq_direct _ _ (ne_of_gt (denominator_positive left))
    (ne_of_gt (denominator_positive right)), sub_computes]

theorem add_pair_height (left right : Rat) (a b : Nat)
    (leftBound : Height (canonical left) a) (rightBound : Height (canonical right) b) :
    Height (canonical (left + right)) (a + b + 1) := by
  exact normalize_height _ _ _ _ (add_computes left right) (add_height _ _ a b leftBound rightBound)

theorem mul_pair_height (left right : Rat) (a b : Nat)
    (leftBound : Height (canonical left) a) (rightBound : Height (canonical right) b) :
    Height (canonical (left * right)) (a + b) := by
  exact normalize_height _ _ _ _ (mul_computes left right) (mul_height _ _ a b leftBound rightBound)

theorem div_pair_height (left right : Rat) (a b : Nat) (nonzero : right ≠ 0)
    (leftBound : Height (canonical left) a) (rightBound : Height (canonical right) b) :
    Height (canonical (left / right)) (a + b) := by
  exact normalize_height _ _ _ _ (div_computes left right nonzero) (div_height _ _ a b leftBound rightBound)

theorem sub_pair_height (left right : Rat) (a b : Nat)
    (leftBound : Height (canonical left) a) (rightBound : Height (canonical right) b) :
    Height (canonical (left - right)) (a + b + 1) := by
  exact normalize_height _ _ _ _ (sub_computes left right) (add_height _ _ a b leftBound (neg_height _ b rightBound))

theorem neg_pair_height (input : Rat) (bits : Nat) (bounded : Height (canonical input) bits) :
    Height (canonical (-input)) bits := by
  exact normalize_height _ _ _ _ (neg_computes input) (neg_height _ bits bounded)

theorem integer_pair_height (input : Int) (bits : Nat) (bounded : |input| ≤ (2 : Int) ^ bits) :
    Height (canonical (input : Rat)) bits := by
  simpa only [canonical, Rat.num_intCast, Rat.den_intCast, Nat.cast_one] using integer_height input bits bounded

end Cryptopals.LllCanonicalArithmetic62
