import GF128Rabin

namespace Cryptopals.GF128Power

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

set_option maxRecDepth 10000

def powerLoop (exponent : Nat) (base result : Word) : Word :=
  if h : exponent = 0 then result else
    powerLoop (exponent / 2)
      (GF128Bit.multiply base base)
      (if exponent % 2 = 1 then GF128Bit.multiply result base else result)
termination_by exponent
decreasing_by
  exact Nat.div_lt_self (Nat.pos_of_ne_zero h) (by decide)

theorem powerLoop_refines_field (exponent : Nat) (base result : Word) :
    GF128Rabin.wordToField (powerLoop exponent base result) =
      GF128Rabin.wordToField result * GF128Rabin.wordToField base ^ exponent := by
  induction exponent using Nat.strong_induction_on generalizing base result with
  | h exponent inductionHypothesis =>
      by_cases zero : exponent = 0
      · subst exponent
        simp [powerLoop]
      · have smaller : exponent / 2 < exponent :=
          Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)
        by_cases odd : exponent % 2 = 1
        · rw [powerLoop]
          simp only [zero, dite_false, odd, ite_true]
          rw [inductionHypothesis (exponent / 2) smaller,
            GF128Rabin.word_multiply_refines_field,
            GF128Rabin.word_multiply_refines_field]
          have exponentOdd : exponent = 2 * (exponent / 2) + 1 := by omega
          have powerOdd : GF128Rabin.wordToField base ^ exponent =
              (GF128Rabin.wordToField base * GF128Rabin.wordToField base) ^
                (exponent / 2) * GF128Rabin.wordToField base := by
            calc
              GF128Rabin.wordToField base ^ exponent =
                  GF128Rabin.wordToField base ^ (2 * (exponent / 2) + 1) :=
                congrArg _ exponentOdd
              _ = _ := by simp [pow_add, pow_mul, pow_two, mul_comm]
          rw [powerOdd]
          ring
        · rw [powerLoop]
          simp only [zero, dite_false, odd, ite_false]
          rw [inductionHypothesis (exponent / 2) smaller,
            GF128Rabin.word_multiply_refines_field]
          have exponentEven : exponent = 2 * (exponent / 2) := by omega
          have powerEven : GF128Rabin.wordToField base ^ exponent =
              (GF128Rabin.wordToField base * GF128Rabin.wordToField base) ^
                (exponent / 2) := by
            calc
              GF128Rabin.wordToField base ^ exponent =
                  GF128Rabin.wordToField base ^ (2 * (exponent / 2)) :=
                congrArg _ exponentEven
              _ = _ := by simp [pow_mul, pow_two]
          rw [powerEven]

def power (base : Word) (exponent : Nat) : Word := powerLoop exponent base 1

theorem power_refines_field (base : Word) (exponent : Nat) :
    GF128Rabin.wordToField (power base exponent) =
      GF128Rabin.wordToField base ^ exponent := by
  rw [power, powerLoop_refines_field, GF128Rabin.wordToField_one, one_mul]

def inverseWord (value : Word) : Word := power value (2 ^ 128 - 2)

theorem inverseWord_correct (value : Word) (nonzero : value ≠ 0) :
    GF128Bit.multiply value (inverseWord value) = 1 := by
  let _ : Finite Field := Finite.of_injective
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr.injective
  let _ : Fintype Field := Fintype.ofFinite Field
  have imageNonzero : GF128Rabin.wordToField value ≠ 0 := by
    intro zero
    exact nonzero ((GF128Rabin.wordToField_eq_zero_iff value).mp zero)
  have fermat := FiniteField.pow_card_sub_one_eq_one
    (GF128Rabin.wordToField value) imageNonzero
  apply GF128Rabin.wordToField_injective
  rw [GF128Rabin.word_multiply_refines_field, inverseWord, power_refines_field,
    GF128Rabin.wordToField_one]
  have exponent : (2 ^ 128 - 2) + 1 = 2 ^ 128 - 1 := by omega
  calc
    GF128Rabin.wordToField value * GF128Rabin.wordToField value ^ (2 ^ 128 - 2) =
        GF128Rabin.wordToField value ^ ((2 ^ 128 - 2) + 1) := by
          rw [pow_succ]; ring
    _ = GF128Rabin.wordToField value ^ (2 ^ 128 - 1) := by rw [exponent]
    _ = 1 := by simpa only [← GF128Rabin.gcm_field_cardinality, Nat.card_eq_fintype_card] using fermat

theorem inverseWord_refines_field (value : Word) (nonzero : value ≠ 0) :
    GF128Rabin.wordToField (inverseWord value) =
      (GF128Rabin.wordToField value)⁻¹ := by
  have product := congrArg GF128Rabin.wordToField (inverseWord_correct value nonzero)
  rw [GF128Rabin.word_multiply_refines_field, GF128Rabin.wordToField_one] at product
  exact eq_inv_of_mul_eq_one_right product

end Cryptopals.GF128Power
