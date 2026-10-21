import Mathlib.Tactic

/-! The exact least-significant-bit polynomial power schedule in both
hosts, including the final unused base square. No ring structure on the
coefficient arrays is assumed: only the meaning of their manual multiply. -/
namespace Cryptopals.SchoofSourceBinaryPower

def loop {R : Type*} (mul : R → R → R) (exponent : Nat) (acc base : R) : R :=
  if exponent = 0 then acc
  else loop mul (exponent / 2)
    (if exponent % 2 = 1 then mul acc base else acc) (mul base base)
termination_by exponent
decreasing_by omega

theorem loop_meaning {R K : Type*} [CommMonoid K]
    (mul : R → R → R) (denote : R → K)
    (mulMeaning : ∀ left right, denote (mul left right) = denote left * denote right)
    (exponent : Nat) (acc base : R) :
    denote (loop mul exponent acc base) = denote acc * denote base ^ exponent := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h exponent ih =>
    by_cases zero : exponent = 0
    · subst exponent
      simp only [loop, ↓reduceIte, pow_zero, mul_one]
    · rw [loop, ite_eq_right zero, ih (exponent / 2) (by omega), mulMeaning]
      by_cases odd : exponent % 2 = 1
      · rw [ite_eq_left odd, mulMeaning]
        have exponentEq : exponent = 2 * (exponent / 2) + 1 := by omega
        conv_rhs => rw [exponentEq]
        rw [← pow_two, ← pow_mul, pow_succ]
        ac_rfl
      · rw [ite_eq_right odd]
        have exponentEq : exponent = 2 * (exponent / 2) := by omega
        conv_rhs => rw [exponentEq]
        rw [← pow_two, ← pow_mul]

theorem loop_valid {R : Type*} (mul : R → R → R) (valid : R → Prop)
    (closed : ∀ left right, valid left → valid right → valid (mul left right))
    (exponent : Nat) (acc base : R) (accValid : valid acc) (baseValid : valid base) :
    valid (loop mul exponent acc base) := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h exponent ih =>
    rw [loop]
    split
    · exact accValid
    · apply ih (exponent / 2) (by omega)
      · split
        · exact closed acc base accValid baseValid
        · exact accValid
      · exact closed base base baseValid baseValid

end Cryptopals.SchoofSourceBinaryPower
