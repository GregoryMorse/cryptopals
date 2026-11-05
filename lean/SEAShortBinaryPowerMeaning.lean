import SEAShortBinaryPowerWork

set_option autoImplicit false
set_option Elab.async false

/-! The mathematical power law only requires a monoid. In particular it
does not commute the accumulator past the base, so it applies to matrices. -/
namespace Cryptopals.SEAShortBinaryPowerMeaning

theorem source_monoid {R M : Type} [Monoid M] (multiply : R→R→R) (denote : R→M)
    (law : ∀ left right,denote (multiply left right)=denote left*denote right)
    (exponent : Nat) (acc base : R) :
    denote (SchoofSourceBinaryPower.loop multiply exponent acc base)=denote acc*denote base^exponent := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent; simp only [SchoofSourceBinaryPower.loop,↓reduceIte,pow_zero,mul_one]
      · rw [SchoofSourceBinaryPower.loop,ite_eq_right zero,ih (exponent/2) (by omega),law]
        by_cases odd : exponent%2=1
        · rw [ite_eq_left odd,law]
          have equation : exponent=2*(exponent/2)+1 := by omega
          conv_rhs => rw [equation]
          rw [←pow_two,←pow_mul,pow_succ']
          exact mul_assoc _ _ _
        · rw [ite_eq_right odd]
          have equation : exponent=2*(exponent/2) := by omega
          conv_rhs => rw [equation]
          rw [←pow_two,←pow_mul]

theorem loop_meaning {R M : Type} [Monoid M]
    (multiply : R→R→SchoofBinaryPowerWork.Step R Unit) (denote : R→M)
    (law : ∀ left right,denote (multiply left right).value=denote left*denote right)
    (exponent : Nat) (acc base : R) :
    denote (SEAShortBinaryPowerWork.loop multiply exponent acc base).value=denote acc*denote base^exponent := by
  rw [SEAShortBinaryPowerWork.erases multiply (fun left right => (multiply left right).value) (by intros; rfl)]
  exact source_monoid (fun left right => (multiply left right).value) denote law exponent acc base

end Cryptopals.SEAShortBinaryPowerMeaning
