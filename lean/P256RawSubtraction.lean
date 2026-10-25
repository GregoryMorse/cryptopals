import P256Assembly

set_option autoImplicit false

/-! Complete scalar semantics of the original subtraction on bounded raw
inputs. Its familiar canonical-input formula alone is insufficient when
later point operations consume a previous noncanonical result. -/
namespace Cryptopals.P256RawSubtraction

open P256CarryFault

def rawValue (left right : Nat) : Nat :=
  if right ≤ left then
    if left - right < gap then left - right + prime else left - right
  else if right ≤ left + prime then left + prime - right else limbModulus + left - right

def fieldDifference (left right : Nat) : Nat := (left + 2 * prime - right) % prime

theorem assembly_exact (left right : Nat) (_leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    assemblySub left right = rawValue left right := by
  have relation := prime_add_gap
  by_cases ordered : right ≤ left
  · have borrow : subtractBorrow left right = false := by simp [subtractBorrow, not_lt.mpr ordered]
    by_cases small : left - right < gap
    · have noCarry : addCarry left right = false := by
        simp [addCarry, wrappedDifference, ordered]
        omega
      have selected := (selector_register_zero_iff left right).2 (by rw [borrow, noCarry])
      have fits : ¬ limbModulus ≤ left - right + prime := by omega
      simp [assemblySub, selected, correctedWord, wrappedDifference, rawValue, ordered, small, fits]
    · have carry : addCarry left right = true := by
        simp [addCarry, wrappedDifference, ordered]
        omega
      have selected : selectorRegister left right ≠ 0 := by
        intro same
        have flag := (selector_register_zero_iff left right).1 same
        rw [borrow, carry] at flag
        cases flag
      simp [assemblySub, selected, wrappedDifference, rawValue, ordered, small]
  · have less : left < right := by omega
    have borrow : subtractBorrow left right = true := by simp [subtractBorrow, less]
    by_cases close : right ≤ left + prime
    · have overflow : limbModulus ≤ limbModulus + left - right + prime := by omega
      have carry : addCarry left right = true := by simp [addCarry, wrappedDifference, ordered, overflow]
      have selected := (selector_register_zero_iff left right).2 (by rw [borrow, carry])
      simp only [assemblySub, selected, ite_true, correctedWord, wrappedDifference, ordered, ite_false,
        overflow, rawValue, close]
      omega
    · have noOverflow : ¬ limbModulus ≤ limbModulus + left - right + prime := by omega
      have noCarry : addCarry left right = false := by simp [addCarry, wrappedDifference, ordered, noOverflow]
      have selected : selectorRegister left right ≠ 0 := by
        intro same
        have flag := (selector_register_zero_iff left right).1 same
        rw [borrow, noCarry] at flag
        cases flag
      simp [assemblySub, selected, wrappedDifference, rawValue, ordered, close]

theorem value_bounded (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    rawValue left right < limbModulus := by
  have relation := prime_add_gap
  unfold rawValue
  split_ifs <;> omega

theorem canonical_inputs (left right : Nat) (leftBound : left < prime) (rightBound : right < prime) :
    rawValue left right = buggySub left right := by
  rw [← assembly_exact left right (lt_trans leftBound prime_lt_limb) (lt_trans rightBound prime_lt_limb)]
  exact assembly_sub_eq_buggy left right leftBound rightBound

theorem no_wrap_residue (left right : Nat) (close : right ≤ left + prime) :
    rawValue left right % prime = fieldDifference left right := by
  by_cases ordered : right ≤ left
  · have split : left + 2 * prime - right = left - right + prime + prime := by omega
    unfold rawValue fieldDifference
    rw [ite_eq_left ordered, split, Nat.add_mod_right, Nat.add_mod_right]
    split_ifs <;> simp only [Nat.add_mod_right]
  · have split : left + 2 * prime - right = left + prime - right + prime := by omega
    simp only [rawValue, ordered, ite_false, close, ite_true, fieldDifference, split, Nat.add_mod_right]

theorem wrapped_interval (left right : Nat) (_leftBound : left < limbModulus) (rightBound : right < limbModulus)
    (wrapped : left + prime < right) :
    rawValue left right < gap ∧ fieldDifference left right < prime ∧
      rawValue left right + prime = fieldDifference left right + gap := by
  have relation := prime_add_gap
  have small := gap_lt_prime
  have diffBound : left + 2 * prime - right < prime := by omega
  have diffNonnegative : right ≤ left + 2 * prime := by omega
  simp only [rawValue, show ¬ right ≤ left by omega, ite_false, show ¬ right ≤ left + prime by omega,
    fieldDifference, Nat.mod_eq_of_lt diffBound]
  omega

theorem wrapped_wrong_residue (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus)
    (wrapped : left + prime < right) :
    rawValue left right < prime ∧ rawValue left right % prime ≠ fieldDifference left right := by
  have law := wrapped_interval left right leftBound rightBound wrapped
  have canonical := lt_trans law.1 gap_lt_prime
  rw [Nat.mod_eq_of_lt canonical]
  exact ⟨canonical, by have h := gap_lt_prime; omega⟩

theorem residue_iff (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    rawValue left right % prime = fieldDifference left right ↔ right ≤ left + prime := by
  constructor
  · intro same
    by_contra far
    exact (wrapped_wrong_residue left right leftBound rightBound (by omega)).2 same
  · exact no_wrap_residue left right

end Cryptopals.P256RawSubtraction
