import WordMontgomeryReduction

set_option autoImplicit false

/-! The extra-word subtraction and carry-conditional restore. The high
word participates in the borrow test; testing the lower words alone is
incorrect when the unwrapped result crosses the four-word boundary. -/
namespace Cryptopals.WordMontgomerySelector

def lowBorrow (low prime : Nat) : Nat := if low < prime then 1 else 0

def lowDifference (bound low prime : Nat) : Nat := (low + bound - prime) % bound

def finalBorrow (low prime top : Nat) : Nat := if top < lowBorrow low prime then 1 else 0

def select (bound prime low top : Nat) : Nat :=
  if finalBorrow low prime top = 1 then low else lowDifference bound low prime

theorem low_subtraction (bound prime low : Nat) (primeBound : prime < bound) (lowBound : low < bound) :
    lowDifference bound low prime + prime = low + bound * lowBorrow low prime := by
  unfold lowDifference lowBorrow
  split_ifs with less
  · have fits : low + bound - prime < bound := by omega
    rw [Nat.mod_eq_of_lt fits]
    omega
  · have split : low + bound - prime = (low - prime) + bound := by omega
    rw [split, Nat.add_mod_right, Nat.mod_eq_of_lt (show low - prime < bound by omega)]
    omega

theorem low_difference_bound (bound prime low : Nat) (positive : 0 < bound) :
    lowDifference bound low prime < bound := Nat.mod_lt _ positive

theorem borrow_bits (low prime top : Nat) : lowBorrow low prime ≤ 1 ∧ finalBorrow low prime top ≤ 1 := by
  unfold lowBorrow finalBorrow
  split_ifs <;> omega

theorem extended_borrow_iff (bound prime low top : Nat) (primeBound : prime < bound) (_lowBound : low < bound) :
    finalBorrow low prime top = 1 ↔ low + bound * top < prime := by
  unfold finalBorrow lowBorrow
  split_ifs <;> constructor <;> intro h <;> first | exact h.elim | omega | nlinarith

theorem selected_value (bound prime low top : Nat) (primeBound : prime < bound) (lowBound : low < bound)
    (valueBound : low + bound * top < bound + prime) :
    select bound prime low top = WordMontgomeryReduction.select bound prime (low + bound * top) := by
  have positive : 0 < bound := by omega
  have difference := low_subtraction bound prime low primeBound lowBound
  have differenceBound := low_difference_bound bound prime low positive
  rw [WordMontgomeryReduction.selected_value bound prime _ primeBound valueBound]
  unfold select
  by_cases below : low + bound * top < prime
  · rw [(extended_borrow_iff bound prime low top primeBound lowBound).2 below, ite_eq_left rfl, ite_eq_right (by omega)]
    have topZero : top = 0 := by nlinarith
    simp only [topZero, mul_zero, Nat.add_zero]
  · rw [ite_eq_right (by simpa only [extended_borrow_iff bound prime low top primeBound lowBound] using below), ite_eq_left (by omega)]
    have bit : top ≤ 1 := by nlinarith
    rcases Nat.le_one_iff_eq_zero_or_eq_one.1 bit with zero | one
    · simp only [lowBorrow, ite_eq_right (by simpa only [zero, mul_zero, Nat.add_zero] using below), mul_zero, Nat.add_zero] at difference
      simp only [zero, mul_zero, Nat.add_zero]
      omega
    · have lower : low < prime := by nlinarith
      simp only [lowBorrow, ite_eq_left lower, mul_one] at difference
      simp only [one, mul_one]
      omega

theorem selected_bounded (bound prime low top : Nat) (primeBound : prime < bound) (lowBound : low < bound)
    (valueBound : low + bound * top < bound + prime) : select bound prime low top < bound := by
  rw [selected_value bound prime low top primeBound lowBound valueBound]
  exact WordMontgomeryReduction.selected_bounded _ _ _ primeBound valueBound

theorem selected_canonical_iff (bound prime low top : Nat) (primeBound : prime < bound) (lowBound : low < bound)
    (valueBound : low + bound * top < bound + prime) :
    select bound prime low top < prime ↔ low + bound * top < 2 * prime := by
  rw [selected_value bound prime low top primeBound lowBound valueBound]
  exact WordMontgomeryReduction.selected_canonical_iff _ _ _ primeBound valueBound

end Cryptopals.WordMontgomerySelector
