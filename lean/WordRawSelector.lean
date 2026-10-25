import WordMontgomerySelector

set_option autoImplicit false

/-! The extended subtraction/restore remains exact outside the customary
REDC range. Its output is the wrapped one-subtraction value, not an
unconditionally correct field reduction on arbitrary large inputs. -/
namespace Cryptopals.WordRawSelector

theorem selected_value (bound prime low top : Nat) (primeBound : prime < bound) (lowBound : low < bound) :
    WordMontgomerySelector.select bound prime low top =
      WordMontgomeryReduction.select bound prime (low + bound * top) := by
  cases top with
  | zero =>
      by_cases less : low < prime
      · simp [WordMontgomerySelector.select, WordMontgomerySelector.finalBorrow, WordMontgomerySelector.lowBorrow,
          WordMontgomeryReduction.select, less, show ¬ prime ≤ low by omega, Nat.mod_eq_of_lt lowBound]
      · have greater : prime ≤ low := by omega
        simp only [WordMontgomerySelector.select, WordMontgomerySelector.finalBorrow, WordMontgomerySelector.lowBorrow,
          less, ite_false, Nat.lt_irrefl, WordMontgomeryReduction.select, mul_zero, Nat.add_zero, greater, ite_true]
        unfold WordMontgomerySelector.lowDifference
        have split : low + bound - prime = low - prime + bound := by omega
        rw [split, Nat.add_mod_right]
        simp
  | succ top =>
      have noBorrow : WordMontgomerySelector.finalBorrow low prime (top + 1) = 0 := by
        unfold WordMontgomerySelector.finalBorrow WordMontgomerySelector.lowBorrow
        split_ifs <;> omega
      have greater : prime ≤ low + bound * (top + 1) := by
        rw [Nat.mul_succ]
        omega
      simp only [WordMontgomerySelector.select, noBorrow, show (0 : Nat) ≠ 1 by decide, ite_false,
        WordMontgomeryReduction.select, greater, ite_true]
      unfold WordMontgomerySelector.lowDifference
      have split : low + bound * (top + 1) - prime = low + bound - prime + bound * top := by
        rw [Nat.mul_succ]
        omega
      rw [split, Nat.add_mul_mod_self_left]

theorem selected_bounded (bound prime low top : Nat) (positive : 0 < bound) (primeBound : prime < bound) (lowBound : low < bound) :
    WordMontgomerySelector.select bound prime low top < bound := by
  rw [selected_value bound prime low top primeBound lowBound]
  unfold WordMontgomeryReduction.select
  split <;> exact Nat.mod_lt _ positive

end Cryptopals.WordRawSelector
