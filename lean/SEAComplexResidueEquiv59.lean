import Mathlib.Tactic

set_option autoImplicit false

/-! Exact integer residue decomposition used by the ordered finite-coset
sum. The representative range is 0..ell-1, with the sign needed by P(q). -/
namespace Cryptopals.SEAComplexResidueEquiv59

def residueIndex (ell : Nat) (pair : Fin ell × ℤ) : ℤ :=
  (ell : ℤ) * pair.2 - pair.1.val

theorem residue_index_bijective (ell : Nat) (positive : 0 < ell) :
    Function.Bijective (residueIndex ell) := by
  have levelPositive : (0 : ℤ) < ell := by exact_mod_cast positive
  have levelNonzero : (ell : ℤ) ≠ 0 := ne_of_gt levelPositive
  constructor
  · intro first second equal
    have firstRange : (0 : ℤ) ≤ first.1.val ∧ (first.1.val : ℤ) < ell := by
      exact ⟨by positivity, by exact_mod_cast first.1.isLt⟩
    have secondRange : (0 : ℤ) ≤ second.1.val ∧ (second.1.val : ℤ) < ell := by
      exact ⟨by positivity, by exact_mod_cast second.1.isLt⟩
    have modEqual := congrArg (fun x : ℤ => (-x) % (ell : ℤ)) equal
    have negIndex (pair : Fin ell × ℤ) :
        -residueIndex ell pair = (pair.1.val : ℤ) - (ell : ℤ) * pair.2 := by
      unfold residueIndex
      ring
    simp only [negIndex, Int.sub_emod, Int.mul_emod, Int.emod_self, zero_mul,
      Int.zero_emod, sub_zero,
      Int.emod_eq_of_lt firstRange.1 firstRange.2,
      Int.emod_eq_of_lt secondRange.1 secondRange.2] at modEqual
    have residueEqual : first.1 = second.1 := by
      apply Fin.ext
      exact_mod_cast modEqual
    apply Prod.ext residueEqual
    have multiples : (ell : ℤ) * first.2 = (ell : ℤ) * second.2 := by
      unfold residueIndex at equal
      rw [residueEqual] at equal
      linear_combination equal
    exact mul_left_cancel₀ levelNonzero multiples
  · intro n
    let r := (-n) % (ell : ℤ)
    have rNonnegative : 0 ≤ r := Int.emod_nonneg _ levelNonzero
    have rBound : r < ell := Int.emod_lt_of_pos _ levelPositive
    let k : Fin ell := ⟨r.toNat, by
      apply Int.ofNat_lt.mp
      rw [Int.toNat_of_nonneg rNonnegative]
      exact rBound⟩
    have kCast : (k.val : ℤ) = r := Int.toNat_of_nonneg rNonnegative
    refine ⟨(k, -((-n) / (ell : ℤ))), ?_⟩
    change (ell : ℤ) * -((-n) / (ell : ℤ)) - (k.val : ℤ) = n
    rw [kCast]
    have division := Int.emod_add_mul_ediv (-n) (ell : ℤ)
    dsimp only [r]
    linear_combination -division

noncomputable def residueEquiv (ell : Nat) [NeZero ell] : Fin ell × ℤ ≃ ℤ :=
  Equiv.ofBijective (residueIndex ell) (residue_index_bijective ell (NeZero.pos ell))

theorem residue_equiv_value (ell : Nat) [NeZero ell] (pair : Fin ell × ℤ) :
    residueEquiv ell pair = (ell : ℤ) * pair.2 - pair.1.val := rfl

end Cryptopals.SEAComplexResidueEquiv59
