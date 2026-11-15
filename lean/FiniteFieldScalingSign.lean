import Mathlib.LinearAlgebra.Vandermonde
import Mathlib.NumberTheory.LegendreSymbol.Basic
import Mathlib.GroupTheory.Perm.Sign
import Mathlib.Algebra.GroupWithZero.Units.Equiv
import Mathlib.Algebra.BigOperators.Intervals
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

/-! Zolotarev's sign law for multiplication on a prime field, derived
from a genuine nonzero Vandermonde determinant, not finite examples. -/
namespace Cryptopals.FiniteFieldScalingSign

open Matrix Equiv Finset

theorem scaled_vandermonde {R : Type*} [CommRing R] {n : Nat}
    (v : Fin n → R) (u : R) :
    vandermonde (fun i => u * v i) =
      vandermonde v * diagonal (fun j : Fin n => u ^ j.val) := by
  ext i j
  simp [Matrix.mul_diagonal, mul_pow, mul_comm]

theorem multiplication_sign_product {F : Type*} [Field F] [Fintype F]
    [DecidableEq F] {n : Nat} (e : Fin n ≃ F) (u : F) (nonzero : u ≠ 0) :
    ((Equiv.Perm.sign (Equiv.mulLeft₀ u nonzero) : ℤ) : F) =
      ∏ j : Fin n, u ^ j.val := by
  let sigma : Equiv.Perm (Fin n) := e.symm.permCongr (Equiv.mulLeft₀ u nonzero)
  have permuted : vandermonde (fun i => u * e i) =
      (vandermonde (fun i => e i)).submatrix sigma id := by
    ext i j
    simp [sigma, Equiv.permCongr_apply, Equiv.mulLeft₀_apply]
  have determinant := Matrix.det_permute sigma (vandermonde (fun i => e i))
  rw [← permuted, scaled_vandermonde, Matrix.det_mul, Matrix.det_diagonal] at determinant
  have nz : (vandermonde (fun i => e i)).det ≠ 0 :=
    Matrix.det_vandermonde_ne_zero_iff.mpr e.injective
  have cancelled : ((Equiv.Perm.sign sigma : ℤ) : F) = ∏ j : Fin n, u ^ j.val := by
    apply mul_right_cancel₀ nz
    simpa only [mul_comm] using determinant.symm
  simpa [sigma] using cancelled

theorem odd_index_sum (p : Nat) (odd : p % 2 = 1) :
    (∑ i : Fin p, i.val) = p * (p / 2) := by
  rw [Fin.sum_univ_eq_sum_range (fun i : Nat => i) p, Finset.sum_range_id]
  have previous : p - 1 = p / 2 * 2 := by omega
  rw [previous, ← Nat.mul_assoc, Nat.mul_div_cancel _ (by decide)]

theorem multiplication_sign_euler (p : Nat) [Fact (Nat.Prime p)]
    (large : 2 < p) (u : ZMod p) (nonzero : u ≠ 0) :
    ((Equiv.Perm.sign (Equiv.mulLeft₀ u nonzero) : ℤ) : ZMod p) = u ^ (p / 2) := by
  have odd : p % 2 = 1 := (Fact.out : Nat.Prime p).eq_two_or_odd.resolve_left (by omega)
  have result := multiplication_sign_product (ZMod.finEquiv p).toEquiv u nonzero
  rw [Finset.prod_pow_eq_pow_sum, odd_index_sum p odd, pow_mul, ZMod.pow_card] at result
  exact result

theorem signed_cast_injective (p : Nat) (large : 2 < p) (a b : ℤ)
    (left : a = 1 ∨ a = -1) (right : b = 1 ∨ b = -1)
    (same : (a : ZMod p) = (b : ZMod p)) : a = b := by
  have different : (-1 : ZMod p) ≠ 1 := by
    rw [Ne, ZMod.neg_one_eq_one_iff]
    omega
  rcases left with rfl | rfl <;> rcases right with rfl | rfl
  · rfl
  · exact False.elim (different (by simpa using same.symm))
  · exact False.elim (different (by simpa using same))
  · rfl

theorem multiplication_sign_legendre (p : Nat) [Fact (Nat.Prime p)]
    (large : 2 < p) (u : ZMod p) (nonzero : u ≠ 0) :
    (Equiv.Perm.sign (Equiv.mulLeft₀ u nonzero) : ℤ) =
      legendreSym p (u.val : ℤ) := by
  apply signed_cast_injective p large
  · exact Int.isUnit_eq_one_or (Equiv.Perm.sign _).isUnit
  · apply legendreSym.eq_one_or_neg_one
    simpa using nonzero
  · rw [multiplication_sign_euler p large u nonzero, legendreSym.eq_pow]
    simp

end Cryptopals.FiniteFieldScalingSign
