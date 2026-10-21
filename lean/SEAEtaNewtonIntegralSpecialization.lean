import SEAEtaNewton

import Mathlib.Tactic

set_option autoImplicit false

/-! Exact integer Newton divisions commute with reduction to a prime
field when the characteristic exceeds the requested degree. This is the
arithmetic bridge between the host's integer and finite-field eta rows;
it does not assert that the integer rows satisfy the recurrence. -/
namespace Cryptopals.SEAEtaNewtonIntegralSpecialization

open Polynomial

noncomputable def integerAssemble (coeff : ℕ → ℤ) (degree : ℕ) : ℤ[X] :=
  ∑ j ∈ Finset.range (degree + 1), monomial j (coeff (degree - j))

theorem prime_field_recover_of_integer_recurrence
    (p N : ℕ) [Fact (Nat.Prime p)] (small : N < p)
    (sums coeff : ℕ → ℤ)
    (base : coeff 0 = 1)
    (recurrence : ∀ n, 0 < n → n ≤ N →
      (n : ℤ) * coeff n =
        -(∑ j : Fin n, coeff j * sums (n - j))) :
    ∀ n ≤ N, (coeff n : ZMod p) =
      SEAEtaNewton.recover (fun k => (sums k : ZMod p)) n := by
  intro n
  induction n using Nat.strong_induction_on with
  | h n ih =>
      intro bound
      cases n with
      | zero => simp [SEAEtaNewton.recover, base]
      | succ m =>
          have hrec := congrArg (fun z : ℤ => (z : ZMod p))
            (recurrence (m + 1) (by omega) bound)
          simp only [Int.cast_mul, Int.cast_neg, Int.cast_natCast,
            Int.cast_sum] at hrec
          have hsum :
              (∑ j : Fin (m + 1),
                (coeff j : ZMod p) * (sums (m + 1 - j) : ZMod p)) =
              ∑ j : Fin (m + 1),
                SEAEtaNewton.recover
                  (fun k => (sums k : ZMod p)) j *
                (sums (m + 1 - j) : ZMod p) := by
            apply Finset.sum_congr rfl
            intro j _
            rw [ih j j.isLt (by omega)]
          have hn : ((m + 1 : ℕ) : ZMod p) ≠ 0 :=
            SEAEtaNewton.prime_field_denominators p N small
              (m + 1) (by omega) bound
          rw [SEAEtaNewton.recover]
          have eqmul : (coeff (m + 1) : ZMod p) *
              ((m + 1 : ℕ) : ZMod p) =
              -(∑ j : Fin (m + 1),
                SEAEtaNewton.recover
                  (fun k => (sums k : ZMod p)) j *
                (sums (m + 1 - j) : ZMod p)) := by
            rw [mul_comm, ← hsum]
            exact hrec
          simpa only [Nat.cast_add, Nat.cast_one] using
            ((eq_div_iff hn).mpr eqmul)

theorem integer_assemble_reduces_to_prime_field
    (p N : ℕ) [Fact (Nat.Prime p)] (small : N < p)
    (sums coeff : ℕ → ℤ)
    (base : coeff 0 = 1)
    (recurrence : ∀ n, 0 < n → n ≤ N →
      (n : ℤ) * coeff n =
        -(∑ j : Fin n, coeff j * sums (n - j))) :
    (integerAssemble coeff N).map (Int.castRingHom (ZMod p)) =
      SEAEtaNewton.assemble (fun k => (sums k : ZMod p)) N := by
  unfold integerAssemble SEAEtaNewton.assemble
  simp only [Polynomial.map_sum, Polynomial.map_monomial]
  apply Finset.sum_congr rfl
  intro j _
  congr 1
  exact prime_field_recover_of_integer_recurrence p N small sums coeff
    base recurrence (N - j) (Nat.sub_le _ _)

end Cryptopals.SEAEtaNewtonIntegralSpecialization
