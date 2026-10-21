import SEAEtaTargetRowSpecialization
import SEAEtaNewtonIntegralSpecialization

import Mathlib.Tactic

set_option autoImplicit false

/-! The source's Newton arrays use pole weights. The carry in a product
is the difference between the weight of the result and the two factor
weights. This file proves reduction compatibility for that actual
weighted recurrence, cell by cell, rather than only for scalar Newton
coefficients. Exactness of integer divisions remains an explicit premise. -/
namespace Cryptopals.SEAEtaWeightedNewtonSpecialization

noncomputable def weightedTerm {R : Type*} [CommRing R]
    (sums coeff : ℕ → ℕ → R) (weight : ℕ → ℕ)
    (i j n : ℕ) : R :=
  let shift := weight i - weight j - weight (i - j)
  if shift ≤ n then
    ∑ k ∈ Finset.range (n - shift + 1),
      coeff j k * sums (i - j) (n - shift - k)
  else 0

noncomputable def recover {F : Type*} [Field F]
    (sums : ℕ → ℕ → F) (weight : ℕ → ℕ) : ℕ → ℕ → F
  | 0, n => if n = 0 then 1 else 0
  | i + 1, n =>
      -(∑ j : Fin (i + 1),
        let shift := weight (i + 1) - weight j - weight (i + 1 - j)
        if shift ≤ n then
          ∑ k ∈ Finset.range (n - shift + 1),
            recover sums weight j k * sums (i + 1 - j) (n - shift - k)
        else 0) /
          (i + 1 : ℕ)
termination_by i => i
decreasing_by exact j.isLt

theorem weighted_term_cast (p i j n : ℕ) (weight : ℕ → ℕ)
    (sums coeff : ℕ → ℕ → ℤ)
    (sumsField coeffField : ℕ → ℕ → ZMod p)
    (hsums : ∀ a b, (sums a b : ZMod p) = sumsField a b)
    (hcoeff : ∀ b, (coeff j b : ZMod p) = coeffField j b) :
    ((weightedTerm sums coeff weight i j n : ℤ) : ZMod p) =
      weightedTerm sumsField coeffField weight i j n := by
  unfold weightedTerm
  by_cases h : weight i - weight j - weight (i - j) ≤ n
  · simp only [h, ite_true, Int.cast_sum, Int.cast_mul]
    apply Finset.sum_congr rfl
    intro k _
    rw [hcoeff, hsums]
  · simp [h]

theorem recover_of_integer_weighted_recurrence
    (p N : ℕ) [Fact (Nat.Prime p)] (small : N < p)
    (weight : ℕ → ℕ) (sums coeff : ℕ → ℕ → ℤ)
    (base : ∀ n, coeff 0 n = if n = 0 then 1 else 0)
    (recurrence : ∀ i n, 0 < i → i ≤ N →
      (i : ℤ) * coeff i n =
        -(∑ j : Fin i, weightedTerm sums coeff weight i j n)) :
    ∀ i ≤ N, ∀ n,
      (coeff i n : ZMod p) =
        recover (fun a b => (sums a b : ZMod p)) weight i n := by
  intro i
  induction i using Nat.strong_induction_on with
  | h i ih =>
      intro bound n
      cases i with
      | zero => simp [recover, base]
      | succ m =>
          have hrec := congrArg (fun z : ℤ => (z : ZMod p))
            (recurrence (m + 1) n (by omega) bound)
          simp only [Int.cast_mul, Int.cast_neg, Int.cast_natCast,
            Int.cast_sum] at hrec
          have hsum :
              (∑ j : Fin (m + 1),
                ((weightedTerm sums coeff weight (m + 1) j n : ℤ) : ZMod p)) =
              ∑ j : Fin (m + 1),
                weightedTerm
                  (fun a b => (sums a b : ZMod p))
                  (recover (fun a b => (sums a b : ZMod p)) weight)
                  weight (m + 1) j n := by
            apply Finset.sum_congr rfl
            intro j _
            exact weighted_term_cast p (m + 1) j n weight sums coeff
              (fun a b => (sums a b : ZMod p))
              (recover (fun a b => (sums a b : ZMod p)) weight)
              (by intro a b; rfl)
              (by intro k; exact ih j j.isLt (by omega) k)
          have hn : ((m + 1 : ℕ) : ZMod p) ≠ 0 :=
            SEAEtaNewton.prime_field_denominators p N small
              (m + 1) (by omega) bound
          rw [recover]
          have eqmul : (coeff (m + 1) n : ZMod p) *
              ((m + 1 : ℕ) : ZMod p) =
              -(∑ j : Fin (m + 1),
                weightedTerm
                  (fun a b => (sums a b : ZMod p))
                  (recover (fun a b => (sums a b : ZMod p)) weight)
                  weight (m + 1) j n) := by
            rw [mul_comm, ← hsum]
            exact hrec
          simpa only [weightedTerm, Nat.cast_add, Nat.cast_one] using
            ((eq_div_iff hn).mpr eqmul)

/-- The integer route checks the remainder before accepting a Newton
division. A successful checked division is an exact equation in `ℤ`. -/
def checkedDivide (numerator : ℤ) (divisor : ℕ) : Option ℤ :=
  if 0 < divisor ∧ numerator % (divisor : ℤ) = 0 then
    some (numerator / (divisor : ℤ))
  else none

theorem checked_divide_exact (numerator : ℤ) (divisor : ℕ)
    (quotient : ℤ) (accepted : checkedDivide numerator divisor = some quotient) :
    (divisor : ℤ) * quotient = numerator := by
  unfold checkedDivide at accepted
  split at accepted
  · rename_i h
    have hq : quotient = numerator / (divisor : ℤ) := by
      simpa only [Option.some.injEq] using accepted.symm
    rw [hq]
    have hdivision := Int.mul_ediv_add_emod numerator (divisor : ℤ)
    rw [h.2, add_zero] at hdivision
    exact hdivision
  · simp at accepted

noncomputable def checkedNewtonCell (sums coeff : ℕ → ℕ → ℤ)
    (weight : ℕ → ℕ) (i n : ℕ) : Option ℤ :=
  checkedDivide
    (-(∑ j : Fin i, weightedTerm sums coeff weight i j n)) i

theorem checked_newton_cell_recurrence
    (sums coeff : ℕ → ℕ → ℤ) (weight : ℕ → ℕ)
    (i n : ℕ) (accepted :
      checkedNewtonCell sums coeff weight i n = some (coeff i n)) :
    (i : ℤ) * coeff i n =
      -(∑ j : Fin i, weightedTerm sums coeff weight i j n) :=
  checked_divide_exact _ i _ accepted

theorem recover_of_checked_integer_cells
    (p N : ℕ) [Fact (Nat.Prime p)] (small : N < p)
    (weight : ℕ → ℕ) (sums coeff : ℕ → ℕ → ℤ)
    (base : ∀ n, coeff 0 n = if n = 0 then 1 else 0)
    (accepted : ∀ i n, 0 < i → i ≤ N →
      checkedNewtonCell sums coeff weight i n = some (coeff i n)) :
    ∀ i ≤ N, ∀ n,
      (coeff i n : ZMod p) =
        recover (fun a b => (sums a b : ZMod p)) weight i n := by
  apply recover_of_integer_weighted_recurrence p N small weight sums coeff base
  intro i n positive bound
  exact checked_newton_cell_recurrence sums coeff weight i n
    (accepted i n positive bound)

/-- Compose the checked integer Newton rows with the actual integral eta
target cells. The finite-field recurrence consumes the directly generated
eta cells, not an assumed independent list of power sums. -/
theorem eta_recover_of_checked_integer_cells
    (p N ell s v precision : ℕ) [Fact (Nat.Prime p)] (small : N < p)
    (coeff : ℕ → ℕ → ℤ)
    (base : ∀ n, coeff 0 n = if n = 0 then 1 else 0)
    (accepted : ∀ i n, 0 < i → i ≤ N →
      checkedNewtonCell
        (fun a b => SEAEtaTargetRowSpecialization.targetCell
          (R := ℤ) ell s v a precision b)
        coeff (fun a => a * v / ell) i n = some (coeff i n)) :
    ∀ i ≤ N, ∀ n,
      (coeff i n : ZMod p) =
        recover
          (fun a b => SEAEtaTargetRowSpecialization.targetCell
            (R := ZMod p) ell s v a precision b)
          (fun a => a * v / ell) i n := by
  have h := recover_of_checked_integer_cells p N small
    (fun a => a * v / ell)
    (fun a b => SEAEtaTargetRowSpecialization.targetCell
      (R := ℤ) ell s v a precision b)
    coeff base accepted
  intro i bound n
  rw [h i bound n]
  congr 1
  funext a b
  exact SEAEtaTargetRowSpecialization.target_cell_cast
    p ell s v a precision b

theorem eta_extracted_row_of_checked_integer_cells
    (p N ell s v precision i steps n : ℕ)
    [Fact (Nat.Prime p)] (small : N < p)
    (coeff : ℕ → ℕ → ℤ)
    (base : ∀ k, coeff 0 k = if k = 0 then 1 else 0)
    (accepted : ∀ a k, 0 < a → a ≤ N →
      checkedNewtonCell
        (fun b c => SEAEtaTargetRowSpecialization.targetCell
          (R := ℤ) ell s v b precision c)
        coeff (fun b => b * v / ell) a k = some (coeff a k))
    (stage : i ≤ N) :
    ((SEAEtaJExtraction.extractedPrefix
      (SEAEtaJUnit.jUnitCoefficient (R := ℤ)) (coeff i)
      (i * v / ell) steps n : ℤ) : ZMod p) =
      SEAEtaJExtraction.extractedPrefix
        (SEAEtaJUnit.jUnitCoefficient (R := ZMod p))
        (recover
          (fun a b => SEAEtaTargetRowSpecialization.targetCell
            (R := ZMod p) ell s v a precision b)
          (fun a => a * v / ell) i)
        (i * v / ell) steps n := by
  rw [SEAEtaUnitSpecialization.extracted_eta_row_cast]
  congr 1
  funext k
  exact eta_recover_of_checked_integer_cells
    p N ell s v precision small coeff base accepted i stage k

end Cryptopals.SEAEtaWeightedNewtonSpecialization
