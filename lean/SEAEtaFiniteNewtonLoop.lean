import SEAEtaFiniteHostLoop
import SEAEtaWeightedNewtonSpecialization

import Mathlib.Tactic

set_option autoImplicit false

/-! Reindex the literal source Newton loop (`j = 1..i`, with finite
low-first convolutions and a pole-weight shift) to the weighted recurrence
used by the integer-to-field proof. -/
namespace Cryptopals.SEAEtaFiniteNewtonLoop

open SEAEtaPhase
open SEAEtaWeightedNewtonSpecialization

theorem host_newton_total_eq_weighted {R : Type*} [CommRing R]
    (ell v i precision n : ℕ) (sums coeff : ℕ → ℕ → R)
    (inside : n < precision) :
    hostNewtonTotal ell v i precision n sums coeff =
      ∑ j : Fin i,
        weightedTerm sums coeff (fun a => a * v / ell) i j n := by
  unfold hostNewtonTotal
  rw [Fin.sum_univ_eq_sum_range
    (fun j : ℕ => weightedTerm sums coeff (fun a => a * v / ell) i j n) i]
  rw [← Finset.sum_range_reflect
    (fun j => weightedTerm sums coeff (fun a => a * v / ell) i j n) i]
  apply Finset.sum_congr rfl
  intro j hj
  have jbound : j < i := Finset.mem_range.mp hj
  have index : i - 1 - j = i - (j + 1) := by omega
  have remaining : i - (i - (j + 1)) = j + 1 := by omega
  have shift :
      i * v / ell - (j + 1) * v / ell - (i - (j + 1)) * v / ell =
      i * v / ell - (i - (j + 1)) * v / ell - (j + 1) * v / ell := by
    omega
  simp only [index, weightedTerm, remaining, shift]
  let carry := i * v / ell - (i - (j + 1)) * v / ell -
    (j + 1) * v / ell
  split_ifs with guard
  · have carryInside : carry ≤ n := by dsimp [carry]; omega
    have retained : n - carry < precision - carry := by omega
    rw [convolution_finite_prefix _ _ (precision - carry)
      (n - carry) retained]
    exact convolution_coefficient_comm _ _ _
  · rfl

theorem weighted_term_cast_bounded
    (p i j n precision : ℕ) (weight : ℕ → ℕ)
    (sums coeff : ℕ → ℕ → ℤ)
    (fieldCoeff : ℕ → ℕ → ZMod p)
    (inside : n < precision)
    (earlier : ∀ k < precision,
      (coeff j k : ZMod p) = fieldCoeff j k) :
    ((weightedTerm sums coeff weight i j n : ℤ) : ZMod p) =
      weightedTerm
        (fun a b => (sums a b : ZMod p)) fieldCoeff weight i j n := by
  unfold weightedTerm
  by_cases guard : weight i - weight j - weight (i - j) ≤ n
  · simp only [guard, ite_true, Int.cast_sum, Int.cast_mul]
    apply Finset.sum_congr rfl
    intro k membership
    have kInside : k < precision := by
      have bound := Finset.mem_range.mp membership
      omega
    rw [earlier k kInside]
  · simp [guard]

/-- A successful finite integer Newton loop agrees with direct field
recovery at exactly the retained cells. No value outside the allocated
precision is assumed or read. -/
theorem recover_of_checked_finite_host_cells
    (p N ell v precision : ℕ) [Fact (Nat.Prime p)] (small : N < p)
    (sums coeff : ℕ → ℕ → ℤ)
    (base : ∀ n < precision,
      coeff 0 n = if n = 0 then 1 else 0)
    (accepted : ∀ i n, 0 < i → i ≤ N → n < precision →
      checkedDivide
        (-(hostNewtonTotal ell v i precision n sums coeff)) i =
          some (coeff i n)) :
    ∀ i ≤ N, ∀ n < precision,
      (coeff i n : ZMod p) =
        recover (fun a b => (sums a b : ZMod p))
          (fun a => a * v / ell) i n := by
  intro i
  induction i using Nat.strong_induction_on with
  | h i ih =>
      intro stage n inside
      cases i with
      | zero => simp [recover, base n inside]
      | succ m =>
          have hrecInt := checked_divide_exact _ (m + 1) _
            (accepted (m + 1) n (by omega) stage inside)
          rw [host_newton_total_eq_weighted ell v (m + 1) precision n
            sums coeff inside] at hrecInt
          have hrec := congrArg (fun z : ℤ => (z : ZMod p)) hrecInt
          simp only [Int.cast_mul, Int.cast_neg, Int.cast_natCast,
            Int.cast_sum] at hrec
          have hsum :
              (∑ j : Fin (m + 1),
                ((weightedTerm sums coeff (fun a => a * v / ell)
                    (m + 1) j n : ℤ) : ZMod p)) =
              ∑ j : Fin (m + 1),
                weightedTerm
                  (fun a b => (sums a b : ZMod p))
                  (recover (fun a b => (sums a b : ZMod p))
                    (fun a => a * v / ell))
                  (fun a => a * v / ell) (m + 1) j n := by
            apply Finset.sum_congr rfl
            intro j _
            exact weighted_term_cast_bounded p (m + 1) j n precision
              (fun a => a * v / ell) sums coeff
              (recover (fun a b => (sums a b : ZMod p))
                (fun a => a * v / ell)) inside
              (by intro k kInside; exact ih j j.isLt (by omega) k kInside)
          have hn : ((m + 1 : ℕ) : ZMod p) ≠ 0 :=
            SEAEtaNewton.prime_field_denominators p N small
              (m + 1) (by omega) stage
          rw [recover]
          have eqmul : (coeff (m + 1) n : ZMod p) *
              ((m + 1 : ℕ) : ZMod p) =
              -(∑ j : Fin (m + 1),
                weightedTerm
                  (fun a b => (sums a b : ZMod p))
                  (recover (fun a b => (sums a b : ZMod p))
                    (fun a => a * v / ell))
                  (fun a => a * v / ell) (m + 1) j n) := by
            rw [mul_comm, ← hsum]
            exact hrec
          simpa only [weightedTerm, Nat.cast_add, Nat.cast_one] using
            ((eq_div_iff hn).mpr eqmul)

theorem recover_depends_only_on_retained_sums {F : Type*} [Field F]
    (left right : ℕ → ℕ → F) (weight : ℕ → ℕ) (precision : ℕ)
    (same : ∀ a b, b < precision → left a b = right a b) :
    ∀ i n, n < precision →
      recover left weight i n = recover right weight i n := by
  intro i
  induction i using Nat.strong_induction_on with
  | h i ih =>
      intro n inside
      cases i with
      | zero => simp [recover]
      | succ m =>
          rw [recover, recover]
          apply congrArg (fun z : F => -z / ((m + 1 : ℕ) : F))
          apply Finset.sum_congr rfl
          intro j _
          let shift := weight (m + 1) - weight j -
            weight (m + 1 - j)
          dsimp only
          split_ifs with guard
          · have shiftInside : shift ≤ n := by dsimp [shift]; omega
            apply Finset.sum_congr rfl
            intro k membership
            have kInside : k < precision := by
              have bound := Finset.mem_range.mp membership
              omega
            have sumInside : n - shift - k < precision := by omega
            rw [ih j j.isLt k kInside,
              same (m + 1 - j) (n - shift - k) sumInside]
          · rfl

/-- The retained integer finite-array cells agree with the independent
finite-field finite-array route, provided every checked integer division
accepted. Both routes use the source's actual ordinary and exceptional
eta power arrays. -/
theorem eta_finite_host_recover
    (p N ell s v precision : ℕ) [Fact (Nat.Prime p)]
    (small : N < p) (positive : 0 < ell)
    (coeff : ℕ → ℕ → ℤ)
    (base : ∀ n < precision,
      coeff 0 n = if n = 0 then 1 else 0)
    (accepted : ∀ i n, 0 < i → i ≤ N → n < precision →
      checkedDivide
        (-(hostNewtonTotal ell v i precision n
          (fun a b => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := ℤ) ell s v a precision b) coeff)) i =
          some (coeff i n)) :
    ∀ i ≤ N, ∀ n < precision,
      (coeff i n : ZMod p) =
        recover
          (fun a b => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := ZMod p) ell s v a precision b)
          (fun a => a * v / ell) i n := by
  have h := recover_of_checked_finite_host_cells p N ell v precision
    small
    (fun a b => SEAEtaFiniteHostLoop.finiteTargetCell
      (R := ℤ) ell s v a precision b)
    coeff base accepted
  have hprefix := recover_depends_only_on_retained_sums
    (fun a b => ((SEAEtaFiniteHostLoop.finiteTargetCell
      (R := ℤ) ell s v a precision b : ℤ) : ZMod p))
    (fun a b => SEAEtaFiniteHostLoop.finiteTargetCell
      (R := ZMod p) ell s v a precision b)
    (fun a => a * v / ell) precision
    (by intro a b bInside
        exact SEAEtaFiniteHostLoop.finite_target_cell_cast
          p ell s v a precision b positive bInside)
  intro i stage n inside
  rw [h i stage n inside]
  exact hprefix i n inside

theorem extracted_prefix_eq_of_target_prefix {R : Type*} [CommRing R]
    (unit left right : ℕ → R) (weight steps : ℕ)
    (same : ∀ n < steps, left n = right n) :
    SEAEtaJExtraction.extractedPrefix unit left weight steps =
      SEAEtaJExtraction.extractedPrefix unit right weight steps := by
  induction steps with
  | zero => rfl
  | succ steps ih =>
      have prior := ih (fun n before => same n (by omega))
      simp only [SEAEtaJExtraction.extractedPrefix, prior,
        same steps (by omega)]

theorem eta_finite_host_extracted_row
    (p N ell s v precision i steps n : ℕ)
    [Fact (Nat.Prime p)] (small : N < p) (positive : 0 < ell)
    (coeff : ℕ → ℕ → ℤ)
    (base : ∀ k < precision,
      coeff 0 k = if k = 0 then 1 else 0)
    (accepted : ∀ a k, 0 < a → a ≤ N → k < precision →
      checkedDivide
        (-(hostNewtonTotal ell v a precision k
          (fun b c => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := ℤ) ell s v b precision c) coeff)) a =
          some (coeff a k))
    (stage : i ≤ N) (fits : steps ≤ precision) :
    ((SEAEtaJExtraction.extractedPrefix
      (SEAEtaJUnit.jUnitCoefficient (R := ℤ)) (coeff i)
      (i * v / ell) steps n : ℤ) : ZMod p) =
      SEAEtaJExtraction.extractedPrefix
        (SEAEtaJUnit.jUnitCoefficient (R := ZMod p))
        (recover
          (fun a b => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := ZMod p) ell s v a precision b)
          (fun a => a * v / ell) i)
        (i * v / ell) steps n := by
  rw [SEAEtaUnitSpecialization.extracted_eta_row_cast]
  have same (k : ℕ) (inside : k < steps) :
      (coeff i k : ZMod p) =
        recover
          (fun a b => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := ZMod p) ell s v a precision b)
          (fun a => a * v / ell) i k :=
    eta_finite_host_recover p N ell s v precision small positive coeff
      base accepted i stage k (lt_of_lt_of_le inside fits)
  exact congrFun (extracted_prefix_eq_of_target_prefix
    (SEAEtaJUnit.jUnitCoefficient (R := ZMod p))
    (fun k => (coeff i k : ZMod p))
    (recover
      (fun a b => SEAEtaFiniteHostLoop.finiteTargetCell
        (R := ZMod p) ell s v a precision b)
      (fun a => a * v / ell) i)
    (i * v / ell) steps same) n

theorem host_prime_guard_implies_newton_bound
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (guard : max 7 ell < p) : ell + 1 < p := by
  have hlt : ell < p := by omega
  by_contra h
  have heq : p = ell + 1 := by omega
  by_cases htwo : ell = 2
  · omega
  have ellOdd : Odd ell := (Fact.out : Nat.Prime ell).odd_of_ne_two htwo
  have pOdd : Odd p := (Fact.out : Nat.Prime p).odd_of_ne_two (by omega)
  obtain ⟨k, hk⟩ := ellOdd
  obtain ⟨m, hm⟩ := pOdd
  omega

/-- The generator's actual `v+2+verificationTerms` allocation contains
every extracted row through Newton stage `ell+1`. -/
theorem source_eta_relation_row_of_finite_host
    (p ell verificationTerms i n : ℕ)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (guard : max 7 ell < p)
    (coeff : ℕ → ℕ → ℤ)
    (base : ∀ k < SEAEtaParameters.sourceV ell + 2 + verificationTerms,
      coeff 0 k = if k = 0 then 1 else 0)
    (accepted : ∀ a k, 0 < a → a ≤ ell + 1 →
      k < SEAEtaParameters.sourceV ell + 2 + verificationTerms →
      checkedDivide
        (-(hostNewtonTotal ell (SEAEtaParameters.sourceV ell) a
          (SEAEtaParameters.sourceV ell + 2 + verificationTerms) k
          (fun b c => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := ℤ) ell (SEAEtaParameters.sourceS ell)
            (SEAEtaParameters.sourceV ell) b
            (SEAEtaParameters.sourceV ell + 2 + verificationTerms) c)
          coeff)) a = some (coeff a k))
    (stage : i ≤ ell + 1) :
    ((SEAEtaJExtraction.extractedPrefix
      (SEAEtaJUnit.jUnitCoefficient (R := ℤ)) (coeff i)
      (i * SEAEtaParameters.sourceV ell / ell)
      (i * SEAEtaParameters.sourceV ell / ell + 1) n : ℤ) : ZMod p) =
      SEAEtaJExtraction.extractedPrefix
        (SEAEtaJUnit.jUnitCoefficient (R := ZMod p))
        (recover
          (fun a b => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := ZMod p) ell (SEAEtaParameters.sourceS ell)
            (SEAEtaParameters.sourceV ell) a
            (SEAEtaParameters.sourceV ell + 2 + verificationTerms) b)
          (fun a => a * SEAEtaParameters.sourceV ell / ell) i)
        (i * SEAEtaParameters.sourceV ell / ell)
        (i * SEAEtaParameters.sourceV ell / ell + 1) n := by
  have small : ell + 1 < p :=
    host_prime_guard_implies_newton_bound p ell guard
  have positive : 0 < ell := (Fact.out : Nat.Prime ell).pos
  have fits : i * SEAEtaParameters.sourceV ell / ell + 1 ≤
      SEAEtaParameters.sourceV ell + 2 + verificationTerms :=
    Nat.succ_le_iff.mpr
      (SEAEtaJTriangular.source_precision_covers_weight ell i
        verificationTerms positive stage)
  exact eta_finite_host_extracted_row p (ell + 1) ell
    (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell)
    (SEAEtaParameters.sourceV ell + 2 + verificationTerms)
    i (i * SEAEtaParameters.sourceV ell / ell + 1) n
    small positive coeff base accepted stage fits

end Cryptopals.SEAEtaFiniteNewtonLoop
