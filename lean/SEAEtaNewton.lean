import Mathlib.RingTheory.MvPolynomial.Symmetric.NewtonIdentities
import Mathlib.RingTheory.Polynomial.Vieta
import Mathlib.Algebra.BigOperators.NatAntidiagonal
import Mathlib.Tactic

/-! The norm/power-sum/Newton step of the eta-relation generator.
The signs are those of prod (X-root), including repeated roots. The
recovery program takes only power sums and checks the denominator domain;
its correctness is not supplied as an input coefficient list.
The eta conjugates, modularity, pole bound and truncation remain distinct.
-/
namespace Cryptopals.SEAEtaNewton

open Finset Polynomial

noncomputable def powerSum {ι R : Type*} [Fintype ι] [CommRing R]
    (roots : ι → R) (n : Nat) : R := ∑ i, roots i ^ n

noncomputable def normCoeff {ι R : Type*} [Fintype ι] [CommRing R]
    (roots : ι → R) (n : Nat) : R :=
  (-1)^n * MvPolynomial.aeval roots (MvPolynomial.esymm ι R n)

theorem evaluated_power_sum {ι R : Type*} [Fintype ι] [CommRing R]
    (roots : ι → R) (n : Nat) :
    MvPolynomial.aeval roots (MvPolynomial.psum ι R n) = powerSum roots n := by
  simp [MvPolynomial.psum, powerSum]

theorem norm_coefficient_of_product {ι R : Type*} [Fintype ι] [CommRing R]
    (roots : ι → R) (n : Nat) (bound : n ≤ Fintype.card ι) :
    (∏ i, (X-C (roots i) : R[X])).coeff (Fintype.card ι-n) = normCoeff roots n := by
  classical
  have h := Multiset.prod_X_sub_C_coeff (Finset.univ.val.map roots)
    (k := Fintype.card ι-n) (by simp)
  rw [Multiset.map_map, Finset.prod_map_val] at h
  have card : (Finset.univ : Finset ι).val.card = Fintype.card ι := rfl
  simpa only [normCoeff, MvPolynomial.aeval_esymm_eq_multiset_esymm,
    Multiset.card_map, card, Nat.sub_sub_self bound,
    Function.comp_apply] using h

theorem newton_recurrence {ι R : Type*} [Fintype ι] [CommRing R]
    (roots : ι → R) (n : Nat) :
    (n : R) * normCoeff roots n =
      -(∑ j ∈ Finset.range n, normCoeff roots j * powerSum roots (n-j)) := by
  classical
  have original := congrArg (MvPolynomial.aeval roots)
    (MvPolynomial.mul_esymm_eq_sum ι R n)
  simp only [map_mul, map_natCast, map_pow, map_neg, map_one, map_sum] at original
  have sign : (-1 : R)^n * (-1 : R)^(n+1) = -1 := by
    rw [← pow_add, show n+(n+1) = 2*n+1 by omega, pow_succ, pow_mul]
    norm_num
  have evaluated : (n : R)*normCoeff roots n =
      -(∑ a ∈ (Finset.antidiagonal n).filter (fun a => a.1 < n),
        normCoeff roots a.1 * powerSum roots a.2) := by
    calc
      (n : R)*normCoeff roots n = (-1 : R)^n *
          ((n : R)*MvPolynomial.aeval roots (MvPolynomial.esymm ι R n)) := by
            unfold normCoeff; ring
      _ = _ := by
        rw [original, ← mul_assoc, sign, neg_one_mul]
        simp only [normCoeff, evaluated_power_sum]
  rw [evaluated, Finset.sum_filter, Finset.Nat.sum_antidiagonal_eq_sum_range_succ_mk,
    Finset.sum_range_succ]
  simp only [lt_self_iff_false, ↓reduceIte, add_zero]
  congr 1
  apply Finset.sum_congr rfl
  intro j member
  simp [Finset.mem_range.mp member]

noncomputable def recover {F : Type*} [Field F] (sums : Nat → F) (n : Nat) : F :=
  match n with
  | 0 => 1
  | m+1 => -(∑ j : Fin (m+1), recover sums j * sums (m+1-j)) / (m+1 : Nat)
termination_by n
decreasing_by exact j.isLt

theorem recover_correct {ι F : Type*} [Fintype ι] [Field F]
    (roots : ι → F) (N : Nat)
    (denominators : ∀ k : Nat, 0 < k → k ≤ N → (k : F) ≠ 0) :
    ∀ n : Nat, n ≤ N → recover (powerSum roots) n = normCoeff roots n := by
  intro n
  induction n using Nat.strong_induction_on with
  | h n ih =>
    intro bound
    cases n with
    | zero => simp [recover, normCoeff, MvPolynomial.esymm_zero]
    | succ m =>
      rw [recover]
      have sums : (∑ j : Fin (m+1), recover (powerSum roots) j * powerSum roots (m+1-j)) =
          ∑ j : Fin (m+1), normCoeff roots j * powerSum roots (m+1-j) := by
        apply Finset.sum_congr rfl
        intro j _
        rw [ih j j.isLt (le_trans j.isLt.le bound)]
      rw [sums]
      symm
      apply (eq_div_iff (denominators (m+1) (by omega) bound)).mpr
      rw [mul_comm, newton_recurrence]
      congr 1
      exact (Fin.sum_univ_eq_sum_range
        (fun j => normCoeff roots j * powerSum roots (m+1-j)) (m+1)).symm

theorem recovered_product_coefficient {ι F : Type*} [Fintype ι] [Field F]
    (roots : ι → F) (N : Nat)
    (denominators : ∀ k : Nat, 0 < k → k ≤ N → (k : F) ≠ 0)
    (n : Nat) (requested : n ≤ N) (degree : n ≤ Fintype.card ι) :
    recover (powerSum roots) n =
      (∏ i, (X-C (roots i) : F[X])).coeff (Fintype.card ι-n) := by
  rw [recover_correct roots N denominators n requested,
    norm_coefficient_of_product roots n degree]

noncomputable def assemble {F : Type*} [Field F] (sums : Nat → F) (degree : Nat) : F[X] :=
  ∑ j ∈ Finset.range (degree+1), Polynomial.monomial j (recover sums (degree-j))

theorem assembled_norm {ι F : Type*} [Fintype ι] [Field F]
    (roots : ι → F)
    (denominators : ∀ k : Nat, 0 < k → k ≤ Fintype.card ι → (k : F) ≠ 0) :
    assemble (powerSum roots) (Fintype.card ι) = ∏ i, (X-C (roots i) : F[X]) := by
  classical
  ext j
  by_cases small : j ≤ Fintype.card ι
  · have coefficient := recovered_product_coefficient roots (Fintype.card ι)
      denominators (Fintype.card ι-j) (Nat.sub_le _ _) (Nat.sub_le _ _)
    rw [Nat.sub_sub_self small] at coefficient
    simpa [assemble, Polynomial.finsetSum_coeff, Polynomial.coeff_monomial,
      show j < Fintype.card ι+1 by omega] using coefficient
  · have degree : (∏ i, (X-C (roots i) : F[X])).natDegree = Fintype.card ι := by simp
    have right : (∏ i, (X-C (roots i) : F[X])).coeff j = 0 :=
      Polynomial.coeff_eq_zero_of_natDegree_lt (by rw [degree]; omega)
    rw [right]
    simp [assemble, Polynomial.finsetSum_coeff, Polynomial.coeff_monomial,
      show ¬ j < Fintype.card ι+1 by omega]

theorem prime_field_denominators (p N : Nat) [Fact (Nat.Prime p)] (small : N < p) :
    ∀ k : Nat, 0 < k → k ≤ N → (k : ZMod p) ≠ 0 := by
  intro k positive bound zero
  have divides := (ZMod.natCast_eq_zero_iff k p).mp zero
  have := Nat.le_of_dvd positive divides
  omega

theorem assembled_prime_field_norm (p : Nat) [Fact (Nat.Prime p)]
    {ι : Type*} [Fintype ι] (roots : ι → ZMod p) (small : Fintype.card ι < p) :
    assemble (powerSum roots) (Fintype.card ι) = ∏ i, (X-C (roots i) : (ZMod p)[X]) := by
  exact assembled_norm roots (prime_field_denominators p _ small)

noncomputable def extend {F : Type*} [Field F] (sums : Nat → F) (coefficients : List F) : List F :=
  coefficients ++ [-(∑ j : Fin coefficients.length,
    coefficients.get j * sums (coefficients.length-j)) / (coefficients.length : Nat)]

noncomputable def collectCoefficients {F : Type*} [Field F] (sums : Nat → F) : Nat → List F
  | 0 => [1]
  | n+1 => extend sums (collectCoefficients sums n)

theorem prefix_length {F : Type*} [Field F] (sums : Nat → F) (n : Nat) :
    (collectCoefficients sums n).length = n+1 := by
  induction n with
  | zero => rfl
  | succ n ih => simp [collectCoefficients, extend, ih]

theorem prefix_matches_recovery {F : Type*} [Field F] (sums : Nat → F) (n : Nat) :
    collectCoefficients sums n = List.ofFn (fun j : Fin (n+1) => recover sums j) := by
  induction n with
  | zero => simp [collectCoefficients, List.ofFn_succ, recover]
  | succ n ih =>
    rw [collectCoefficients, ih, extend]
    conv_rhs => rw [List.ofFn_succ']
    simp only [List.length_ofFn, List.get_ofFn, Fin.val_castSucc, Fin.val_last, Fin.val_cast,
      List.concat_eq_append]
    congr 2
    rw [recover]
    rw [Fin.sum_univ_eq_sum_range
      (fun j : Nat => recover sums j * sums (n+1-j))
      (List.ofFn (fun j : Fin (n+1) => recover sums j)).length]
    rw [Fin.sum_univ_eq_sum_range
      (fun j : Nat => recover sums j * sums (n+1-j)) (n+1), List.length_ofFn]

theorem prefix_recovers_norm_coefficients {ι F : Type*} [Fintype ι] [Field F]
    (roots : ι → F) (N : Nat)
    (denominators : ∀ k : Nat, 0 < k → k ≤ N → (k : F) ≠ 0) :
    collectCoefficients (powerSum roots) N = List.ofFn (fun j : Fin (N+1) => normCoeff roots j) := by
  rw [prefix_matches_recovery]
  apply congrArg List.ofFn
  funext j
  exact recover_correct roots N denominators j (by omega)

theorem prefix_multiplication_count (N : Nat) :
    (∑ i ∈ Finset.range N, (i+1)) = N*(N+1)/2 := by
  have double : (∑ i ∈ Finset.range N, (i+1))*2 = N*(N+1) := by
    induction N with
    | zero => simp
    | succ N ih => rw [Finset.sum_range_succ, add_mul, ih]; ring
  omega

end Cryptopals.SEAEtaNewton
