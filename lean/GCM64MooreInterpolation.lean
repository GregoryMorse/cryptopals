import GCM65MooreInjective
import Mathlib.LinearAlgebra.FiniteDimensional.Basic
import Mathlib.Data.Nat.Bitwise

set_option autoImplicit false

/-! Variable-size Moore interpolation. The 17 editable GCM words can
independently prescribe complete field effects on any binary-independent
set of at most 17 candidate keys. This is the low-dimensional half of the
Challenge 64 fallback rank argument. -/
namespace Cryptopals.GCM64MooreInterpolation

open Polynomial Cryptopals.GCMLengthExtension

variable {K : Type*} [Field K] [CharP K 2]

def binarySubsetSumN {n : ℕ} (basis : Fin n → K)
    (mask : Fin (2 ^ n)) : K :=
  ∑ i : Fin n, if mask.val.testBit i.val then basis i else 0

theorem additive_zero_on_binary_spanN {n : ℕ}
    (p : K[X]) (basis : Fin n → K)
    (additive : ∀ x y : K, p.eval (x + y) = p.eval x + p.eval y)
    (basisRoots : ∀ i, p.eval (basis i) = 0) :
    ∀ mask : Fin (2 ^ n), p.eval (binarySubsetSumN basis mask) = 0 := by
  have zero : p.eval 0 = 0 := by
    have h := additive 0 0
    simpa [CharTwo.add_self_eq_zero] using h
  intro mask
  have each (i : Fin n) :
      p.eval (if mask.val.testBit i.val then basis i else 0) = 0 := by
    split_ifs <;> simp [basisRoots, zero]
  have any (s : Finset (Fin n)) :
      p.eval (∑ i ∈ s, if mask.val.testBit i.val then basis i else 0) = 0 := by
    induction s using Finset.induction_on with
    | empty => simp [zero]
    | @insert i rest absent ih =>
        simp only [Finset.sum_insert absent]
        rw [additive, each, ih, zero_add]
  exact any Finset.univ

theorem binarySubsetSumN_square {n : ℕ} (basis : Fin n → K)
    (mask : Fin (2 ^ n)) :
    binarySubsetSumN (fun i => basis i ^ 2) mask =
      (binarySubsetSumN basis mask) ^ 2 := by
  unfold binarySubsetSumN
  rw [CharTwo.sum_sq]
  apply Finset.sum_congr rfl
  intro i _
  split_ifs <;> simp

theorem binarySubsetSumN_square_injective {n : ℕ} (basis : Fin n → K)
    (independent : Function.Injective (binarySubsetSumN basis)) :
    Function.Injective (binarySubsetSumN (fun i => basis i ^ 2)) := by
  intro left right equal
  rw [binarySubsetSumN_square, binarySubsetSumN_square] at equal
  exact independent (CharTwo.sq_injective equal)

omit [CharP K 2] in
theorem binarySubsetSumN_injective_of_linearIndependent {n : ℕ}
    [Algebra (ZMod 2) K] (basis : Fin n → K)
    (independent : LinearIndependent (ZMod 2) basis) :
    Function.Injective (binarySubsetSumN basis) := by
  classical
  intro left right equal
  let coefficients (mask : Fin (2 ^ n)) (i : Fin n) : ZMod 2 :=
    if mask.val.testBit i.val then 1 else 0
  have representation (mask : Fin (2 ^ n)) :
      binarySubsetSumN basis mask =
        ∑ i : Fin n, coefficients mask i • basis i := by
    unfold binarySubsetSumN
    apply Finset.sum_congr rfl
    intro i _
    dsimp [coefficients]
    split_ifs <;> simp
  have sumsEqual :
      (∑ i : Fin n, coefficients left i • basis i) =
        ∑ i : Fin n, coefficients right i • basis i := by
    rw [← representation, ← representation]
    exact equal
  have zeroSum :
      (∑ i : Fin n,
        (coefficients left i - coefficients right i) • basis i) = 0 := by
    simp only [sub_smul, Finset.sum_sub_distrib]
    exact sub_eq_zero.mpr sumsEqual
  have sameCoefficients (i : Fin n) :
      coefficients left i = coefficients right i := by
    have zero := (Fintype.linearIndependent_iff.mp independent)
      (fun i => coefficients left i - coefficients right i) zeroSum i
    exact sub_eq_zero.mp zero
  apply Fin.ext
  apply Nat.eq_of_testBit_eq
  intro index
  by_cases within : index < n
  · have same := sameCoefficients ⟨index, within⟩
    dsimp [coefficients] at same
    have different01 : (0 : ZMod 2) ≠ 1 := by decide
    have different10 : (1 : ZMod 2) ≠ 0 := by decide
    cases leftBit : left.val.testBit index <;>
      cases rightBit : right.val.testBit index <;>
      simp_all
  · have above : n ≤ index := by omega
    have leftSmall : left.val < 2 ^ index :=
      lt_of_lt_of_le left.isLt
        (Nat.pow_le_pow_right (by omega : 0 < 2) above)
    have rightSmall : right.val < 2 ^ index :=
      lt_of_lt_of_le right.isLt
        (Nat.pow_le_pow_right (by omega : 0 < 2) above)
    rw [Nat.testBit_eq_false_of_lt leftSmall,
      Nat.testBit_eq_false_of_lt rightSmall]

noncomputable def moorePolynomialN {n : ℕ}
    (coefficients : Fin n → K) : K[X] :=
  ∑ i : Fin n, monomial (2 ^ i.val) (coefficients i)

theorem moorePolynomialN_additive {n : ℕ}
    (coefficients : Fin n → K) (x y : K) :
    (moorePolynomialN coefficients).eval (x + y) =
      (moorePolynomialN coefficients).eval x +
        (moorePolynomialN coefficients).eval y := by
  simp only [moorePolynomialN, eval_finsetSum, eval_monomial]
  rw [← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro i _
  rw [add_pow_char_pow x y 2 i.val]
  ring

omit [CharP K 2] in
theorem moorePolynomialN_degree_lt {n : ℕ} (positive : 0 < n)
    (coefficients : Fin n → K) :
    (moorePolynomialN coefficients).natDegree < 2 ^ n := by
  unfold moorePolynomialN
  have bound : (∑ i : Fin n,
      monomial (2 ^ i.val) (coefficients i)).natDegree ≤ 2 ^ (n - 1) := by
    apply natDegree_sum_le_of_forall_le
    intro i _
    exact (natDegree_monomial_le (coefficients i)).trans
      (Nat.pow_le_pow_right (by omega) (by omega))
  have strict : 2 ^ (n - 1) < 2 ^ n :=
    Nat.pow_lt_pow_right (by decide) (by omega)
  omega

omit [CharP K 2] in
theorem moorePolynomialN_coeff {n : ℕ}
    (coefficients : Fin n → K) (j : Fin n) :
    (moorePolynomialN coefficients).coeff (2 ^ j.val) = coefficients j := by
  have exponent_injective :
      Function.Injective (fun i : Fin n => 2 ^ i.val) := by
    intro i k equal
    apply Fin.ext
    exact Nat.pow_right_injective (by omega : 2 ≤ 2) equal
  unfold moorePolynomialN
  exact sparsePolynomial_coeff Finset.univ
    (fun i : Fin n => 2 ^ i.val) coefficients exponent_injective j
    (Finset.mem_univ j)

theorem moorePolynomialN_coefficients_zero {n : ℕ} (positive : 0 < n)
    (coefficients basis : Fin n → K)
    (roots : ∀ i, (moorePolynomialN coefficients).eval (basis i) = 0)
    (independent : Function.Injective (binarySubsetSumN basis)) :
    ∀ i, coefficients i = 0 := by
  have allRoots := additive_zero_on_binary_spanN
    (moorePolynomialN coefficients) basis
    (moorePolynomialN_additive coefficients) roots
  have zeroPolynomial : moorePolynomialN coefficients = 0 := by
    apply Polynomial.eq_zero_of_natDegree_lt_card_of_eval_eq_zero
      _ independent allRoots
    simpa only [Fintype.card_fin] using
      moorePolynomialN_degree_lt positive coefficients
  intro i
  have coefficient := moorePolynomialN_coeff coefficients i
  rw [zeroPolynomial, coeff_zero] at coefficient
  exact coefficient.symm

noncomputable def mooreEvaluation {n : ℕ} (basis : Fin n → K) :
    (Fin n → K) →ₗ[K] (Fin n → K) where
  toFun coefficients := fun i =>
    ∑ j : Fin n, coefficients j * basis i ^ (2 ^ j.val)
  map_add' left right := by
    funext i
    simp only [Pi.add_apply, add_mul, Finset.sum_add_distrib]
  map_smul' scalar coefficients := by
    funext i
    simp only [Pi.smul_apply, smul_eq_mul, RingHom.id_apply,
      mul_assoc, Finset.mul_sum]

theorem mooreEvaluation_surjective {n : ℕ} (positive : 0 < n)
    (basis : Fin n → K)
    (independent : Function.Injective (binarySubsetSumN basis)) :
    Function.Surjective (mooreEvaluation basis) := by
  apply LinearMap.surjective_of_injective
  intro left right equal
  have difference : mooreEvaluation basis (left - right) = 0 := by
    rw [map_sub, equal, sub_self]
  have roots : ∀ i,
      (moorePolynomialN (left - right)).eval (basis i) = 0 := by
    intro i
    have cell := congrFun difference i
    change (∑ j : Fin n,
      (left - right) j * basis i ^ (2 ^ j.val)) = 0 at cell
    simpa only [moorePolynomialN, eval_finsetSum,
      eval_monomial] using cell
  have coefficientsZero := moorePolynomialN_coefficients_zero positive
    (left - right) basis roots independent
  have zero : left - right = 0 := funext coefficientsZero
  exact sub_eq_zero.mp zero

/-- The source uses powers 2,4,... rather than 1,2,...; Frobenius
bijectivity preserves interpolation on an independent candidate basis. -/
theorem shiftedMooreEvaluation_surjective {n : ℕ} (positive : 0 < n)
    (basis : Fin n → K)
    (independent : Function.Injective (binarySubsetSumN basis))
    (target : Fin n → K) :
    ∃ coefficients : Fin n → K,
      ∀ i : Fin n,
        (∑ j : Fin n,
          coefficients j * basis i ^ (2 ^ (j.val + 1))) = target i := by
  obtain ⟨coefficients, matched⟩ :=
    mooreEvaluation_surjective positive (fun i => basis i ^ 2)
      (binarySubsetSumN_square_injective basis independent) target
  refine ⟨coefficients, ?_⟩
  intro i
  have cell := congrFun matched i
  change (∑ j : Fin n,
    coefficients j * (basis i ^ 2) ^ (2 ^ j.val)) = target i at cell
  have power (j : Fin n) :
      (basis i ^ 2) ^ (2 ^ j.val) =
        basis i ^ (2 ^ (j.val + 1)) := by
    rw [← pow_mul, pow_succ, Nat.mul_comm]
  simpa only [power] using cell

theorem shiftedMooreObservable_surjective {n : ℕ} (positive : 0 < n)
    (basis : Fin n → K)
    (independent : Function.Injective (binarySubsetSumN basis))
    {B : Type*} (observe : K → B) (onto : Function.Surjective observe)
    (target : Fin n → B) :
    ∃ coefficients : Fin n → K,
      ∀ i : Fin n,
        observe (∑ j : Fin n,
          coefficients j * basis i ^ (2 ^ (j.val + 1))) = target i := by
  classical
  let fieldTarget (i : Fin n) : K := Classical.choose (onto (target i))
  obtain ⟨coefficients, matched⟩ :=
    shiftedMooreEvaluation_surjective positive basis independent fieldTarget
  refine ⟨coefficients, ?_⟩
  intro i
  exact (congrArg observe (matched i)).trans
    (Classical.choose_spec (onto (target i)))

end Cryptopals.GCM64MooreInterpolation
