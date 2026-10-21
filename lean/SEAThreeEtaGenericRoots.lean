import SEAThreeEtaBranch

import Mathlib.FieldTheory.IsAlgClosed.Basic
import Mathlib.FieldTheory.Separable

set_option autoImplicit false

/-! Away from the two ramified j-values, the level-three eta fiber has
four distinct geometric roots. -/
namespace Cryptopals.SEAThreeEtaGenericRoots

open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeEtaBranch
open Polynomial

private noncomputable def lower {F : Type*} [Field F] (j : F) : F[X] :=
  C 36 * X ^ 3 + C 270 * X ^ 2 + C (756 - j) * X + C 729

private theorem lower_degree_lt_four {F : Type*} [Field F] (j : F) :
    (lower j).degree < 4 := by
  unfold lower
  compute_degree!

theorem relation_fiber_monic {F : Type*} [Field F] (j : F) :
    (relationFiber j).Monic := by
  have form : relationFiber j = X ^ 4 + lower j := by
    unfold relationFiber lower
    ring
  rw [form]
  exact monic_X_pow_add (lower_degree_lt_four j)

theorem relation_fiber_natDegree {F : Type*} [Field F] (j : F) :
    (relationFiber j).natDegree = 4 := by
  have form : relationFiber j = X ^ 4 + lower j := by
    unfold relationFiber lower
    ring
  have degree : (lower j).degree < (X ^ 4 : F[X]).degree := by
    simpa using lower_degree_lt_four j
  rw [form, natDegree_add_eq_left_of_degree_lt degree]
  simp

theorem generic_fiber_separable
    {F : Type*} [Field F] [IsAlgClosed F]
    (j : F) (three : (3 : F) ≠ 0)
    (notZero : j ≠ 0) (not1728 : j ≠ 1728) :
    (relationFiber j).Separable := by
  rw [separable_def]
  apply (Polynomial.isCoprime_iff_aeval_ne_zero_of_isAlgClosed F F
    (relationFiber j) (relationFiber j).derivative).2
  intro a
  by_cases root : (relationFiber j).eval a = 0
  · right
    intro derivative
    have branch := multiple_root_branch_value a j three root (by simpa using derivative)
    exact branch.elim notZero not1728
  · left
    simpa using root

theorem generic_fiber_four_distinct_roots
    {F : Type*} [Field F] [IsAlgClosed F]
    (j : F) (three : (3 : F) ≠ 0)
    (notZero : j ≠ 0) (not1728 : j ≠ 1728) :
    Fintype.card ((relationFiber j).rootSet F) = 4 := by
  have separable := generic_fiber_separable j three notZero not1728
  have splits : ((relationFiber j).map (algebraMap F F)).Splits :=
    IsAlgClosed.splits_domain _
  rw [card_rootSet_eq_natDegree separable splits,
    relation_fiber_natDegree]

theorem zero_fiber_root_iff
    {F : Type*} [Field F] (x : F) :
    x ∈ (relationFiber (0 : F)).rootSet F ↔
      x = -3 ∨ x = -27 := by
  rw [(relation_fiber_monic (0 : F)).mem_rootSet]
  rw [zero_fiber_factorization]
  simp [eval_mul, eval_pow, mul_eq_zero, pow_eq_zero_iff,
    add_eq_zero_iff_eq_neg]

theorem zero_fiber_two_distinct_roots
    {F : Type*} [Field F]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    Set.ncard ((relationFiber (0 : F)).rootSet F) = 2 := by
  have neq : (-3 : F) ≠ -27 := by
    intro eq
    have h24 : (24 : F) = 0 := by linear_combination eq
    have product : (24 : F) = 2 ^ 3 * 3 := by norm_num
    exact (mul_ne_zero (pow_ne_zero 3 two) three)
      (product.symm.trans h24)
  have roots : (relationFiber (0 : F)).rootSet F =
      {(-3 : F), (-27 : F)} := by
    ext x
    simp [zero_fiber_root_iff x]
  rw [roots]
  simp [neq]

private noncomputable def branchQuadratic
    {F : Type*} [Field F] : F[X] :=
  X ^ 2 + (C 18 * X - C 27)

private theorem branch_quadratic_monic
    {F : Type*} [Field F] :
    (branchQuadratic (F := F)).Monic := by
  have lowerDegree : (C 18 * X - C 27 : F[X]).degree < 2 := by
    compute_degree; norm_num
  unfold branchQuadratic
  exact monic_X_pow_add lowerDegree

private theorem branch_quadratic_natDegree
    {F : Type*} [Field F] :
    (branchQuadratic (F := F)).natDegree = 2 := by
  have lowerDegree : (C 18 * X - C 27 : F[X]).degree <
      (X ^ 2 : F[X]).degree := by
    compute_degree; simp
  unfold branchQuadratic
  rw [natDegree_add_eq_left_of_degree_lt lowerDegree]
  simp

private theorem branch_quadratic_separable
    {F : Type*} [Field F] [IsAlgClosed F]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (branchQuadratic (F := F)).Separable := by
  rw [separable_def]
  apply (Polynomial.isCoprime_iff_aeval_ne_zero_of_isAlgClosed F F
    branchQuadratic branchQuadratic.derivative).2
  intro a
  by_cases root : (branchQuadratic (F := F)).eval a = 0
  · right
    intro derivative
    have equation : a ^ 2 + 18 * a - 27 = 0 := by
      simpa [branchQuadratic, sub_eq_add_neg, add_assoc] using root
    have slope : 2 * a + 18 = 0 := by
      simpa [branchQuadratic, Polynomial.derivative_add,
        Polynomial.derivative_sub, Polynomial.derivative_mul,
        Polynomial.derivative_pow] using derivative
    have h432 : (432 : F) = 0 := by
      calc
        (432 : F) = (2 * a + 18) ^ 2 -
            4 * (a ^ 2 + 18 * a - 27) := by ring
        _ = 0 := by rw [slope, equation]; ring
    have product : (432 : F) = 2 ^ 4 * 3 ^ 3 := by norm_num
    exact (mul_ne_zero (pow_ne_zero 4 two) (pow_ne_zero 3 three))
      (product.symm.trans h432)
  · left
    simpa using root

theorem branch_fiber_two_distinct_roots
    {F : Type*} [Field F] [IsAlgClosed F]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    Set.ncard ((relationFiber (1728 : F)).rootSet F) = 2 := by
  have roots : (relationFiber (1728 : F)).rootSet F =
      (branchQuadratic (F := F)).rootSet F := by
    ext x
    rw [(relation_fiber_monic (1728 : F)).mem_rootSet,
      (branch_quadratic_monic (F := F)).mem_rootSet,
      branch_fiber_factorization]
    simp [branchQuadratic, sub_eq_add_neg, add_assoc]
  rw [roots, ← Nat.card_coe_set_eq, Nat.card_eq_fintype_card]
  have separable := branch_quadratic_separable two three
  have splits : ((branchQuadratic (F := F)).map (algebraMap F F)).Splits :=
    IsAlgClosed.splits_domain _
  rw [card_rootSet_eq_natDegree separable splits,
    branch_quadratic_natDegree]

end Cryptopals.SEAThreeEtaGenericRoots
