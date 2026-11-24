import Mathlib.LinearAlgebra.Matrix.GeneralLinearGroup.Card
import Mathlib.Algebra.Field.ZMod

set_option autoImplicit false
set_option Elab.async false

/-! Count injective and noninjective matrices over a finite field.
The probability is the fraction of all matrices with a nontrivial kernel,
so its sampling law is uniform over the entire matrix space. -/
namespace Cryptopals.FiniteFieldMatrixRankProbability

open scoped BigOperators

variable (K : Type*) [Field K] [Fintype K]

abbrev InjectiveMatrix (m n : Nat) :=
  {A : Matrix (Fin m) (Fin n) K // Function.Injective A.mulVec}

abbrev NoninjectiveMatrix (m n : Nat) :=
  {A : Matrix (Fin m) (Fin n) K // ¬ Function.Injective A.mulVec}

noncomputable def failureFraction (m n : Nat) : Rat :=
  (Nat.card (NoninjectiveMatrix K m n) : Rat) / (Fintype.card K : Rat) ^ (m * n)

omit [Fintype K] in
theorem unique_fiber_iff_injective {m n : Nat} (A : Matrix (Fin m) (Fin n) K)
    (anchor : Fin n → K) :
    (∃! x, A.mulVec x = A.mulVec anchor) ↔ Function.Injective A.mulVec := by
  constructor
  · rintro ⟨x, _, unique⟩ u v equal
    have shifted : A.mulVec (u - v + anchor) = A.mulVec anchor := by
      change A.mulVecLin (u - v + anchor) = A.mulVecLin anchor
      rw [map_add, map_sub]
      change A.mulVec u - A.mulVec v + A.mulVec anchor = A.mulVec anchor
      rw [equal, sub_self, zero_add]
    have same := (unique _ shifted).trans (unique anchor rfl).symm
    exact sub_eq_zero.mp (add_right_cancel (same.trans (zero_add anchor).symm))
  · intro injective
    exact ⟨anchor, rfl, fun _ equal => injective equal⟩

theorem injective_matrix_count {m n : Nat} (enough : n ≤ m) :
    Nat.card (InjectiveMatrix K m n) =
      ∏ i : Fin n, (Fintype.card K ^ m - Fintype.card K ^ i.val) := by
  let columns : InjectiveMatrix K m n ≃ {v : Fin n → Fin m → K // LinearIndependent K v} :=
    { toFun := fun A => ⟨A.val.col, Matrix.mulVec_injective_iff.mp A.property⟩
      invFun := fun v => ⟨Matrix.of (fun i j => v.val j i), Matrix.mulVec_injective_iff.mpr v.property⟩
      left_inv := fun A => Subtype.ext (by ext i j; rfl)
      right_inv := fun v => Subtype.ext rfl }
  have dimension : Module.finrank K (Fin m → K) = m := by simp [Module.finrank_fintype_fun_eq_card]
  rw [Nat.card_congr columns, card_linearIndependent (by rwa [dimension]), dimension]

omit [Fintype K] in
theorem no_injective_matrix_of_lt {m n : Nat} (short : m < n) (A : Matrix (Fin m) (Fin n) K) :
    ¬ Function.Injective A.mulVec := by
  intro injective
  have bound := (Matrix.mulVec_injective_iff.mp injective).fintype_card_le_finrank
  simp only [Module.finrank_fintype_fun_eq_card, Fintype.card_fin] at bound
  exact (not_le_of_gt short) bound

private theorem nat_card_compl {α : Type*} [Fintype α] (p : α → Prop) :
    Nat.card {x // ¬ p x} = Nat.card α - Nat.card {x // p x} := by
  classical
  let : Fintype {x // p x} := Fintype.ofFinite _
  let : Fintype {x // ¬ p x} := Fintype.ofFinite _
  simpa only [Nat.card_eq_fintype_card] using Fintype.card_subtype_compl p

theorem noninjective_matrix_count (m n : Nat) :
    Nat.card (NoninjectiveMatrix K m n) =
      Fintype.card K ^ (m * n) - Nat.card (InjectiveMatrix K m n) := by
  rw [NoninjectiveMatrix, nat_card_compl, Matrix.card_matrix]
  simp only [InjectiveMatrix, Nat.card_eq_fintype_card, Fintype.card_fin, Nat.mul_comm m n]

theorem failure_fraction_of_lt {m n : Nat} (short : m < n) : failureFraction K m n = 1 := by
  have : IsEmpty (InjectiveMatrix K m n) := ⟨fun A => no_injective_matrix_of_lt K short A.val A.property⟩
  rw [failureFraction, noninjective_matrix_count, Nat.card_of_isEmpty, Nat.sub_zero, Nat.cast_pow]
  exact div_self (pow_ne_zero _ (by exact_mod_cast Fintype.card_ne_zero))

theorem failure_fraction_eq_product {m n : Nat} (enough : n ≤ m) :
    failureFraction K m n =
      1 - ∏ i : Fin n, (1 - (Fintype.card K : Rat) ^ i.val / (Fintype.card K : Rat) ^ m) := by
  let q := Fintype.card K
  have qNatPos : 0 < q := Fintype.card_pos
  have qpos : 0 < (q : Rat) := by exact_mod_cast qNatPos
  have productBound : (∏ i : Fin n, (q ^ m - q ^ i.val)) ≤ q ^ (m * n) := calc
    _ ≤ ∏ _ : Fin n, q ^ m := Finset.prod_le_prod (fun _ _ => Nat.sub_le _ _)
    _ = _ := by rw [Finset.prod_const, Finset.card_univ, Fintype.card_fin, ← pow_mul]
  have castFactor (i : Fin n) :
      ((q ^ m - q ^ i.val : Nat) : Rat) = (q : Rat) ^ m * (1 - (q : Rat) ^ i.val / (q : Rat) ^ m) := by
    have dim : i.val ≤ m := i.isLt.le.trans enough
    rw [Nat.cast_sub (Nat.pow_le_pow_right qNatPos dim), Nat.cast_pow, Nat.cast_pow]
    field_simp [ne_of_gt qpos]
  rw [failureFraction, noninjective_matrix_count, injective_matrix_count K enough]
  change (((q ^ (m * n) - ∏ i : Fin n, (q ^ m - q ^ i.val) : Nat) : Rat) / (q : Rat) ^ (m * n)) = _
  rw [Nat.cast_sub productBound, Nat.cast_pow, Nat.cast_prod]
  simp only [castFactor, Finset.prod_mul_distrib, Finset.prod_const, Finset.card_univ,
    Fintype.card_fin, ← pow_mul]
  change ((q : Rat) ^ (m * n) - (q : Rat) ^ (m * n) *
    ∏ i : Fin n, (1 - (q : Rat) ^ i.val / (q : Rat) ^ m)) / (q : Rat) ^ (m * n) = _
  field_simp [ne_of_gt qpos]
  rfl

private theorem one_sub_product_le_sum {ι : Type*} (indices : Finset ι) (x : ι → Rat)
    (nonneg : ∀ i ∈ indices, 0 ≤ x i) (bounded : ∀ i ∈ indices, x i ≤ 1) :
    1 - ∏ i ∈ indices, (1 - x i) ≤ ∑ i ∈ indices, x i := by
  classical
  induction indices using Finset.induction_on with
  | empty => simp
  | @insert i rest absent ih =>
      have subset : rest ⊆ insert i rest := Finset.subset_insert _ _
      have h0 := fun j hj => nonneg j (subset hj)
      have h1 := fun j hj => bounded j (subset hj)
      have hi := Finset.mem_insert_self i rest
      have restNonneg : 0 ≤ ∑ j ∈ rest, x j := Finset.sum_nonneg h0
      have factorNonneg : 0 ≤ 1 - x i := sub_nonneg.mpr (bounded i hi)
      have cut := mul_le_mul_of_nonneg_left (ih h0 h1) factorNonneg
      have scale : (1 - x i) * (∑ j ∈ rest, x j) ≤ ∑ j ∈ rest, x j :=
        mul_le_of_le_one_left restNonneg (sub_le_self _ (nonneg i hi))
      rw [Finset.prod_insert absent, Finset.sum_insert absent]
      calc
        _ = x i + (1 - x i) * (1 - ∏ j ∈ rest, (1 - x j)) := by ring
        _ ≤ x i + (1 - x i) * ∑ j ∈ rest, x j := add_le_add le_rfl cut
        _ ≤ _ := add_le_add le_rfl scale

theorem failure_fraction_le_sum {m n : Nat} (enough : n ≤ m) :
    failureFraction K m n ≤
      (∑ i : Fin n, (Fintype.card K : Rat) ^ i.val) / (Fintype.card K : Rat) ^ m := by
  let q : Rat := Fintype.card K
  have qgeNat : (1 : Nat) ≤ Fintype.card K := Fintype.card_pos
  have qge : 1 ≤ q := by simpa only [Nat.cast_one, q] using (Nat.cast_le (α := Rat)).mpr qgeNat
  have divided : (∑ i : Fin n, q ^ i.val) / q ^ m = ∑ i : Fin n, q ^ i.val / q ^ m := by
    simp only [div_eq_mul_inv, Finset.sum_mul]
  change failureFraction K m n ≤ (∑ i : Fin n, q ^ i.val) / q ^ m
  rw [failure_fraction_eq_product K enough, divided]
  apply one_sub_product_le_sum
  · intro i _
    exact div_nonneg (pow_nonneg (zero_le_one.trans qge) _) (pow_nonneg (zero_le_one.trans qge) _)
  · intro i _
    have positive : 0 < q ^ m := pow_pos (zero_lt_one.trans_le qge) _
    exact (div_le_one₀ positive).mpr (pow_le_pow_right₀ qge (i.isLt.le.trans enough))

private theorem binary_power_sum (n : Nat) : (∑ i : Fin n, (2 : Rat) ^ i.val) = 2 ^ n - 1 := by
  induction n with
  | zero => simp
  | succ n ih =>
      rw [Fin.sum_univ_castSucc]
      simp only [Fin.val_castSucc, Fin.val_last, ih, pow_succ]
      ring

theorem binary_failure_fraction_le {m n : Nat} (enough : n ≤ m) :
    failureFraction (ZMod 2) m n ≤ ((2 : Rat) ^ n - 1) / 2 ^ m := by
  simpa only [ZMod.card, Nat.cast_ofNat, binary_power_sum] using failure_fraction_le_sum (ZMod 2) enough

theorem binary_failure_fraction_lt_power {m n bits : Nat} (enough : n + bits ≤ m) :
    failureFraction (ZMod 2) m n < 1 / (2 : Rat) ^ bits := calc
  _ ≤ ((2 : Rat) ^ n - 1) / 2 ^ m := binary_failure_fraction_le (by omega)
  _ < (2 : Rat) ^ n / 2 ^ m := div_lt_div_of_pos_right (sub_lt_self _ zero_lt_one) (by positivity)
  _ ≤ (2 : Rat) ^ n / 2 ^ (n + bits) :=
    div_le_div_of_nonneg_left (by positivity) (by positivity) (pow_le_pow_right₀ (by norm_num) enough)
  _ = _ := by rw [pow_add]; field_simp

end Cryptopals.FiniteFieldMatrixRankProbability
