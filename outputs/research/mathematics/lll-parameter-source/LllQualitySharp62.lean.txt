import LllParameterQuality62
import Mathlib.NumberTheory.SumFourSquares

set_option autoImplicit false

/-! The geometric LLL row factor is attained simultaneously by every row
of an integer basis. Four coordinates per row realize the required
squared lengths for any rational Lovász parameter. -/
namespace Cryptopals.LllQualitySharp62

open LllGramDeterminant62 LllGramSchmidtUpdates62 LllParameterControl62
open LllParameterQuality62 LllReductionState62
open LllReducedPrefix62 (previous)
open scoped BigOperators

private theorem positive_fraction (q : Rat) (positive : 0 < q) :
    ∃ a b : Nat, 0 < a ∧ 0 < b ∧ q * (b : Rat) = (a : Rat) := by
  have numerator := Rat.num_pos.mpr positive
  have denominator : (0 : Rat) < q.den := by exact_mod_cast q.den_pos
  have castNumerator : (q.num.toNat : Rat) = (q.num : Rat) := by
    exact_mod_cast Int.toNat_of_nonneg (Int.le_of_lt numerator)
  refine ⟨q.num.toNat, q.den, by omega, q.den_pos, ?_⟩
  rw [castNumerator]
  exact (eq_div_iff (ne_of_gt denominator)).mp q.num_div_den.symm

private def energy {m : Nat} (a b : Nat) (row : Fin m) : Nat :=
  a ^ row.val * b ^ (m - 1 - row.val)

private theorem energy_ratio {m a b : Nat} (parameter : Parameter)
    (reciprocal : alpha parameter * (a : Rat) = (b : Rat))
    (i j : Fin m) (ordered : i ≤ j) :
    (energy a b i : Rat) = alpha parameter ^ (j.val - i.val) * (energy a b j : Rat) := by
  have indices : i.val + (j.val - i.val) = j.val := by omega
  have complements : m - 1 - j.val + (j.val - i.val) = m - 1 - i.val := by omega
  simp only [energy, Nat.cast_mul, Nat.cast_pow]
  calc
    _ = (a : Rat) ^ i.val * (b : Rat) ^ (m - 1 - j.val) * (b : Rat) ^ (j.val - i.val) := by
      rw [mul_assoc, ← pow_add, complements]
    _ = (a : Rat) ^ i.val * (b : Rat) ^ (m - 1 - j.val) *
        (alpha parameter ^ (j.val - i.val) * (a : Rat) ^ (j.val - i.val)) := by
      rw [← mul_pow, reciprocal]
    _ = alpha parameter ^ (j.val - i.val) *
        ((a : Rat) ^ (i.val + (j.val - i.val)) * (b : Rat) ^ (m - 1 - j.val)) := by
      rw [pow_add]
      ring
    _ = _ := by rw [indices]

private theorem four_parts (target : Nat) :
    ∃ parts : Fin 4 → Int, (∑ k, (parts k : Rat) ^ 2) = (target : Rat) := by
  obtain ⟨a, b, c, d, sum⟩ := Nat.sum_four_squares target
  let parts : Fin 4 → Int := ![(a : Int), (b : Int), (c : Int), (d : Int)]
  refine ⟨parts, ?_⟩
  simp [parts, Fin.sum_univ_four]
  exact_mod_cast sum

private def slot {m : Nat} (coordinate : Fin (m * 4)) : Fin m × Fin 4 :=
  finProdFinEquiv.symm coordinate

private def blockVector {m : Nat} (parts : Fin m → Fin 4 → Int) (row : Fin m) :
    Vector (m * 4) := fun coordinate =>
  if (slot coordinate).1 = row then 2 * (parts row (slot coordinate).2 : Rat) else 0

private def basisVector {m : Nat} (parts : Fin m → Fin 4 → Int) (row : Fin m) :
    Fin (m * 4) → Int := fun coordinate =>
  let (block, position) := slot coordinate
  if block = row then 2 * parts block position else if block < row then parts block position else 0

private def witnessState {m : Nat} (parts : Fin m → Fin 4 → Int) : State m (m * 4) where
  basis := basisVector parts
  orthogonal := blockVector parts
  mu := fun _ _ => 1 / 2
  norms := fun row => norm (blockVector parts row)

private theorem block_norm {m : Nat} (parts : Fin m → Fin 4 → Int) (row : Fin m) :
    norm (blockVector parts row) = 4 * ∑ k, (parts row k : Rat) ^ 2 := by
  unfold norm dotProduct
  calc
    _ = ∑ pair : Fin m × Fin 4, blockVector parts row (finProdFinEquiv pair) *
        blockVector parts row (finProdFinEquiv pair) := (finProdFinEquiv.sum_comp _).symm
    _ = _ := by
      rw [Fintype.sum_prod_type]
      simp only [blockVector, slot, Equiv.symm_apply_apply]
      rw [Finset.sum_eq_single row]
      · simp only [ite_true, Finset.mul_sum]
        apply Finset.sum_congr rfl
        intro k _
        ring
      · intro other _ different
        simp [different]
      · simp

private theorem witness_valid {m : Nat} (parts : Fin m → Fin 4 → Int)
    (positive : ∀ row, 0 < (witnessState parts).norms row) : Valid (witnessState parts) := by
  refine ⟨?_, positive, fun _ => rfl, ?_⟩
  · intro i j different
    change blockVector parts i ⬝ᵥ blockVector parts j = 0
    unfold dotProduct
    apply Finset.sum_eq_zero
    intro coordinate _
    by_cases left : (slot coordinate).1 = i
    · have right : (slot coordinate).1 ≠ j := fun same => different (left.symm.trans same)
      simp [blockVector, right]
    · simp [blockVector, left]
  · intro row
    funext coordinate
    simp only [rationalize, combination, Finset.sum_apply, Pi.smul_apply, smul_eq_mul]
    rw [Finset.sum_eq_single (slot coordinate).1]
    · have blockVal : (witnessState parts).orthogonal (slot coordinate).1 coordinate =
          2 * (parts (slot coordinate).1 (slot coordinate).2 : Rat) := by simp [witnessState, blockVector]
      rw [blockVal]
      change (basisVector parts row coordinate : Rat) =
        triangular (fun _ _ => 1 / 2) row (slot coordinate).1 * _
      unfold basisVector
      cases slot coordinate with
      | mk block position =>
        by_cases diagonal : block = row
        · subst block
          simp [triangular]
        · by_cases lower : block < row
          · simp [triangular, diagonal, lower]
          · simp [triangular, diagonal, lower]
    · intro other _ different
      have zero : (witnessState parts).orthogonal other coordinate = 0 := by
        simp [witnessState, blockVector, Ne.symm different]
      rw [zero, mul_zero]
    · simp

/-- For every rational parameter and every rank, one integer basis in
dimension four times the rank attains the row factor at every row. -/
theorem row_factor_attained (parameter : Parameter) (m : Nat) :
    ∃ state : State m (m * 4), Valid state ∧ IsReduced parameter state ∧
      ∀ row, norm (rationalize (state.basis row)) = factor parameter row.val * state.norms row := by
  obtain ⟨a, b, aPositive, bPositive, fraction⟩ :=
    positive_fraction (rho parameter) (constants parameter).1
  have reciprocal : alpha parameter * (a : Rat) = (b : Rat) := by
    rw [← fraction, ← mul_assoc, mul_comm (alpha parameter) (rho parameter),
      (constants parameter).2.2.2.1, one_mul]
  choose parts split using fun row : Fin m => four_parts (energy a b row)
  let state := witnessState parts
  have normFor (row : Fin m) : state.norms row = 4 * (energy a b row : Rat) := by
    exact (block_norm parts row).trans (congrArg (fun normValue : Rat => 4 * normValue) (split row))
  have valid : Valid state := witness_valid parts (by
    intro row
    rw [normFor, energy, Nat.cast_mul, Nat.cast_pow, Nat.cast_pow]
    positivity)
  have geometric (i j : Fin m) (order : i ≤ j) :
      state.norms i = alpha parameter ^ (j.val - i.val) * state.norms j := by
    rw [normFor i, normFor j, energy_ratio parameter reciprocal i j order]
    ring
  refine ⟨state, valid, ⟨?_, ?_⟩, ?_⟩
  · intro row column _
    change |(1 : Rat) / 2| ≤ 1 / 2
    norm_num
  · intro row positive
    have adjacent : row.val - (previous row).val = 1 := by
      change row.val - (row.val - 1) = 1
      omega
    have order : previous row ≤ row := Nat.sub_le _ _
    have equality := geometric (previous row) row order
    rw [adjacent, pow_one] at equality
    change (parameter.value - (1 : Rat) / 2 * (1 / 2)) * state.norms (previous row) ≤ state.norms row
    have coefficient : parameter.value - (1 : Rat) / 2 * (1 / 2) = rho parameter := by
      unfold rho
      ring
    rw [coefficient, equality, ← mul_assoc, (constants parameter).2.2.2.1, one_mul]
  · intro row
    rw [LllQualityRows62.basis_norm_prefix state valid row, factor, add_mul, one_mul,
      Finset.mul_sum, Finset.sum_mul]
    congr 1
    apply Finset.sum_congr rfl
    intro col _
    let earlier : Fin m := ⟨col.val, lt_trans col.isLt row.isLt⟩
    change (1 : Rat) / 2 * (1 / 2) * state.norms earlier =
      (1 / 4 : Rat) * alpha parameter ^ (row.val - earlier.val) * state.norms row
    rw [geometric earlier row (Nat.le_of_lt col.isLt)]
    ring

/-- The product of the geometric row factors bounds the squared
orthogonality defect of every prefix. This is the division-free form. -/
theorem prefix_factor_bound (parameter : Parameter) {m n count : Nat}
    (state : State m n) (valid : Valid state) (reduced : IsReduced parameter state)
    (bounded : count ≤ m) :
    (∏ i : Fin count, norm (rationalize (state.basis (i.castLE bounded)))) ≤
      (∏ i : Fin count, factor parameter i.val) * ((gram state.basis count bounded).det : Rat) := by
  calc
    _ ≤ ∏ i : Fin count, factor parameter i.val * state.norms (i.castLE bounded) := by
      apply Finset.prod_le_prod₀
      · intro i _
        exact norm_nonnegative _
      · intro i _
        exact row_factor_bound parameter state valid reduced (i.castLE bounded)
    _ = _ := by
      rw [Finset.prod_mul_distrib, ← determinant_eq_norm_product state valid bounded]

theorem prefix_factor_attained (parameter : Parameter) (m : Nat) :
    ∃ state : State m (m * 4), Valid state ∧ IsReduced parameter state ∧
      ∀ count (bounded : count ≤ m),
        (∏ i : Fin count, norm (rationalize (state.basis (i.castLE bounded)))) =
          (∏ i : Fin count, factor parameter i.val) * ((gram state.basis count bounded).det : Rat) := by
  obtain ⟨state, valid, reduced, sharp⟩ := row_factor_attained parameter m
  refine ⟨state, valid, reduced, fun count bounded => ?_⟩
  simp_rw [sharp, Fin.val_castLE]
  rw [Finset.prod_mul_distrib, ← determinant_eq_norm_product state valid bounded]

end Cryptopals.LllQualitySharp62
