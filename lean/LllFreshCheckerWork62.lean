import LllFinalBasisHeight62
import LllFreshChecker62

set_option autoImplicit false

/-! Fresh recomputation and the actual finite size/Lovasz scan ranges.
Full scans bound early rejection; the total reducer's output accepts.
Both host square forms have the same raw integer-pair expression. -/
namespace Cryptopals.LllFreshCheckerWork62

open LllReductionState62 LllStateInitialization62 LllCompleteReduction62 LllRawPairBounds62
open LllCanonicalArithmetic62 LllConstructionCharges62 LllUniformWorkUnits62 LllInitializationCharges62
open LllScalarWork62 LllReachedExpressionBounds62 LllExpressionCallWork62 LllReductionExpressionBounds62
open LllSourceArithmeticBounds62 LllFinalBasisHeight62 LllReducedPrefix62
open scoped BigOperators

def sizeCellCost (value : Rat) : Nat := absoluteConstructor value +
  LllNormalizationWork62.normalizationCost ⟨1, 2⟩ + comparisonCost (canonical |value|) (canonical ((1 : Rat) / 2))

def sizeCost {m n : Nat} (state : State m n) : Nat :=
  ∑ row, ∑ column : Fin row.val, sizeCellCost (state.mu row ⟨column.val, lt_trans column.isLt row.isLt⟩)

def lovaszCost {m n : Nat} (state : State m n) : Nat :=
  ∑ row, if 0 < row.val then callsCost (lovaszCalls LllIteration62.delta (state.mu row (previous row))
    (state.norms (previous row)) (state.norms row)) else 0

def scanSlots (rows : Nat) : Nat := 2 * rows * rows + 8 * rows + 3

def cost {m n : Nat} (basis : Fin m → Fin n → Int) (bits : Nat) : Nat :=
  if m = 0 ∨ n = 0 then 1 else
    LllInitializationCharges62.cost basis bits + sizeCost (initialState basis) + lovaszCost (initialState basis) +
      scanSlots m * administrativeUnit m n bits + LllNormalizationWork62.normalizationCost ⟨99, 100⟩

def budget (rows columns bits : Nat) : Nat := LllInitializationCharges62.budget rows columns bits +
  (3 * rows * rows + 4 * rows) * unit bits + scanSlots rows * administrativeUnit rows columns bits + constructorBudget 7

theorem power_two_raw (pair : LllRationalPair62.Pair) :
    (⟨pair.numerator ^ 2, pair.denominator ^ 2⟩ : LllRationalPair62.Pair) = LllRationalPair62.mul pair pair := by
  simp only [pow_two, LllRationalPair62.mul]

theorem absolute_pair_height (value : Rat) (bits : Nat) (bounded : Height (canonical value) bits) :
    Height (canonical |value|) bits := by
  by_cases negative : value < 0
  · rw [abs_of_neg negative]
    exact neg_pair_height value bits bounded
  · rw [abs_of_nonneg (le_of_not_gt negative)]
    exact bounded

theorem half_pair : canonical ((1 : Rat) / 2) = ⟨1, 2⟩ := by
  unfold canonical
  congr 1 <;> decide +kernel

theorem size_cell_cost_bound (value : Rat) (bits : Nat) (positive : 1 ≤ bits) (bounded : Height (canonical value) bits) :
    sizeCellCost value ≤ 3 * unit bits := by
  have half : Height (canonical ((1 : Rat) / 2)) bits := by
    rw [half_pair]
    exact height_mono _ 1 bits (by constructor <;> norm_num) positive
  have absolute := le_trans (absolute_constructor_bound value bits bounded) (constructor_le_unit bits)
  have halfRaw : Height (⟨1, 2⟩ : LllRationalPair62.Pair) bits := by rwa [half_pair] at half
  have halfCost := le_trans (LllNormalizationWork62.normalization_cost_bound _ bits halfRaw) (constructor_le_unit bits)
  have comparison := le_trans (binary_work_bound _ _ bits (absolute_pair_height value bits bounded) half).2.2.2.2
    (rounding_le_unit bits)
  unfold sizeCellCost
  omega

theorem size_cost_bound {m n : Nat} (state : State m n) (bits : Nat) (positive : 1 ≤ bits) (fields : FieldsBound state bits) :
    sizeCost state ≤ 3 * m * m * unit bits := by
  have rowBound : ∀ row : Fin m,
      (∑ column : Fin row.val, sizeCellCost (state.mu row ⟨column.val, lt_trans column.isLt row.isLt⟩)) ≤
        m * (3 * unit bits) := by
    intro row
    calc
      _ ≤ ∑ _column : Fin row.val, 3 * unit bits := by
        apply Finset.sum_le_sum
        intro column _
        exact size_cell_cost_bound _ bits positive (fields.1 row _ column.isLt)
      _ = row.val * (3 * unit bits) := by simp
      _ ≤ m * (3 * unit bits) := Nat.mul_le_mul_right _ (Nat.le_of_lt row.isLt)
  calc
    _ ≤ ∑ _row : Fin m, m * (3 * unit bits) := Finset.sum_le_sum (fun row _ => rowBound row)
    _ = _ := by simp; ring

theorem lovasz_cost_bound {m n : Nat} (state : State m n) (bits : Nat)
    (fields : FieldsBound state bits) (deltaBound : Height (canonical LllIteration62.delta) bits) :
    lovaszCost state ≤ 4 * m * unit bits := by
  calc
    _ ≤ ∑ _row : Fin m, 4 * unit bits := by
      apply Finset.sum_le_sum
      intro row _
      split
      · rename_i positive
        have before : previous row < row := by change row.val - 1 < row.val; omega
        exact le_trans (lovasz_work_bound _ _ _ _ bits deltaBound (fields.1 row _ before)
          (fields.2 _) (fields.2 row)) (lovasz_le_unit bits)
      · exact Nat.zero_le _
    _ = _ := by simp; ring

theorem checker_cost_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    cost basis (sourceBits m n height) ≤ budget m n (sourceBits m n height) := by
  have initialization := LllInitializationCharges62.initialization_cost_bound basis independent height entries
  have fields := initial_fields basis independent height entries
  have positive : 1 ≤ sourceBits m n height := by have := (source_bits_cover m n height).2.2.2.2.2; omega
  have size := size_cost_bound _ _ positive fields
  have lovasz := lovasz_cost_bound _ _ fields (default_delta_height m n height)
  have deltaBound : LllNormalizationWork62.normalizationCost ⟨99, 100⟩ ≤ constructorBudget 7 := by
    exact LllNormalizationWork62.normalization_cost_bound _ 7 (by constructor <;> norm_num)
  unfold cost budget
  split
  · unfold LllInitializationCharges62.budget LllInitializationFoldWork62.budget
    omega
  · nlinarith

theorem final_checker_cost {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    cost (reduceIndependent basis independent).state.basis (sourceBits m n (finalHeight m n height)) ≤
      budget m n (sourceBits m n (finalHeight m n height)) := by
  exact checker_cost_bound _ (reduction_preserves_independence basis independent) _
    (final_entries_height basis independent height entries)

theorem final_checker_accepts_with_cost {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) (nonempty : 0 < m) (columns : 0 < n) :
    LllFreshChecker62.sourceCheck (reduceIndependent basis independent).state.basis = some true ∧
      cost (reduceIndependent basis independent).state.basis (sourceBits m n (finalHeight m n height)) ≤
        budget m n (sourceBits m n (finalHeight m n height)) := by
  exact ⟨LllFreshChecker62.total_output_check basis independent nonempty columns,
    final_checker_cost basis independent height entries⟩

end Cryptopals.LllFreshCheckerWork62
