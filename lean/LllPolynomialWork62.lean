import LllFreshCheckerWork62
import Mathlib.Tactic.GCongr

set_option autoImplicit false

/-! Whole untraced reducer plus fresh checker: computed costs are bounded
by one nonnegative-coefficient polynomial in dimensions plus input height.
The cost model includes handwritten-gcd normalization, constructors,
integer row arithmetic and explicitly charged indexed administration. -/
namespace Cryptopals.LllPolynomialWork62

open LllReductionState62 LllStateInitialization62 LllCompleteReduction62
open LllSourceArithmeticBounds62 LllFinalBasisHeight62 LllOuterWork62 LllInputHeight62

def inputSize (rows columns height : Nat) : Nat := rows + columns + height + 1
def capacity (size : Nat) : Nat := 512 * size ^ 2

def cost {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (height : Nat) : Nat :=
  LllInitializationCharges62.cost basis (sourceBits m n height) +
    reductionCost basis independent (sourceBits m n height) +
    LllFreshCheckerWork62.cost (reduceIndependent basis independent).state.basis
      (sourceBits m n (finalHeight m n height)) + LllNormalizationWork62.normalizationCost ⟨99, 100⟩

def polynomialBound (size : Nat) : Nat :=
  LllInitializationCharges62.budget size size (capacity size) +
    (1024 * size ^ 3) * iterationBudget size size (capacity size) + 1 +
    LllFreshCheckerWork62.budget size size (capacity size) + LllConstructionCharges62.constructorBudget 7

theorem source_bits_quadratic (rows columns height : Nat) :
    sourceBits rows columns height ≤ 32 * inputSize rows columns height ^ 2 := by
  let size := inputSize rows columns height
  have sizePositive : 1 ≤ size := by dsimp [size, inputSize]; omega
  have rowBound : rows ≤ size := by dsimp [size, inputSize]; omega
  have normBound : LllMagnitudeBits62.normBits columns height ≤ 2 * size := by
    dsimp [size, inputSize, LllMagnitudeBits62.normBits]
    omega
  have product := Nat.mul_le_mul normBound rowBound
  have squareLarge : size ≤ size * size := by simpa only [Nat.mul_one] using Nat.mul_le_mul_left size sizePositive
  have first : LllMagnitudeBits62.rowBits rows (LllMagnitudeBits62.normBits columns height) ≤ 24 * size ^ 2 := by
    unfold LllMagnitudeBits62.rowBits LllMagnitudeBits62.coefficientBits
    nlinarith
  have second : rows + LllMagnitudeBits62.coefficientBits rows (LllMagnitudeBits62.normBits columns height) +
      LllMagnitudeBits62.normBits columns height * rows + LllMagnitudeBits62.normBits columns height + 1 ≤ 24 * size ^ 2 := by
    unfold LllMagnitudeBits62.coefficientBits
    nlinarith
  have both := max_le first second
  dsimp only [sourceBits]
  exact le_trans (Nat.add_le_add_right both 8) (by nlinarith)

theorem original_capacity (rows columns height : Nat) :
    sourceBits rows columns height ≤ capacity (inputSize rows columns height) := by
  exact le_trans (source_bits_quadratic rows columns height) (Nat.mul_le_mul_right _ (by norm_num : 32 ≤ 512))

theorem fresh_capacity (rows columns height : Nat) :
    sourceBits rows columns (finalHeight rows columns height) ≤ capacity (inputSize rows columns height) := by
  have linear := final_height_linear rows columns height
  have sizeBound : inputSize rows columns (finalHeight rows columns height) ≤ 3 * inputSize rows columns height := by
    unfold inputSize at *
    omega
  calc
    _ ≤ 32 * inputSize rows columns (finalHeight rows columns height) ^ 2 := source_bits_quadratic _ _ _
    _ ≤ 32 * (3 * inputSize rows columns height) ^ 2 := Nat.mul_le_mul_left _ (Nat.pow_le_pow_left sizeBound 2)
    _ ≤ capacity (inputSize rows columns height) := by unfold capacity; nlinarith

theorem iteration_count_cubic (rows columns height : Nat) :
    iterationCountBudget rows columns height ≤ 1024 * inputSize rows columns height ^ 3 := by
  let size := inputSize rows columns height
  have positive : 1 ≤ size := by dsimp [size, inputSize]; omega
  have rowBound : rows ≤ size := by dsimp [size, inputSize]; omega
  have linear : rows + columns + 2 * height ≤ 2 * size := by dsimp [size, inputSize]; omega
  have product := Nat.mul_le_mul (Nat.pow_le_pow_left rowBound 2) linear
  have squareLarge : size ≤ size * size := by simpa only [Nat.mul_one] using Nat.mul_le_mul_left size positive
  have cubed := Nat.mul_le_mul_left size (show 1 ≤ size ^ 2 by nlinarith)
  have subtract : rows - 1 ≤ rows := Nat.sub_le _ _
  unfold iterationCountBudget bitBudget
  nlinarith

theorem initialization_budget_mono (rows columns bits largerRows largerColumns largerBits : Nat)
    (rowOrder : rows ≤ largerRows) (columnOrder : columns ≤ largerColumns) (bitOrder : bits ≤ largerBits) :
    LllInitializationCharges62.budget rows columns bits ≤ LllInitializationCharges62.budget largerRows largerColumns largerBits := by
  unfold LllInitializationCharges62.budget LllInitializationFoldWork62.budget LllInitializationFoldWork62.pushBudget
    LllProjectionWork62.stepBudget LllDotWork62.stepBudget LllProjectionWork62.residualBudget
    LllInitializationCharges62.rowBudget LllInitializationCharges62.setupSlots LllInitializationCharges62.administrativeUnit
    LllConstructionCharges62.bookkeepingUnit LllConstructionCharges62.constructorBudget LllConstructionCharges62.guardBudget
    LllScalarWork62.scalarBudget LllScalarWork62.operationBudget
  gcongr

theorem iteration_budget_mono (rows columns bits largerRows largerColumns largerBits : Nat)
    (rowOrder : rows ≤ largerRows) (columnOrder : columns ≤ largerColumns) (bitOrder : bits ≤ largerBits) :
    iterationBudget rows columns bits ≤ iterationBudget largerRows largerColumns largerBits := by
  unfold iterationBudget LllDescendingWork62.singleBudget LllUniformWorkUnits62.unit
    LllInitializationCharges62.administrativeUnit LllConstructionCharges62.bookkeepingUnit
    LllScalarWork62.scalarBudget LllScalarWork62.operationBudget
  gcongr

theorem checker_budget_mono (rows columns bits largerRows largerColumns largerBits : Nat)
    (rowOrder : rows ≤ largerRows) (columnOrder : columns ≤ largerColumns) (bitOrder : bits ≤ largerBits) :
    LllFreshCheckerWork62.budget rows columns bits ≤ LllFreshCheckerWork62.budget largerRows largerColumns largerBits := by
  have initialization := initialization_budget_mono rows columns bits largerRows largerColumns largerBits rowOrder columnOrder bitOrder
  unfold LllFreshCheckerWork62.budget
  apply Nat.add_le_add_right
  apply Nat.add_le_add
  · apply Nat.add_le_add initialization
    unfold LllUniformWorkUnits62.unit LllScalarWork62.scalarBudget LllScalarWork62.operationBudget
    gcongr
  · unfold LllFreshCheckerWork62.scanSlots LllInitializationCharges62.administrativeUnit LllConstructionCharges62.bookkeepingUnit
    gcongr

theorem program_cost_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    cost basis independent height ≤ LllInitializationCharges62.budget m n (sourceBits m n height) +
      iterationCountBudget m n height * iterationBudget m n (sourceBits m n height) + 1 +
      LllFreshCheckerWork62.budget m n (sourceBits m n (finalHeight m n height)) +
      LllConstructionCharges62.constructorBudget 7 := by
  have initialization := LllInitializationCharges62.initialization_cost_bound basis independent height entries
  have reduction := reduction_cost_bound basis independent height entries
  have checker := LllFreshCheckerWork62.final_checker_cost basis independent height entries
  have delta := LllNormalizationWork62.normalization_cost_bound (⟨99, 100⟩ : LllRationalPair62.Pair) 7 (by constructor <;> norm_num)
  change LllNormalizationWork62.normalizationCost ⟨99, 100⟩ ≤ LllConstructionCharges62.constructorBudget 7 at delta
  unfold cost
  omega

theorem polynomial_cost_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    cost basis independent height ≤ polynomialBound (inputSize m n height) := by
  let size := inputSize m n height
  have rows : m ≤ size := by dsimp [size, inputSize]; omega
  have columns : n ≤ size := by dsimp [size, inputSize]; omega
  have initialization := initialization_budget_mono m n (sourceBits m n height) size size (capacity size) rows columns (original_capacity m n height)
  have iteration := iteration_budget_mono m n (sourceBits m n height) size size (capacity size) rows columns (original_capacity m n height)
  have checker := checker_budget_mono m n (sourceBits m n (finalHeight m n height)) size size (capacity size) rows columns (fresh_capacity m n height)
  have count := iteration_count_cubic m n height
  have multiplied := Nat.mul_le_mul count iteration
  have source := program_cost_bound basis independent height entries
  dsimp only [size] at initialization iteration checker multiplied
  unfold polynomialBound
  omega

end Cryptopals.LllPolynomialWork62
