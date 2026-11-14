import CurveCoefficientProgramPrices
import SEAKernelCoefficientInputs

set_option autoImplicit false
set_option Elab.async false

/-! Complete coefficient-generation envelope, covering both direct and
ODE streams, their comparison and the original kernel coefficient entry.
Every raw register price is supplied by the preceding literal-program
theorem; no canonical-output estimate stands in for an unreduced operand. -/
namespace Cryptopals.CurveCoefficientInputPrices

open CurveCoefficientProgramPrices

theorem pair_mono (p capacity cap : Nat) (within : capacity ≤ cap) :
    SEACoefficientRowsWork.pairBudget p capacity ≤ SEACoefficientRowsWork.pairBudget p cap := by
  have indices := Nat.size_le_size within
  unfold SEACoefficientRowsWork.pairBudget SEASeriesDotWork.stepBudget
  gcongr

theorem cube_mono (p capacity cap : Nat) (within : capacity ≤ cap) :
    SEACoefficientRowsWork.cubeBudget p capacity ≤ SEACoefficientRowsWork.cubeBudget p cap := by
  have square := Nat.size_le_size (Nat.pow_le_pow_left (show capacity+1 ≤ cap+1 by omega) 2)
  unfold SEACoefficientRowsWork.cubeBudget SEAUnreducedTripleWork.stepBudget
  gcongr

theorem exp_sum_mono (p capacity cap : Nat) (within : capacity ≤ cap) :
    SEACoefficientRowsWork.expSumBudget p capacity ≤ SEACoefficientRowsWork.expSumBudget p cap := by
  have indices := Nat.size_le_size within
  unfold SEACoefficientRowsWork.expSumBudget SEAUnreducedTripleWork.stepBudget
  gcongr

theorem seed_row_mono (p parameters capacity parameterCap capacityCap denominator : Nat)
    (height : parameters ≤ parameterCap) (width : capacity ≤ capacityCap) :
    SEACoefficientRowsWork.seedBudget p parameters capacity denominator ≤
      SEACoefficientRowsWork.seedBudget p parameterCap capacityCap denominator :=
  row_budget_mono p _ _ (.seed denominator) (input_bits_mono p parameters capacity parameterCap capacityCap height width)

theorem direct_row_mono (p parameters capacity parameterCap capacityCap : Nat)
    (height : parameters ≤ parameterCap) (width : capacity ≤ capacityCap) :
    SEACoefficientRowsWork.directBudget p parameters capacity ≤ SEACoefficientRowsWork.directBudget p parameterCap capacityCap := by
  have pair := pair_mono p capacity capacityCap width
  have program := row_budget_mono p _ _ .direct (input_bits_mono p parameters capacity parameterCap capacityCap height width)
  unfold SEACoefficientRowsWork.directBudget
  omega

theorem ode_row_mono (p parameters capacity parameterCap capacityCap : Nat)
    (height : parameters ≤ parameterCap) (width : capacity ≤ capacityCap) :
    SEACoefficientRowsWork.odeBudget p parameters capacity ≤ SEACoefficientRowsWork.odeBudget p parameterCap capacityCap := by
  have pair := pair_mono p capacity capacityCap width
  have cube := cube_mono p capacity capacityCap width
  have program := row_budget_mono p _ _ .ode (input_bits_mono p parameters capacity parameterCap capacityCap height width)
  have indices := Nat.size_le_size width
  unfold SEACoefficientRowsWork.odeBudget
  gcongr

theorem log_row_mono (p parameters capacity parameterCap capacityCap : Nat)
    (height : parameters ≤ parameterCap) (width : capacity ≤ capacityCap) :
    SEACoefficientRowsWork.logBudget p parameters capacity ≤ SEACoefficientRowsWork.logBudget p parameterCap capacityCap := by
  have program := row_budget_mono p _ _ .logarithm (input_bits_mono p parameters capacity parameterCap capacityCap height width)
  unfold SEACoefficientRowsWork.logBudget
  omega

theorem exp_row_mono (p parameters capacity parameterCap capacityCap : Nat)
    (height : parameters ≤ parameterCap) (width : capacity ≤ capacityCap) :
    SEACoefficientRowsWork.expBudget p parameters capacity ≤ SEACoefficientRowsWork.expBudget p parameterCap capacityCap := by
  have sum := exp_sum_mono p capacity capacityCap width
  have program := row_budget_mono p _ _ .exponential (exp_input_bits_mono p parameters capacity parameterCap capacityCap height width)
  unfold SEACoefficientRowsWork.expBudget
  omega

theorem allocation_mono (precision cap : Nat) (within : precision ≤ cap) :
    SEACoefficientDirectLoopWork.allocation precision ≤ SEACoefficientDirectLoopWork.allocation cap := by
  have indices := Nat.size_le_size within
  unfold SEACoefficientDirectLoopWork.allocation SchoofCrtStepWork.charge
  simp only [Int.natAbs_natCast]
  gcongr

theorem seed_mono (p parameters precision parameterCap precisionCap index denominator : Nat)
    (height : parameters ≤ parameterCap) (width : precision ≤ precisionCap) :
    SEACoefficientDirectLoopWork.seedBudget p parameters precision index denominator ≤
      SEACoefficientDirectLoopWork.seedBudget p parameterCap precisionCap index denominator := by
  have row := seed_row_mono p parameters precision parameterCap precisionCap denominator height width
  have indices := Nat.size_le_size width
  unfold SEACoefficientDirectLoopWork.seedBudget
  gcongr

theorem prepare_mono (p parameters precision parameterCap precisionCap : Nat)
    (height : parameters ≤ parameterCap) (width : precision ≤ precisionCap) :
    SEACoefficientDirectLoopWork.prepareBudget p parameters precision ≤
      SEACoefficientDirectLoopWork.prepareBudget p parameterCap precisionCap := by
  have first := seed_mono p parameters precision parameterCap precisionCap 1 5 height width
  have second := seed_mono p parameters precision parameterCap precisionCap 2 7 height width
  unfold SEACoefficientDirectLoopWork.prepareBudget
  omega

theorem direct_rows_mono (p parameters precision count parameterCap precisionCap countCap : Nat)
    (height : parameters ≤ parameterCap) (width : precision ≤ precisionCap) (rows : count ≤ countCap) :
    SEACoefficientDirectLoopWork.rowsBudget p parameters precision count ≤
      SEACoefficientDirectLoopWork.rowsBudget p parameterCap precisionCap countCap := by
  have prepare := prepare_mono p parameters precision parameterCap precisionCap height width
  have row := direct_row_mono p parameters precision parameterCap precisionCap height width
  unfold SEACoefficientDirectLoopWork.rowsBudget
  gcongr

theorem direct_mono (p parameters precision parameterCap precisionCap : Nat)
    (height : parameters ≤ parameterCap) (width : precision ≤ precisionCap) :
    SEACoefficientDirectLoopWork.budget p parameters precision ≤ SEACoefficientDirectLoopWork.budget p parameterCap precisionCap := by
  have rows := direct_rows_mono p parameters precision (precision-2) parameterCap precisionCap (precisionCap-2) height width (by omega)
  have allocated := allocation_mono precision precisionCap width
  unfold SEACoefficientDirectLoopWork.budget
  omega

theorem ode_mono (p parameters precision count parameterCap precisionCap countCap : Nat)
    (height : parameters ≤ parameterCap) (width : precision ≤ precisionCap) (rows : count ≤ countCap) :
    SEACoefficientOdeLoopWork.budget p parameters precision count ≤ SEACoefficientOdeLoopWork.budget p parameterCap precisionCap countCap := by
  have row := ode_row_mono p parameters (precision+1) parameterCap (precisionCap+1) height (by omega)
  unfold SEACoefficientOdeLoopWork.budget
  gcongr

theorem buffer_mono (precision cap : Nat) (within : precision ≤ cap) :
    SEACoefficientBufferWork.budget precision ≤ SEACoefficientBufferWork.budget cap := by
  have indices := Nat.size_le_size within
  unfold SEACoefficientBufferWork.budget
  gcongr

theorem compare_mono (width bits widthCap bitsCap : Nat) (length : width ≤ widthCap) (height : bits ≤ bitsCap) :
    SEACoefficientCompareWork.budget width bits ≤ SEACoefficientCompareWork.budget widthCap bitsCap := by
  unfold SEACoefficientCompareWork.budget SEACoefficientCompareWork.unitBudget
  gcongr

theorem checked_ode_mono (p parameters precision parameterCap precisionCap : Nat)
    (height : parameters ≤ parameterCap) (width : precision ≤ precisionCap) :
    SEACoefficientCheckedWork.odeBudget p parameters precision ≤ SEACoefficientCheckedWork.odeBudget p parameterCap precisionCap := by
  have ode := ode_mono p parameters precision precision parameterCap precisionCap precisionCap height width width
  have buffer := buffer_mono precision precisionCap width
  unfold SEACoefficientCheckedWork.odeBudget
  omega

theorem checked_mono (p parameters precision parameterCap precisionCap : Nat)
    (height : parameters ≤ parameterCap) (width : precision ≤ precisionCap) :
    SEACoefficientCheckedWork.budget p parameters precision ≤ SEACoefficientCheckedWork.budget p parameterCap precisionCap := by
  have direct := direct_mono p parameters precision parameterCap precisionCap height width
  have ode := checked_ode_mono p parameters precision parameterCap precisionCap height width
  have compare := compare_mono (precision+1) p.size (precisionCap+1) p.size (by omega) (Nat.le_refl _)
  unfold SEACoefficientCheckedWork.budget
  omega

theorem counter_mono (capacity cap : Nat) (within : capacity ≤ cap) :
    SEAKernelSeriesPrograms.counterBudget capacity ≤ SEAKernelSeriesPrograms.counterBudget cap := by
  have indices := Nat.size_le_size within
  unfold SEAKernelSeriesPrograms.counterBudget
  gcongr

theorem kernel_coefficients_mono (p parameters degree parameterCap degreeCap : Nat)
    (height : parameters ≤ parameterCap) (width : degree ≤ degreeCap) :
    SEAKernelCoefficientInputs.budget p parameters degree ≤ SEAKernelCoefficientInputs.budget p parameterCap degreeCap := by
  have coefficients := checked_mono p parameters (degree-1) parameterCap (degreeCap-1) height (by omega)
  have counter := counter_mono degree degreeCap width
  unfold SEAKernelCoefficientInputs.budget
  omega

end Cryptopals.CurveCoefficientInputPrices
