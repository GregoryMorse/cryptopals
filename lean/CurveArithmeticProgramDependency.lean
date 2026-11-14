import CurveArithmeticPowerModel
import SEAHeightProgram
import SEAProgramWork
import SEAClassicRawWork
import SEARegularScalarInstance
import SEARegularJetInstance
import CurveQuotientTargetInputPrices

set_option autoImplicit false
set_option Elab.async false

/-! Static price dependencies of the two implemented program interpreters.
Execution fields are irrelevant to the static budget, while the existing
source soundness theorems connect that budget to actual execution work.
Dropping an unused record field is not assuming its execution is free. -/
namespace Cryptopals.CurveArithmeticProgramDependency

open CurveArithmeticPowerModel

theorem height_instruction_price_congr {O S : Type}
    (first second : SEAHeightProgram.Arithmetic O S)
    (prices : first.price = second.price) (widths : SEAHeightProgram.Widths)
    (instruction : SEAHeightProgram.Instruction O) :
    SEAHeightProgram.instructionPrice first widths instruction =
      SEAHeightProgram.instructionPrice second widths instruction := by
  unfold SEAHeightProgram.instructionPrice
  rw [prices]

theorem height_propagation_congr {O S : Type}
    (first second : SEAHeightProgram.Arithmetic O S)
    (heights : first.height = second.height)
    (code : List (SEAHeightProgram.Instruction O)) (next : Nat)
    (widths : SEAHeightProgram.Widths) :
    SEAHeightProgram.propagate first code next widths =
      SEAHeightProgram.propagate second code next widths := by
  induction code generalizing next widths with
  | nil => rfl
  | cons instruction rest ih =>
      simp only [SEAHeightProgram.propagate, SEAHeightProgram.instructionHeight]
      rw [heights, ih]

theorem height_budget_congr {O S : Type}
    (first second : SEAHeightProgram.Arithmetic O S)
    (heights : first.height = second.height) (prices : first.price = second.price)
    (code : List (SEAHeightProgram.Instruction O)) (next : Nat)
    (widths : SEAHeightProgram.Widths) :
    SEAHeightProgram.budget first code next widths =
      SEAHeightProgram.budget second code next widths := by
  induction code generalizing next widths with
  | nil => rfl
  | cons instruction rest ih =>
      simp only [SEAHeightProgram.budget, SEAHeightProgram.instructionHeight,
        SEAHeightProgram.instructionPrice]
      rw [heights, prices, ih]

theorem height_execute_irrelevant {O S : Type}
    (ops : SEAHeightProgram.Arithmetic O S)
    (execute : O → Int → Int → SEAStateResult.Action Int S)
    (code : List (SEAHeightProgram.Instruction O)) (next : Nat)
    (widths : SEAHeightProgram.Widths) :
    SEAHeightProgram.budget {ops with execute := execute} code next widths =
      SEAHeightProgram.budget ops code next widths :=
  height_budget_congr {ops with execute := execute} ops rfl rfl code next widths

theorem classic_height_projection (host : Bool) (p bits rows columns : Nat) (input : List (List Int)) :
    (SEAClassicRawWork.arithmetic host p bits rows columns input).height = SEAClassicRawWork.height p := rfl

theorem classic_price_projection (host : Bool) (p bits rows columns : Nat) (input : List (List Int)) :
    (SEAClassicRawWork.arithmetic host p bits rows columns input).price = SEAClassicRawWork.price p bits rows columns := rfl

theorem classic_budget_execute_independent (firstHost secondHost : Bool) (p bits rows columns : Nat)
    (firstInput secondInput : List (List Int))
    (code : List (SEAHeightProgram.Instruction SEAClassicRawWork.Operation))
    (next : Nat) (widths : SEAHeightProgram.Widths) :
    SEAHeightProgram.budget (SEAClassicRawWork.arithmetic firstHost p bits rows columns firstInput) code next widths =
      SEAHeightProgram.budget (SEAClassicRawWork.arithmetic secondHost p bits rows columns secondInput) code next widths :=
  height_budget_congr
    (SEAClassicRawWork.arithmetic firstHost p bits rows columns firstInput)
    (SEAClassicRawWork.arithmetic secondHost p bits rows columns secondInput)
    rfl rfl code next widths

theorem instruction_price_congr (first second : SEAProgramWork.Prices)
    (constants : first.constant = second.constant)
    (unary : first.unary = second.unary) (binary : first.binary = second.binary)
    (instruction : SEAProgramWork.Instruction) :
    SEAProgramWork.price first instruction = SEAProgramWork.price second instruction := by
  cases instruction <;> simp only [SEAProgramWork.price, constants, unary, binary]

theorem scalar_instruction_price (p bits rows columns : Nat) (instruction : SEAProgramWork.Instruction) :
    SEAProgramWork.price (SEAScalarTargetWork.prices p bits rows columns) instruction =
      match instruction with
      | .constant value => (SEAFieldTangentWork.prices p).constant value
      | .unary operation _ => match operation with
        | .neg => (SEAFieldTangentWork.prices p).neg
        | .power exponent => (SEAFieldTangentWork.prices p).power exponent
        | .inverse | .guard => 0
      | .binary operation _ _ => match operation with
        | .add => (SEAFieldTangentWork.prices p).add
        | .sub => (SEAFieldTangentWork.prices p).sub
        | .mul => (SEAFieldTangentWork.prices p).mul
        | .div => (SEAFieldTangentWork.prices p).div
        | .partialDerivative dx dy => SEAElkiesPartialWork.budget true p bits p.size p.size rows columns dx dy := by
  cases instruction <;> rfl

theorem regular_scalar_instruction_price (p bits rows columns : Nat) (instruction : SEAProgramWork.Instruction) :
    SEAProgramWork.price (SEARegularScalarInstance.prices p bits rows columns) instruction =
      match instruction with
      | .constant value => (SEAScalarTargetWork.prices p bits rows columns).constant value
      | .unary operation _ => match operation with
        | .inverse => SEAFieldInverseWork.budget p p.size
        | .guard => SEARegularScalarInstance.guardBudget p
        | operation => (SEAScalarTargetWork.prices p bits rows columns).unary operation
      | .binary operation _ _ => (SEAScalarTargetWork.prices p bits rows columns).binary operation := by
  cases instruction <;> rfl

theorem regular_jet_instruction_price (p bits rows columns : Nat) (instruction : SEAProgramWork.Instruction) :
    SEAProgramWork.price (SEARegularJetInstance.prices p bits rows columns) instruction =
      match instruction with
      | .constant value => (SEAFieldTangentWork.prices p).constant value + (SEAFieldTangentWork.prices p).constant 0 + 2
      | .unary operation _ => match operation with
        | .neg => 2*(SEAFieldTangentWork.prices p).neg+2
        | .power exponent => SEATangentWork.exponentBudget (SEAFieldTangentWork.prices p) exponent
        | .inverse | .guard => 0
      | .binary operation _ _ => match operation with
        | .add => 2*(SEAFieldTangentWork.prices p).add+2
        | .sub => 2*(SEAFieldTangentWork.prices p).sub+2
        | .mul => 3*(SEAFieldTangentWork.prices p).mul+(SEAFieldTangentWork.prices p).add+4
        | .div => 2*(SEAFieldTangentWork.prices p).div+(SEAFieldTangentWork.prices p).mul+(SEAFieldTangentWork.prices p).sub+4
        | .partialDerivative dx dy => SEATangentPartialWork.budget p bits rows columns dx dy := by
  cases instruction <;> rfl

theorem quotient_instruction_price (height width bits rows columns : Nat) (instruction : SEAProgramWork.Instruction) :
    SEAProgramWork.price (CurveQuotientTargetInputPrices.prices height width bits rows columns) instruction =
      match instruction with
      | .constant value => CurveQuotientTargetInputPrices.constantPrice height value.natAbs.size width
      | .unary operation _ => match operation with
        | .neg => SchoofCanonicalNegationWork.budget height width
        | .power exponent => CurveAtkinQuotientInputPrices.powerPrice height width exponent.size
        | .inverse | .guard => 0
      | .binary operation _ _ => match operation with
        | .add => CurveQuotientTargetInputPrices.addPrice height width
        | .sub => CurveQuotientTargetInputPrices.subPrice height width
        | .mul => CurveAtkinQuotientInputPrices.productPrice height width
        | .div => CurveQuotientTargetInputPrices.divisionPrice height width
        | .partialDerivative dx dy => CurveQuotientTargetInputPrices.partialPrice height width bits rows columns dx dy := by
  cases instruction <;> rfl

theorem program_budget_eq_sum (prices : SEAProgramWork.Prices)
    (code : List SEAProgramWork.Instruction) :
    SEAProgramWork.budget prices code = (code.map (SEAProgramWork.price prices)).sum + code.length := by
  induction code with
  | nil => rfl
  | cons instruction rest ih =>
      simp only [SEAProgramWork.budget, List.map_cons, List.sum_cons, List.length_cons, ih]
      omega

theorem program_polynomial_bound (prices : SEAProgramWork.Prices)
    (code : List SEAProgramWork.Instruction) (size count unit countDegree unitDegree : Nat)
    (length : Bounded code.length size count countDegree)
    (primitive : ∀ instruction ∈ code,
      Bounded (SEAProgramWork.price prices instruction) size unit unitDegree) :
    Bounded (SEAProgramWork.budget prices code) size (count*unit+count)
      (max (countDegree+unitDegree) countDegree) := by
  rw [program_budget_eq_sum]
  exact add _ _ size (count*unit) count (countDegree+unitDegree) countDegree
    (loop_bound code (SEAProgramWork.price prices) size count unit countDegree unitDegree length primitive) length

end Cryptopals.CurveArithmeticProgramDependency
