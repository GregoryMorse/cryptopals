import CurveAtkinCandidateInputPrices
import SEAAtkinWholeTargetWork

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000
set_option maxRecDepth 10000

/-! Whole-quotient generic target prices, retaining raw falling factors
and every source register operation. The eta scale is bounded by its
proved finite source layouts; no monotonicity of 12/s is assumed. -/
namespace Cryptopals.CurveQuotientTargetInputPrices

open SEAProgramWork

theorem reduction_input_mono (height input cap width : Nat) (within : input ≤ cap) :
    CurveAtkinQuotientInputPrices.reductionPrice height input width ≤ CurveAtkinQuotientInputPrices.reductionPrice height cap width := by
  have divided := CurveResiduePolynomialPrices.gcd_division_mono height input width height cap width
    (Nat.le_refl _) within (Nat.le_refl _)
  have fast := CurveReductionInputPrices.fast_mono height input width (2*width) height cap width (2*width)
    (Nat.le_refl _) within (Nat.le_refl _) (Nat.le_refl _)
  have long : CurveReductionInputPrices.longPrice height input width width ≤ CurveReductionInputPrices.longPrice height cap width width := by
    unfold CurveReductionInputPrices.longPrice
    gcongr
  have dispatch : CurveReductionInputPrices.dispatchPrice height input width width (2*width) ≤
      CurveReductionInputPrices.dispatchPrice height cap width width (2*width) := by
    unfold CurveReductionInputPrices.dispatchPrice
    omega
  unfold CurveAtkinQuotientInputPrices.reductionPrice
  exact Nat.add_le_add_right (max_le_max divided dispatch) 2

def constantPrice (height input width : Nat) : Nat :=
  CurveAtkinQuotientInputPrices.reductionPrice height input (max 1 width)+1

theorem constant_bound (host : Bool) (height degree input width inputCap : Nat)
    (length : degree ≤ width) (raw : input ≤ inputCap) :
    SEAQuotientConstantWork.budget host height input degree degree ≤ constantPrice height inputCap width := by
  have reduced := CurveAtkinQuotientInputPrices.reduction_bound host height input 1 degree (2*degree)
    height inputCap (max 1 width) (Nat.le_refl _) raw (Nat.le_max_left _ _)
    (length.trans (Nat.le_max_right _ _)) (by omega)
  unfold SEAQuotientConstantWork.budget constantPrice
  omega

theorem constant_mono (height input cap width : Nat) (within : input ≤ cap) :
    constantPrice height input width ≤ constantPrice height cap width :=
  Nat.add_le_add_right (reduction_input_mono height input cap (max 1 width) within) 1

def addPrice (height width : Nat) : Nat :=
  SchoofModularSumWork.preparationBudget height width+
    CurveAtkinQuotientInputPrices.reductionPrice height (height+1) width+2

theorem add_bound (host : Bool) (height degree width : Nat) (length : degree ≤ width) :
    SEAQuotientSumWork.addBudget host height degree degree ≤ addPrice height width := by
  have prepare := CurveAtkinQuotientInputPrices.sum_prepare_mono height degree height width (Nat.le_refl _) length
  have reduced := CurveAtkinQuotientInputPrices.reduction_bound host height (height+1) degree degree (2*degree)
    height (height+1) width (Nat.le_refl _) (Nat.le_refl _) length length (by omega)
  unfold SEAQuotientSumWork.addBudget addPrice
  omega

def subPrice (height width : Nat) : Nat := SchoofCanonicalNegationWork.budget height width+addPrice height width+2

theorem sub_bound (host : Bool) (height degree width : Nat) (length : degree ≤ width) :
    SEAQuotientSumWork.subBudget host height degree degree ≤ subPrice height width := by
  have negative := CurveQuotientQueryInputPrices.negation_mono height degree height width (Nat.le_refl _) length
  have added := add_bound host height degree width length
  unfold SEAQuotientSumWork.subBudget subPrice
  omega

def divisionPrice (height width : Nat) : Nat :=
  SchoofNormInverseWork.budget height width+CurveAtkinQuotientInputPrices.productPrice height width+2

theorem division_bound (host : Bool) (height degree width : Nat) (length : degree ≤ width) :
    SEAQuotientDivisionWork.budget host height degree degree ≤ divisionPrice height width := by
  have inverse := CurveQuotientQueryInputPrices.norm_inverse_mono height degree height width (Nat.le_refl _) length
  have product := CurveAtkinQuotientInputPrices.product_bound host height degree degree height width (Nat.le_refl _) length length
  unfold SEAQuotientDivisionWork.budget divisionPrice
  omega

def sparsePrices (height width constantBits exponentBits : Nat) : SEASparsePartialCore.Prices where
  constant := constantPrice height constantBits width
  add := addPrice height width
  mul := CurveAtkinQuotientInputPrices.productPrice height width
  power := CurveAtkinQuotientInputPrices.powerPrice height width exponentBits

def partialPrice (height width bits rows columns dx dy : Nat) : Nat :=
  SEASparsePartialWork.budget
    (sparsePrices height width (SEASparsePartialCore.coefficientHeight bits rows columns dx dy)
      (SEASparsePartialCore.exponentBits rows columns)) bits rows columns dx dy

theorem partial_bound (host : Bool) (height degree bits rows columns width bitsCap rowCap columnCap dx dy : Nat)
    (length : degree ≤ width) (coefficients : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    SEAQuotientPartialWork.budget host height degree bits rows columns dx dy ≤
      partialPrice height width bitsCap rowCap columnCap dx dy := by
  have scaled := CurvePartialInputPrices.scale_height_mono bits rows columns bitsCap rowCap columnCap dx dy coefficients r c
  have exponents := CurveJetPartialInputPrices.exponent_bits_mono rows columns rowCap columnCap r c
  have constant := constant_bound host height degree _ width _ length scaled
  have added := add_bound host height degree width length
  have multiplied := CurveAtkinQuotientInputPrices.product_bound host height degree degree height width (Nat.le_refl _) length length
  have powered := CurveAtkinQuotientInputPrices.power_bound host height degree degree _ height width _ (Nat.le_refl _) length length exponents
  unfold SEAQuotientPartialWork.budget partialPrice
  exact CurveJetPartialInputPrices.sparse_mono _ _ bits rows columns bitsCap rowCap columnCap dx dy
    constant added multiplied powered coefficients r c

def prices (height width bits rows columns : Nat) : Prices where
  constant := fun n => constantPrice height n.natAbs.size width
  unary := fun op => match op with
    | .neg => SchoofCanonicalNegationWork.budget height width
    | .power n => CurveAtkinQuotientInputPrices.powerPrice height width n.size
    | .inverse | .guard => 0
  binary := fun op => match op with
    | .add => addPrice height width
    | .sub => subPrice height width
    | .mul => CurveAtkinQuotientInputPrices.productPrice height width
    | .div => divisionPrice height width
    | .partialDerivative dx dy => partialPrice height width bits rows columns dx dy

theorem unary_bound (host : Bool) (height degree bits rows columns width bitsCap rowCap columnCap : Nat)
    (length : degree ≤ width) (op : Unary) :
    (SEAQuotientTargetWork.prices host height degree bits rows columns).unary op ≤
      (prices height width bitsCap rowCap columnCap).unary op := by
  cases op with
  | neg => exact CurveQuotientQueryInputPrices.negation_mono height degree height width (Nat.le_refl _) length
  | power n =>
      exact CurveAtkinQuotientInputPrices.power_bound host height degree degree n.size height width n.size
        (Nat.le_refl _) length length (Nat.le_refl _)
  | inverse => exact Nat.le_refl _
  | guard => exact Nat.le_refl _

theorem binary_bound (host : Bool) (height degree bits rows columns width bitsCap rowCap columnCap : Nat)
    (length : degree ≤ width) (coefficients : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) (op : Binary) :
    (SEAQuotientTargetWork.prices host height degree bits rows columns).binary op ≤
      (prices height width bitsCap rowCap columnCap).binary op := by
  cases op with
  | add => exact add_bound host height degree width length
  | sub => exact sub_bound host height degree width length
  | mul => exact CurveAtkinQuotientInputPrices.product_bound host height degree degree height width (Nat.le_refl _) length length
  | div => exact division_bound host height degree width length
  | partialDerivative dx dy => exact partial_bound host height degree bits rows columns width bitsCap rowCap columnCap dx dy length coefficients r c

theorem program_bound (host : Bool) (height degree bits rows columns width bitsCap rowCap columnCap : Nat)
    (length : degree ≤ width) (coefficients : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) (code : List Instruction) :
    SEAProgramWork.budget (SEAQuotientTargetWork.prices host height degree bits rows columns) code ≤
      SEAProgramWork.budget (prices height width bitsCap rowCap columnCap) code :=
  CurveRegularProgramPrices.program_mono _ _
    (fun n => constant_bound host height degree n.natAbs.size width n.natAbs.size length (Nat.le_refl _))
    (fun op => unary_bound host height degree bits rows columns width bitsCap rowCap columnCap length op)
    (fun op => binary_bound host height degree bits rows columns width bitsCap rowCap columnCap length coefficients r c op) code

theorem level_code_mono (height width bits rows columns ell level scale : Nat) (selected : ell ≤ level) :
    SEAProgramWork.budget (prices height width bits rows columns) (SEAGenericTargetProgram.code ell scale) ≤
      SEAProgramWork.budget (prices height width bits rows columns) (SEAGenericTargetProgram.code level scale) := by
  have constant := constant_mono height ell.size level.size width (Nat.size_le_size selected)
  simp only [SEAGenericTargetProgram.code, SEAProgramWork.budget, SEAProgramWork.price]
  dsimp only [prices]
  simp only [Int.natAbs_natCast]
  gcongr

def layoutPrice (height width bits rows columns level : Nat) : Nat :=
  ∑ scale ∈ Finset.range (12+1), SEAProgramWork.budget (prices height width bits rows columns) (SEAGenericTargetProgram.code level scale)

theorem layout_bound (height width bits rows columns ell level scale : Nat)
    (selected : ell ≤ level) (scaleBound : scale ≤ 12) :
    SEAProgramWork.budget (prices height width bits rows columns) (SEAGenericTargetProgram.code ell scale) ≤
      layoutPrice height width bits rows columns level := by
  have sameScale := level_code_mono height width bits rows columns ell level scale selected
  have included : scale ∈ Finset.range (12+1) := Finset.mem_range.mpr (by omega)
  unfold layoutPrice
  apply sameScale.trans
  exact Finset.single_le_sum
    (f := fun index => SEAProgramWork.budget (prices height width bits rows columns) (SEAGenericTargetProgram.code level index))
    (fun _ _ => Nat.zero_le _) included

def targetPrice (height width bits rows columns level input : Nat) : Nat :=
  2*constantPrice height input width+layoutPrice height width bits rows columns level+1+2

theorem target_bound (host : Bool) (p degree bits columns rows ell scale input width bitsCap rowCap columnCap level inputCap : Nat)
    (length : degree ≤ width) (coefficients : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap)
    (selected : ell ≤ level) (scaleBound : scale ≤ 12) (raw : input ≤ inputCap) :
    SEAAtkinWholeTargetWork.bodyBudget host p degree bits columns rows ell scale input ≤
      targetPrice p.size width bitsCap rowCap columnCap level inputCap := by
  have constants := constant_bound host p.size degree input width inputCap length raw
  have program := program_bound host p.size degree bits rows columns width bitsCap rowCap columnCap length coefficients r c
    (SEAGenericTargetProgram.code ell scale)
  have layouts := layout_bound p.size width bitsCap rowCap columnCap ell level scale selected scaleBound
  unfold SEAAtkinWholeTargetWork.bodyBudget SEAAtkinWholeTargetWork.constantBudget SEAGenericTargetProgram.budget targetPrice
  omega

end Cryptopals.CurveQuotientTargetInputPrices
