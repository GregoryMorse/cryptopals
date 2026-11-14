import CurveElkiesParentInputPrices
import SEAAtkinDegreeWork

set_option autoImplicit false
set_option Elab.async false

/-! Host-independent original-width envelopes for Atkin quotient powers
and mutable-cache composition. Both manual long division and the actual
fast-reducer switch are bounded separately before taking their maximum. -/
namespace Cryptopals.CurveAtkinQuotientInputPrices

def reductionPrice (height input width : Nat) : Nat :=
  max (SEAKernelGcdLoopWork.divisionBudget height input width)
    (CurveReductionInputPrices.dispatchPrice height input width width (2*width))+2

theorem reduction_bound (host : Bool) (bits input count degree limit bitsCap inputCap widthCap : Nat)
    (height : bits ≤ bitsCap) (raw : input ≤ inputCap) (cells : count ≤ widthCap)
    (modulus : degree ≤ widthCap) (space : limit ≤ 2*widthCap) :
    SEAQuotientReductionWork.budget host bits input count degree limit ≤ reductionPrice bitsCap inputCap widthCap := by
  have divided := CurveResiduePolynomialPrices.division_bound bits input count degree bitsCap inputCap widthCap height raw cells modulus
  have dispatched := CurveReductionInputPrices.dispatch_bound bits input count degree limit bitsCap inputCap widthCap widthCap (2*widthCap)
    height raw cells modulus space
  have left := Nat.le_max_left (SEAKernelGcdLoopWork.divisionBudget bitsCap inputCap widthCap)
    (CurveReductionInputPrices.dispatchPrice bitsCap inputCap widthCap widthCap (2*widthCap))
  have right := Nat.le_max_right (SEAKernelGcdLoopWork.divisionBudget bitsCap inputCap widthCap)
    (CurveReductionInputPrices.dispatchPrice bitsCap inputCap widthCap widthCap (2*widthCap))
  cases host
  · change SchoofReductionDispatchWork.budget bits input count degree limit+2 ≤ _
    exact Nat.add_le_add_right (dispatched.trans right) 2
  · change SchoofDivisionWrapperWork.budget bits input count degree+2 ≤ _
    exact Nat.add_le_add_right (divided.trans left) 2

def productPrice (height width : Nat) : Nat :=
  SchoofPolynomialArithmeticWork.multiplicationBudget height width+
    reductionPrice height (SchoofPolynomialArithmeticWork.convolutionBits height width) (2*width)+2

theorem product_bound (host : Bool) (bits degree width bitsCap widthCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SEAQuotientProductWork.budget host bits degree width ≤ productPrice bitsCap widthCap := by
  have multiplied := CurveResiduePolynomialPrices.multiplication_mono bits width bitsCap widthCap height length
  have convolution := CurveReductionInputPrices.convolution_mono bits width bitsCap widthCap height length
  have reduced := reduction_bound host bits _ (2*width) degree (2*width) bitsCap _ (2*widthCap)
    height convolution (by omega) (by omega) (by omega)
  unfold SEAQuotientProductWork.budget productPrice
  omega

def powerPrice (height width exponent : Nat) : Nat :=
  exponent*(2*productPrice height width+SchoofBinaryPowerWork.bitBudget exponent)+(exponent+1)^2+3

theorem power_bound (host : Bool) (bits degree width exponent bitsCap widthCap exponentCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) (steps : exponent ≤ exponentCap) :
    SEAQuotientPowerWork.budget host bits degree width exponent ≤ powerPrice bitsCap widthCap exponentCap := by
  have products := product_bound host bits degree width bitsCap widthCap height modulus length
  have control := CurveResiduePolynomialPrices.binary_control_mono exponent exponentCap steps
  unfold SEAQuotientPowerWork.budget powerPrice
  gcongr

theorem sum_prepare_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofModularSumWork.preparationBudget bits width ≤ SchoofModularSumWork.preparationBudget bitsCap widthCap := by
  unfold SchoofModularSumWork.preparationBudget
  gcongr

def csharpCellPrice (height width : Nat) : Nat :=
  SchoofPolynomialArithmeticWork.multiplicationBudget height width+
    SchoofModularSumWork.preparationBudget height (2*width)+reductionPrice height (height+1) (2*width)+(2*height+1)^2+6

def pythonCellPrice (height width : Nat) : Nat :=
  CurveReductionInputPrices.productPrice height width+CurveQuotientQueryInputPrices.sumPrice height width+(2*height+1)^2+6

def cellPrice (height width : Nat) : Nat := max (csharpCellPrice height width) (pythonCellPrice height width)

theorem cell_bound (host : Bool) (bits degree width bitsCap widthCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SEAAtkinComposeCellWork.budget host bits degree width ≤ cellPrice bitsCap widthCap := by
  have multiplied := CurveResiduePolynomialPrices.multiplication_mono bits width bitsCap widthCap height length
  have prepared := sum_prepare_mono bits (2*width) bitsCap (2*widthCap) height (by omega)
  have reduced := reduction_bound true bits (bits+1) (2*width) degree (2*width) bitsCap (bitsCap+1) (2*widthCap)
    height (by omega) (by omega) (by omega) (by omega)
  have pythonProduct := CurveReductionInputPrices.product_bound bits degree width bitsCap widthCap height modulus length
  have pythonSum := CurveQuotientQueryInputPrices.sum_bound bits degree width bitsCap widthCap height modulus length
  have scalar : (2*bits+1)^2 ≤ (2*bitsCap+1)^2 := by gcongr
  cases host
  · change SEAAtkinComposeCellWork.pythonBudget bits degree width ≤ _
    have own : SEAAtkinComposeCellWork.pythonBudget bits degree width ≤ pythonCellPrice bitsCap widthCap := by
      unfold SEAAtkinComposeCellWork.pythonBudget pythonCellPrice
      omega
    exact own.trans (Nat.le_max_right _ _)
  · change SEAAtkinComposeCellWork.csharpBudget bits degree width ≤ _
    have own : SEAAtkinComposeCellWork.csharpBudget bits degree width ≤ csharpCellPrice bitsCap widthCap := by
      unfold SEAAtkinComposeCellWork.csharpBudget csharpCellPrice
      omega
    exact own.trans (Nat.le_max_left _ _)

def composePrice (height width count : Nat) : Nat := count*(cellPrice height width+2)+1+2*count+3

theorem compose_bound (host : Bool) (bits degree width count bitsCap widthCap countCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) (rows : count ≤ countCap) :
    SEAAtkinComposeWork.budget host bits degree width count ≤ composePrice bitsCap widthCap countCap := by
  have cell := cell_bound host bits degree width bitsCap widthCap height modulus length
  unfold SEAAtkinComposeWork.budget composePrice
  gcongr

theorem construction_mono (bits degree bitsCap degreeCap : Nat) (height : bits ≤ bitsCap) (width : degree ≤ degreeCap) :
    SEAQuotientConstructionWork.budget bits degree ≤ SEAQuotientConstructionWork.budget bitsCap degreeCap := by
  have inverse := CurveDivisionInputPrices.inverse_mono bits bitsCap height
  unfold SEAQuotientConstructionWork.budget SchoofModulusConstructionWork.budget
  simp only [Bool.false_eq_true, ite_false]
  unfold SchoofModulusConstructionWork.mapBudget
  gcongr

def seedPrice (height width : Nat) : Nat :=
  SEAQuotientConstructionWork.budget height width+powerPrice height width height+4

theorem seed_bound (host : Bool) (p degree widthCap : Nat) (width : degree ≤ widthCap) :
    SEAAtkinFrobeniusSeedWork.budget host p degree ≤ seedPrice p.size widthCap := by
  have constructed := construction_mono p.size degree p.size widthCap (Nat.le_refl _) width
  have powered := power_bound host p.size degree degree p.size p.size widthCap p.size (Nat.le_refl _) width width (Nat.le_refl _)
  unfold SEAAtkinFrobeniusSeedWork.budget seedPrice
  omega

end Cryptopals.CurveAtkinQuotientInputPrices
