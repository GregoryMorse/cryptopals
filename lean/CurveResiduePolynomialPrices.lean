import SEAElkiesFixedRootWork
import SEAElkiesRootExtractionWork

set_option autoImplicit false
set_option Elab.async false

/-! Polynomial operand-envelope prices used by the original residue
routines. Long division has a count-minus-degree loop bound: increasing
the modulus degree is not assumed to increase that budget. Instead the
actual subtraction is bounded by the supplied input-width envelope. -/
namespace Cryptopals.CurveResiduePolynomialPrices

theorem inverse_mono (bits cap : Nat) (within : bits ≤ cap) :
    EuclidInverseWork.inverseBudget bits ≤ EuclidInverseWork.inverseBudget cap := by
  unfold EuclidInverseWork.inverseBudget EuclidInverseWork.budget EuclidInverseWork.roundBudget
  gcongr

theorem per_row_mono (bits degree bitsCap degreeCap : Nat) (height : bits ≤ bitsCap) (width : degree ≤ degreeCap) :
    SchoofDivisionLoopWork.perRowBudget bits degree ≤ SchoofDivisionLoopWork.perRowBudget bitsCap degreeCap := by
  unfold SchoofDivisionLoopWork.perRowBudget SchoofSubtractionRowWork.factorBudget SchoofSubtractionRowWork.updateBudget
  gcongr

theorem gcd_division_mono (bits input width bitsCap inputCap widthCap : Nat)
    (height : bits ≤ bitsCap) (raw : input ≤ inputCap) (length : width ≤ widthCap) :
    SEAKernelGcdLoopWork.divisionBudget bits input width ≤ SEAKernelGcdLoopWork.divisionBudget bitsCap inputCap widthCap := by
  have row := per_row_mono bits width bitsCap widthCap height length
  have inverse := inverse_mono bits bitsCap height
  unfold SEAKernelGcdLoopWork.divisionBudget
  gcongr

theorem division_bound (bits input count degree bitsCap inputCap widthCap : Nat)
    (height : bits ≤ bitsCap) (raw : input ≤ inputCap) (length : count ≤ widthCap) (modulus : degree ≤ widthCap) :
    SchoofDivisionWrapperWork.budget bits input count degree ≤ SEAKernelGcdLoopWork.divisionBudget bitsCap inputCap widthCap := by
  have row := per_row_mono bits degree bitsCap widthCap height modulus
  have iterations : count-degree ≤ widthCap := (Nat.sub_le count degree).trans length
  have inverse := inverse_mono bits bitsCap height
  unfold SchoofDivisionWrapperWork.budget SEAKernelGcdLoopWork.divisionBudget
  gcongr

theorem multiplication_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofPolynomialArithmeticWork.multiplicationBudget bits width ≤
      SchoofPolynomialArithmeticWork.multiplicationBudget bitsCap widthCap := by
  have index := Nat.size_le_size length
  have convolution : SchoofPolynomialArithmeticWork.convolutionBits bits width ≤
      SchoofPolynomialArithmeticWork.convolutionBits bitsCap widthCap := by
    unfold SchoofPolynomialArithmeticWork.convolutionBits
    omega
  have unit := SchoofPolynomialArithmeticWork.unit_monotone _ _ convolution
  unfold SchoofPolynomialArithmeticWork.multiplicationBudget
  dsimp only
  gcongr

theorem trim_mono (width bits widthCap bitsCap : Nat) (length : width ≤ widthCap) (height : bits ≤ bitsCap) :
    SEAEtaTrimWork.budget width bits ≤ SEAEtaTrimWork.budget widthCap bitsCap := by
  have indices := Nat.size_le_size length
  unfold SEAEtaTrimWork.budget SEAEtaTrimWork.stepBudget SEAEtaTrimWork.copyBudget SEAEtaTrimWork.unitBound
  gcongr

def productPrice (bits width : Nat) : Nat :=
  SchoofPolynomialArithmeticWork.multiplicationBudget bits width+
    SEAKernelGcdLoopWork.divisionBudget bits bits (2*width)+2

theorem reference_product_bound (bits degree width bitsCap widthCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ 2*widthCap) (length : width ≤ widthCap) :
    SchoofReferenceProductWork.budget bits degree width ≤ productPrice bitsCap widthCap := by
  have multiply := multiplication_mono bits width bitsCap widthCap height length
  have divided := division_bound bits bits (2*width) degree bitsCap bitsCap (2*widthCap)
    height height (by omega) modulus
  unfold SchoofReferenceProductWork.budget productPrice
  omega

theorem binary_control_mono (bits cap : Nat) (within : bits ≤ cap) :
    SchoofBinaryPowerWork.bitBudget bits ≤ SchoofBinaryPowerWork.bitBudget cap := by
  unfold SchoofBinaryPowerWork.bitBudget
  gcongr

def powerPrice (bits width exponentBits : Nat) : Nat :=
  exponentBits*(2*productPrice bits width+SchoofBinaryPowerWork.bitBudget exponentBits)+(exponentBits+1)^2+3

theorem reference_power_bound (bits degree width exponentBits bitsCap widthCap exponentCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ 2*widthCap) (length : width ≤ widthCap) (exponent : exponentBits ≤ exponentCap) :
    SchoofReferencePowerWork.budget bits degree width exponentBits ≤ powerPrice bitsCap widthCap exponentCap := by
  have product := reference_product_bound bits degree width bitsCap widthCap height modulus length
  have control := binary_control_mono exponentBits exponentCap exponent
  unfold SchoofReferencePowerWork.budget powerPrice
  gcongr

theorem fixed_add_mono (p width cap : Nat) (within : width ≤ cap) :
    SEAElkiesFixedAddWork.budget p width ≤ SEAElkiesFixedAddWork.budget p cap := by
  have indices : SEAElkiesFixedAddWork.indexUnit width ≤ SEAElkiesFixedAddWork.indexUnit cap := by
    have index := Nat.size_le_size within
    unfold SEAElkiesFixedAddWork.indexUnit
    gcongr
  have trimmed := trim_mono width p.size cap p.size within (Nat.le_refl _)
  unfold SEAElkiesFixedAddWork.budget SEAElkiesFixedAddWork.cellBudget
    SEAElkiesFixedAddWork.controlBudget SEAElkiesFixedAddWork.headerBudget
  gcongr

theorem fixed_gcd_mono (p width cap : Nat) (within : width ≤ cap) :
    SEAElkiesFixedGcdWork.budget p width ≤ SEAElkiesFixedGcdWork.budget p cap := by
  have divide := gcd_division_mono p.size p.size width p.size p.size cap (Nat.le_refl _) (Nat.le_refl _) within
  have multiply := multiplication_mono p.size width p.size cap (Nat.le_refl _) within
  unfold SEAElkiesFixedGcdWork.budget
  gcongr

theorem extraction_mono (csharp : Bool) (p width cap : Nat) (within : width ≤ cap) :
    SEAElkiesRootExtractionWork.budget csharp p width ≤ SEAElkiesRootExtractionWork.budget csharp p cap := by
  have indices := Nat.size_le_size within
  unfold SEAElkiesRootExtractionWork.budget SEAElkiesRootExtractionWork.headerBudget
  gcongr

end Cryptopals.CurveResiduePolynomialPrices
