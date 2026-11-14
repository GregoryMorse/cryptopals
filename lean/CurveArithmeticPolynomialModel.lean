import CurveArithmeticScalarModel
import SchoofDivisionPrimitiveWork
import SEAKernelGcdLoopWork
import SchoofBinaryPowerWork

set_option autoImplicit false
set_option Elab.async false

/-! Ordinary manual polynomial primitives in a common operand-bit and
buffer-width envelope. The guarded Karatsuba implementation retains its
proved conservative quadratic-width envelope; no FFT exponent is assumed.
Raw normalization, noncanonical first division and rejection stay paid. -/
namespace Cryptopals.CurveArithmeticPolynomialModel

theorem size_le_value (value : Nat) : value.size ≤ value := Nat.size_le.mpr Nat.lt_two_pow_self

theorem normalization_bound (input height width size : Nat) (raw : input ≤ size) (field : height ≤ size) (length : width ≤ size) :
    SchoofDivisionPrimitiveWork.normalizeBudget input height width ≤ 12*(size+1)^3 := by
  have bound : SchoofDivisionPrimitiveWork.normalizeBudget input height width ≤
      size*((size+size+1)^2+2)+2*size+4 := by
    unfold SchoofDivisionPrimitiveWork.normalizeBudget
    gcongr
  nlinarith [Nat.zero_le (size^3)]

theorem negation_bound (height width size : Nat) (field : height ≤ size) (length : width ≤ size) :
    SchoofPolynomialArithmeticWork.negBudget height width ≤ 15*(size+1)^3 := by
  have bound : SchoofPolynomialArithmeticWork.negBudget height width ≤ size*((size+2)^2+(2*size+1)^2+5)+2 := by
    unfold SchoofPolynomialArithmeticWork.negBudget
    gcongr
  nlinarith [Nat.zero_le (size^3)]

theorem addition_bound (height width size : Nat) (field : height ≤ size) (length : width ≤ size) :
    SchoofPolynomialArithmeticWork.addBudget height width ≤ 16*(size+1)^3 := by
  have bound : SchoofPolynomialArithmeticWork.addBudget height width ≤ size*((2*size+1)^2+(2*size+2)^2+6)+2 := by
    unfold SchoofPolynomialArithmeticWork.addBudget
    gcongr
  nlinarith [Nat.zero_le (size^3)]

theorem difference_bound (height width size : Nat) (field : height ≤ size) (length : width ≤ size) :
    SchoofDivisionPrimitiveWork.differenceBudget height width ≤ 35*(size+1)^3 := by
  have neg := negation_bound height width size field length
  have add := addition_bound height width size field length
  unfold SchoofDivisionPrimitiveWork.differenceBudget
  nlinarith [Nat.zero_le (size^3)]

theorem convolution_bits (height width size : Nat) (field : height ≤ size) (length : width ≤ size) :
    SchoofPolynomialArithmeticWork.convolutionBits height width ≤ 7*(size+1) := by
  have bits := (size_le_value width).trans length
  unfold SchoofPolynomialArithmeticWork.convolutionBits
  omega

theorem karatsuba_unit_bound (bits size : Nat) (within : bits ≤ size) :
    SchoofKaratsubaNodeWork.unit bits ≤ 14*(size+1)^2 := by
  have bound : SchoofKaratsubaNodeWork.unit bits ≤ (2*(2*size+1)^2+5)+1 := by
    unfold SchoofKaratsubaNodeWork.unit SchoofSchoolbookWork.updateBudget
    gcongr
  nlinarith

theorem multiplication_bound (height width size : Nat) (field : height ≤ size) (length : width ≤ size) :
    SchoofPolynomialArithmeticWork.multiplicationBudget height width ≤ 30000*(size+1)^4 := by
  let bits := SchoofPolynomialArithmeticWork.convolutionBits height width
  have bitBound : bits ≤ 7*(size+1) := convolution_bits height width size field length
  have unit : SchoofKaratsubaNodeWork.unit bits ≤ 456*(size+1)^2 := by
    have linear : 2*bits+1 ≤ 15*(size+1) := by omega
    have square := Nat.pow_le_pow_left linear 2
    unfold SchoofKaratsubaNodeWork.unit SchoofSchoolbookWork.updateBudget
    nlinarith
  have normalization : (bits+height+1)^2+2 ≤ 66*(size+1)^2 := by
    have linear : bits+height+1 ≤ 8*(size+1) := by omega
    have square := Nat.pow_le_pow_left linear 2
    nlinarith
  have bound : SchoofPolynomialArithmeticWork.multiplicationBudget height width ≤
      64*(size+1)^2*(456*(size+1)^2)+(2*size)*(66*(size+1)^2)+1 := by
    change 64*(width+1)^2*SchoofKaratsubaNodeWork.unit bits+(2*width)*((bits+height+1)^2+2)+1 ≤ _
    gcongr
  nlinarith [Nat.zero_le (size^4),Nat.zero_le (size^3)]

theorem normalized_multiply_bound (height width size : Nat) (field : height ≤ size) (length : width ≤ size) :
    SchoofDivisionPrimitiveWork.multiplyBudget height width ≤ 30002*(size+1)^4 := by
  have product := multiplication_bound height width size field length
  unfold SchoofDivisionPrimitiveWork.multiplyBudget
  have one := CurveArithmeticPowerModel.power_degree_mono size 0 4 (by decide)
  simp only [pow_zero] at one
  omega

theorem subtraction_row_bound (bits size : Nat) (within : bits ≤ size) :
    SchoofSubtractionRowWork.updateBudget bits ≤ 29*(size+1)^2 := by
  have bound : SchoofSubtractionRowWork.updateBudget bits ≤ (2*size+1)^2+2*(3*size+1)^2+7 := by
    unfold SchoofSubtractionRowWork.updateBudget
    gcongr
  nlinarith

theorem factor_bound (bits size : Nat) (within : bits ≤ size) :
    SchoofSubtractionRowWork.factorBudget bits ≤ 17*(size+1)^2 := by
  have bound : SchoofSubtractionRowWork.factorBudget bits ≤ (2*size+1)^2+(3*size+1)^2+4 := by
    unfold SchoofSubtractionRowWork.factorBudget
    gcongr
  nlinarith

theorem division_row_bound (bits degree size : Nat) (field : bits ≤ size) (length : degree ≤ size) :
    SchoofDivisionLoopWork.perRowBudget bits degree ≤ 54*(size+1)^3 := by
  have factor := factor_bound bits size field
  have cell := subtraction_row_bound bits size field
  have bound : SchoofDivisionLoopWork.perRowBudget bits degree ≤
      17*(size+1)^2+(size+1)*(29*(size+1)^2)+8 := by
    unfold SchoofDivisionLoopWork.perRowBudget
    gcongr
  nlinarith [Nat.zero_le (size^3)]

theorem division_bound (height input width size : Nat) (field : height ≤ size) (raw : input ≤ size) (length : width ≤ size) :
    SEAKernelGcdLoopWork.divisionBudget height input width ≤ 200*(size+1)^4 := by
  have row := division_row_bound height width size field length
  have inverse := CurveArithmeticScalarModel.inverse_wrapper_bound height size field
  have inner : (input+height+1)^2+2+(2*height+1)^2+2+4 ≤ 16*(size+1)^2 := by
    have first := Nat.pow_le_pow_left (show input+height+1 ≤ 2*size+1 by omega) 2
    have second := Nat.pow_le_pow_left (show 2*height+1 ≤ 2*size+1 by omega) 2
    nlinarith
  have bound : SEAKernelGcdLoopWork.divisionBudget height input width ≤
      size*(54*(size+1)^3)+size*(16*(size+1)^2)+108*(size+1)^3+9 := by
    unfold SEAKernelGcdLoopWork.divisionBudget
    gcongr
  nlinarith [Nat.zero_le (size^4),Nat.zero_le (size^3)]

theorem gcd_bound (height input width count size : Nat) (field : height ≤ size) (raw : input ≤ size)
    (length : width ≤ size) (rows : count ≤ size) :
    SEAKernelGcdLoopWork.budget height input width count ≤ 203*(size+1)^5 := by
  have divided := division_bound height input width size field raw length
  have bound : SEAKernelGcdLoopWork.budget height input width count ≤ size*(200*(size+1)^4+2)+1 := by
    unfold SEAKernelGcdLoopWork.budget
    gcongr
  nlinarith [Nat.zero_le (size^5),Nat.zero_le (size^4)]

theorem binary_control_bound (bits size : Nat) (within : bits ≤ size) :
    SchoofBinaryPowerWork.bitBudget bits ≤ 21*(size+1)^2 := by
  have bound : SchoofBinaryPowerWork.bitBudget bits ≤ (size+1)^2+(size+3)^2+(size+2)^2+size+6 := by
    unfold SchoofBinaryPowerWork.bitBudget
    gcongr
  nlinarith

theorem actual_signed_product (host : Bool) (p height width size : Nat) (within : p < 2^height)
    (left right : List Int) (hl : SchoofSignedProductWork.Bounded height width left)
    (hr : SchoofSignedProductWork.Bounded height width right) (field : height ≤ size) (length : width ≤ size) :
    SchoofNewtonStepWork.productCost host p left right ≤ 30000*(size+1)^4 :=
  (SchoofSignedProductWork.product_cost_bound host p height width within left right hl hr).trans
    (multiplication_bound height width size field length)

theorem actual_normalization (p input height width size : Nat) (within : p < 2^height)
    (values : List Int) (bounded : SchoofSignedProductWork.Bounded input width values)
    (raw : input ≤ size) (field : height ≤ size) (length : width ≤ size) :
    SchoofDivisionPrimitiveWork.normalizeCost p values ≤ 12*(size+1)^3 :=
  (SchoofDivisionPrimitiveWork.normalize_cost_bound p input height width within values bounded).trans
    (normalization_bound input height width size raw field length)

end Cryptopals.CurveArithmeticPolynomialModel
