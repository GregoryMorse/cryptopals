import CurveArithmeticPolynomialModel
import CurveArithmeticSubstitutionModel
import CurveGeneratorSeriesPrices

set_option autoImplicit false
set_option Elab.async false

/-! Executed eta-series primitives, including integer coefficient growth.
Precision and the full series exponent are explicit count parameters.
Binary execution depth is still exponent.size; raw output height is not
incorrectly replaced by field width in the integer-relation route. -/
namespace Cryptopals.CurveArithmeticSeriesModel

open CurveArithmeticPowerModel CurveArithmeticSubstitutionModel

theorem reduction_bound (field input size : Nat) (hf : field ≤ size) (hi : input ≤ size) :
    CurveGeneratorSeriesPrices.reductionPrice field input ≤ 111*(size+1)^2 := by
  have bound : CurveGeneratorSeriesPrices.reductionPrice field input ≤ 4*(2*(size+size+2)+1)^2+11 := by
    unfold CurveGeneratorSeriesPrices.reductionPrice
    gcongr
  nlinarith

theorem dot_bound (bits size : Nat) (within : bits ≤ size) :
    SEASeriesDotWork.stepBudget bits ≤ 28*(size+1)^2 := by
  have bound : SEASeriesDotWork.stepBudget bits ≤ 4*(2*size+1)^2+12 := by
    unfold SEASeriesDotWork.stepBudget
    gcongr
  nlinarith

theorem multiply_width (left right precision size : Nat) (hl : left ≤ size) (hr : right ≤ size) (hp : precision ≤ size) :
    SEASeriesMultiplyWork.width left right precision ≤ 3*size := by
  have bits := (CurveArithmeticPolynomialModel.size_le_value precision).trans hp
  unfold SEASeriesMultiplyWork.width
  omega

theorem raw_multiply_bound (left right precision size : Nat) (hl : left ≤ size) (hr : right ≤ size) (hp : precision ≤ size) :
    SEASeriesMultiplyWork.rawBudget left right precision ≤ 175*(size+1)^4 := by
  have width := multiply_width left right precision size hl hr hp
  have dot : SEASeriesDotWork.stepBudget (SEASeriesMultiplyWork.width left right precision) ≤ 156*(size+1)^2 := by
    have square := Nat.pow_le_pow_left (show 2*SEASeriesMultiplyWork.width left right precision+1 ≤ 6*(size+1) by omega) 2
    unfold SEASeriesDotWork.stepBudget
    nlinarith
  have bound : SEASeriesMultiplyWork.rawBudget left right precision ≤
      size*(size*(156*(size+1)^2)+1)+((size+1)*(7*size+8)+10) := by
    unfold SEASeriesMultiplyWork.rawBudget SEASeriesMultiplyWork.controlBudget
    gcongr
  nlinarith [Nat.zero_le (size^4),Nat.zero_le (size^3)]

theorem multiplication_bound (field left right precision size : Nat)
    (hf : field ≤ size) (hl : left ≤ size) (hr : right ≤ size) (hp : precision ≤ size) :
    CurveGeneratorSeriesPrices.multiplyPrice field left right precision ≤ 520*(size+1)^4 := by
  have raw := raw_multiply_bound left right precision size hl hr hp
  have width := multiply_width left right precision size hl hr hp
  have reduced : CurveGeneratorSeriesPrices.reductionPrice field (SEASeriesMultiplyWork.width left right precision) ≤ 335*(size+1)^2 := by
    have bound : CurveGeneratorSeriesPrices.reductionPrice field (SEASeriesMultiplyWork.width left right precision) ≤
        4*(2*(3*size+size+2)+1)^2+11 := by
      unfold CurveGeneratorSeriesPrices.reductionPrice
      gcongr
    nlinarith
  have bound : CurveGeneratorSeriesPrices.multiplyPrice field left right precision ≤
      175*(size+1)^4+size*(335*(size+1)^2+2)+5 := by
    unfold CurveGeneratorSeriesPrices.multiplyPrice
    gcongr
  nlinarith [Nat.zero_le (size^4),Nat.zero_le (size^3)]

theorem inverse_width (field input precision size : Nat) (hf : field ≤ size) (hi : input ≤ size) (hp : precision ≤ size) :
    Bounded (CurveGeneratorSeriesPrices.inverseWidth field input precision) size 4 2 := by
  have bits := (CurveArithmeticPolynomialModel.size_le_value precision).trans hp
  have product := Nat.mul_le_mul (Nat.add_le_add_right hi 1) hp
  unfold Bounded price CurveGeneratorSeriesPrices.inverseWidth CurveGeneratorSeedBounds.inverseCap
  nlinarith

theorem inverse_row_bound (field input precision size : Nat) (hf : field ≤ size) (hi : input ≤ size) (hp : precision ≤ size) :
    CurveGeneratorSeriesPrices.inverseRowPrice field input precision ≤ 3500*(size+1)^5 := by
  let width := CurveGeneratorSeriesPrices.inverseWidth field input precision
  have widthBound : Bounded width size 4 2 := inverse_width field input precision size hf hi hp
  have fieldBound : field ≤ width := by
    unfold width CurveGeneratorSeriesPrices.inverseWidth CurveGeneratorSeedBounds.inverseCap
    omega
  have dot := rebase _ width size 28 4 2 2 (dot_bound width width (Nat.le_refl _)) widthBound
  have reduced := rebase _ width size 111 4 2 2 (reduction_bound field width width fieldBound (Nat.le_refl _)) widthBound
  norm_num only [Bounded,price,Nat.reduceAdd,Nat.reducePow,Nat.reduceMul] at dot reduced widthBound
  have bound : CurveGeneratorSeriesPrices.inverseRowPrice field input precision ≤
      size*(700*(size+1)^4)+2775*(size+1)^4+4*(size+1)^2+size+10 := by
    change precision*SEASeriesDotWork.stepBudget width+CurveGeneratorSeriesPrices.reductionPrice field width+width+precision+10 ≤ _
    gcongr
  nlinarith [Nat.zero_le (size^5),Nat.zero_le (size^4),Nat.zero_le (size^3)]

theorem inverse_bound (field input precision size : Nat) (hf : field ≤ size) (hi : input ≤ size) (hp : precision ≤ size) :
    CurveGeneratorSeriesPrices.inversePrice field input precision ≤ 4096*(size+1)^6 := by
  have row := inverse_row_bound field input precision size hf hi hp
  have guard : SEASeriesInverseWork.guardBudget input ≤ 10*(size+1)^2 := by
    have square := Nat.pow_le_pow_left (show input+2 ≤ size+2 by omega) 2
    unfold SEASeriesInverseWork.guardBudget
    nlinarith
  have bound : CurveGeneratorSeriesPrices.inversePrice field input precision ≤
      10*(size+1)^2+size+7+size*(3500*(size+1)^5)+1 := by
    unfold CurveGeneratorSeriesPrices.inversePrice
    gcongr
  nlinarith [Nat.zero_le (size^6),Nat.zero_le (size^5)]

theorem power_height (field precision input exponent size : Nat)
    (hf : field ≤ size) (hp : precision ≤ size) (hi : input ≤ size) (he : exponent ≤ size) :
    Bounded (CurveGeneratorSeedBounds.powerCap field precision input exponent) size 6 2 := by
  have bits := (CurveArithmeticPolynomialModel.size_le_value precision).trans hp
  have bound : CurveGeneratorSeedBounds.powerCap field precision input exponent ≤
      2*size*(size+size+1+size)+(size+size+1) := by
    unfold CurveGeneratorSeedBounds.powerCap CurveGeneratorSeedBounds.seedCap
    gcongr
  unfold Bounded price
  nlinarith

theorem power_bound (field precision input exponent size : Nat)
    (hf : field ≤ size) (hp : precision ≤ size) (hi : input ≤ size) (he : exponent ≤ size) :
    CurveGeneratorSeriesPrices.powerPrice field precision input exponent ≤ 2500000*(size+1)^9 := by
  let height := CurveGeneratorSeedBounds.powerCap field precision input exponent
  have heightBound : Bounded height size 6 2 := power_height field precision input exponent size hf hp hi he
  let radius := 6*(size+1)^2
  have grown : size ≤ radius := by
    have powers := power_degree_mono size 1 2 (by decide)
    simp only [pow_one] at powers
    dsimp only [radius]
    omega
  have radiusBound : Bounded radius size 6 2 := Nat.le_refl _
  have base := multiplication_bound field height height precision radius (hf.trans grown)
    heightBound heightBound (hp.trans grown)
  have multiplied := rebase _ radius size 520 6 4 2 base radiusBound
  norm_num only [Bounded,price,Nat.reduceAdd,Nat.reducePow,Nat.reduceMul] at multiplied
  have bits := (CurveArithmeticPolynomialModel.size_le_value exponent).trans he
  have control : CurveGeneratorSeriesPrices.powerControlPrice exponent ≤ 40*(size+1)^2 := by
    have bound : CurveGeneratorSeriesPrices.powerControlPrice exponent ≤ 3*(size+3)^2+size+12 := by
      unfold CurveGeneratorSeriesPrices.powerControlPrice
      gcongr
    nlinarith
  have bound : CurveGeneratorSeriesPrices.powerPrice field precision input exponent ≤
      size+7+size*(2*(1248520*(size+1)^8)+40*(size+1)^2+1)+1 := by
    unfold CurveGeneratorSeriesPrices.powerPrice CurveGeneratorSeriesPrices.powerRowPrice
    dsimp only [height] at multiplied
    gcongr
  nlinarith [Nat.zero_le (size^9),Nat.zero_le (size^8)]

end Cryptopals.CurveArithmeticSeriesModel
