import CurveArithmeticPolynomialModel
import CurveArithmeticSubstitutionModel
import SchoofFastReducerWork

set_option autoImplicit false
set_option Elab.async false

/-! Prepared reverse-Newton reduction in the implemented work model.
The raw convolution height feeds correction, retention and finishing.
Cold extension and the short-input branch remain in the same budget. -/
namespace Cryptopals.CurveArithmeticReducerModel

open CurveArithmeticPowerModel CurveArithmeticSubstitutionModel

theorem correction_bound (bits input size : Nat) (field : bits ≤ size) (raw : input ≤ size) :
    SchoofNewtonStepWork.correctionUnit bits input ≤ 24*(size+1)^2 := by
  have bound : SchoofNewtonStepWork.correctionUnit bits input ≤ (size+3)^2+(size+size+3)^2+6 := by
    unfold SchoofNewtonStepWork.correctionUnit
    gcongr
  nlinarith

theorem retain_bound (bits input size : Nat) (field : bits ≤ size) (raw : input ≤ size) :
    SchoofNewtonStepWork.retainUnit bits input ≤ 6*(size+1)^2 := by
  have bound : SchoofNewtonStepWork.retainUnit bits input ≤ (size+size+1)^2+2 := by
    unfold SchoofNewtonStepWork.retainUnit
    gcongr
  nlinarith

theorem cell_bound (bits input size : Nat) (field : bits ≤ size) (raw : input ≤ size) :
    SchoofFastCellWork.cellBudget bits input ≤ 15*(size+1)^2 := by
  have bound : SchoofFastCellWork.cellBudget bits input ≤ (2*size+1)^2+(size+size+2)^2+(size+1)^2+6 := by
    unfold SchoofFastCellWork.cellBudget
    gcongr
  nlinarith

theorem finish_bound (bits input size : Nat) (field : bits ≤ size) (raw : input ≤ size) :
    SchoofFastCellWork.finishBudget bits input ≤ 7*(size+1)^2 := by
  have bound : SchoofFastCellWork.finishBudget bits input ≤ (size+size+1)^2+3 := by
    unfold SchoofFastCellWork.finishBudget
    gcongr
  nlinarith

theorem preparation_bound (bits input count size : Nat) (field : bits ≤ size) (raw : input ≤ size) (rows : count ≤ size) :
    SchoofFastReducerWork.preparationBudget bits input count ≤ 12*(size+1)^3 := by
  have bound : SchoofFastReducerWork.preparationBudget bits input count ≤ size*((size+size+1)^2+4)+4 := by
    unfold SchoofFastReducerWork.preparationBudget
    gcongr
  nlinarith [Nat.zero_le (size^3)]

theorem short_bound (bits width size : Nat) (field : bits ≤ size) (length : width ≤ size) :
    SchoofFastReducerWork.shortBudget bits width ≤ 13*(size+1)^3 := by
  have bound : SchoofFastReducerWork.shortBudget bits width ≤ size*((2*size+1)^2+4)+5 := by
    unfold SchoofFastReducerWork.shortBudget
    gcongr
  nlinarith [Nat.zero_le (size^3)]

theorem newton_step_bound (bits width size : Nat) (field : bits ≤ size) (length : width ≤ size) :
    SchoofNewtonStepWork.stepBudget bits width ≤ 65536*(size+1)^4 := by
  let input := SchoofPolynomialArithmeticWork.convolutionBits bits width
  let radius := 7*(size+1)
  have inputBound : input ≤ radius := CurveArithmeticPolynomialModel.convolution_bits bits width size field length
  have radiusBound : Bounded radius size 7 1 := by simp only [Bounded,price,radius,pow_one,le_refl]
  have grown : size ≤ radius := by dsimp only [radius]; omega
  have correction := rebase _ radius size 24 7 2 1 (correction_bound bits input radius (field.trans grown) inputBound) radiusBound
  have retained := rebase _ radius size 6 7 2 1 (retain_bound bits input radius (field.trans grown) inputBound) radiusBound
  norm_num only [Bounded,price,Nat.reduceAdd,Nat.reducePow,Nat.reduceMul] at correction retained
  have multiplied := CurveArithmeticPolynomialModel.multiplication_bound bits width size field length
  have bound : SchoofNewtonStepWork.stepBudget bits width ≤
      2*(30000*(size+1)^4)+size*(1536*(size+1)^2+384*(size+1)^2+3)+6 := by
    change 2*SchoofPolynomialArithmeticWork.multiplicationBudget bits width+
      width*(SchoofNewtonStepWork.correctionUnit bits input+SchoofNewtonStepWork.retainUnit bits input+3)+6 ≤ _
    gcongr
  nlinarith [Nat.zero_le (size^4)]

theorem long_bound (bits width size : Nat) (field : bits ≤ size) (length : width ≤ size) :
    SchoofFastReducerWork.longBudget bits width ≤ 131072*(size+1)^5 := by
  let input := SchoofPolynomialArithmeticWork.convolutionBits bits width
  have inputBound : input ≤ 7*(size+1) := CurveArithmeticPolynomialModel.convolution_bits bits width size field length
  have grown : size ≤ 7*(size+1) := by omega
  have radiusBound : Bounded (7*(size+1)) size 7 1 := by simp only [Bounded,price,pow_one,le_refl]
  have retained := rebase _ (7*(size+1)) size 6 7 2 1 (retain_bound bits input _ (field.trans grown) inputBound) radiusBound
  have cells := rebase _ (7*(size+1)) size 15 7 2 1 (cell_bound bits input _ (field.trans grown) inputBound) radiusBound
  have finishRadius : Bounded (8*(size+1)) size 8 1 := by simp only [Bounded,price,pow_one,le_refl]
  have finished := rebase _ (8*(size+1)) size 7 8 2 1
    (finish_bound bits (input+1) _ (by omega) (by omega)) finishRadius
  norm_num only [Bounded,price,Nat.reduceAdd,Nat.reducePow,Nat.reduceMul] at retained cells finished
  have steps := newton_step_bound bits width size field length
  have multiplied := CurveArithmeticPolynomialModel.multiplication_bound bits width size field length
  have bitsBound := (CurveArithmeticPolynomialModel.size_le_value width).trans length
  have bound : SchoofFastReducerWork.longBudget bits width ≤
      size*(65536*(size+1)^4+3)+2*(30000*(size+1)^4)+
        size*(384*(size+1)^2+960*(size+1)^2+567*(size+1)^2+9)+18 := by
    change width.size*(SchoofNewtonStepWork.stepBudget bits width+3)+
      2*SchoofPolynomialArithmeticWork.multiplicationBudget bits width+
      width*(SchoofNewtonStepWork.retainUnit bits input+SchoofFastCellWork.cellBudget bits input+
        SchoofFastCellWork.finishBudget bits (input+1)+9)+18 ≤ _
    gcongr
  nlinarith [Nat.zero_le (size^5),Nat.zero_le (size^4)]

theorem reduction_bound (bits input count width size : Nat) (field : bits ≤ size) (raw : input ≤ size)
    (rows : count ≤ size) (length : width ≤ size) :
    SchoofFastReducerWork.budget bits input count width ≤ 262144*(size+1)^5 := by
  have prepare := preparation_bound bits input count size field raw rows
  have short := CurveArithmeticPowerModel.weaken _ size 13 3 131072 5 (short_bound bits width size field length) (by decide) (by decide)
  have long := long_bound bits width size field length
  have branches := max_le short long
  have prepared := CurveArithmeticPowerModel.weaken _ size 12 3 131072 5 prepare (by decide) (by decide)
  change SchoofFastReducerWork.preparationBudget bits input count ≤ 131072*(size+1)^5 at prepared
  change max (SchoofFastReducerWork.shortBudget bits width) (SchoofFastReducerWork.longBudget bits width) ≤ 131072*(size+1)^5 at branches
  unfold SchoofFastReducerWork.budget
  omega

end Cryptopals.CurveArithmeticReducerModel
