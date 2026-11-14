import CurveElkiesRetryInputPrices

set_option autoImplicit false
set_option Elab.async false

/-! Original-input prices for the outer kernel gcd screens. The derivative
is formed from the raw signed monic array; both validation arrays and both
gcd slots are paid, including early rejection and an empty derivative. -/
namespace Cryptopals.CurveKernelScreenInputPrices

theorem normalize_mono (p bits cap : Nat) (height : bits ≤ cap) :
    SEAFieldScalarWork.normalizeBudget p bits ≤ SEAFieldScalarWork.normalizeBudget p cap := by
  unfold SEAFieldScalarWork.normalizeBudget
  gcongr

theorem derivative_mono (p bits length bitsCap lengthCap : Nat)
    (height : bits ≤ bitsCap) (width : length ≤ lengthCap) :
    SEAKernelDerivativeWork.budget p bits length ≤ SEAKernelDerivativeWork.budget p bitsCap lengthCap := by
  have count : length-1 ≤ lengthCap-1 := by omega
  have raw : SEAKernelDerivativeWork.rawBits bits length ≤ SEAKernelDerivativeWork.rawBits bitsCap lengthCap := by
    have indices := Nat.size_le_size count
    unfold SEAKernelDerivativeWork.rawBits
    omega
  have normalized := normalize_mono p _ _ raw
  have control : SEAKernelDerivativeWork.controlBits bits length ≤ SEAKernelDerivativeWork.controlBits bitsCap lengthCap := by
    have indices := Nat.size_le_size (show length+1 ≤ lengthCap+1 by omega)
    unfold SEAKernelDerivativeWork.controlBits
    omega
  have trimmed := CurveResiduePolynomialPrices.trim_mono (length-1) p.size (lengthCap-1) p.size count (Nat.le_refl _)
  unfold SEAKernelDerivativeWork.budget SEAKernelDerivativeWork.rowBudget SEAKernelNormalizeWork.budget
  gcongr

theorem validation_mono (p parameters bits length parameterCap bitsCap lengthCap : Nat)
    (parameterHeight : parameters ≤ parameterCap) (height : bits ≤ bitsCap) (width : length ≤ lengthCap) :
    SEAKernelValidationInputs.budget p parameters bits length ≤
      SEAKernelValidationInputs.budget p parameterCap bitsCap lengthCap := by
  have derivative := derivative_mono p bits length bitsCap lengthCap height width
  have cubic := normalize_mono p parameters parameterCap parameterHeight
  unfold SEAKernelValidationInputs.budget SEAKernelCubicWork.budget
  omega

theorem raw_finish_mono (p bits length bitsCap lengthCap : Nat)
    (height : bits ≤ bitsCap) (width : length ≤ lengthCap) :
    SEAKernelGcdRawFinish.budget p bits length ≤ SEAKernelGcdRawFinish.budget p bitsCap lengthCap := by
  have indices := Nat.size_le_size width
  have maximum := max_le_max width (Nat.le_refl 1)
  have depths := Nat.size_le_size maximum
  unfold SEAKernelGcdRawFinish.budget SchoofKaratsubaBitBudget.quadraticBudget
    SchoofKaratsubaBitBudget.bits SchoofKaratsubaBitBudget.depth SchoofKaratsubaNodeWork.unit
    SchoofSchoolbookWork.updateBudget
  simp only [List.length_replicate, List.length_singleton]
  gcongr

theorem gcd_mono (p bits length right bitsCap lengthCap rightCap : Nat)
    (height : bits ≤ bitsCap) (width : length ≤ lengthCap) (rightWidth : right ≤ rightCap) :
    SEAKernelGcdWork.budget p bits length right ≤ SEAKernelGcdWork.budget p bitsCap lengthCap rightCap := by
  have raw : SEAKernelGcdWork.inputBits p bits ≤ SEAKernelGcdWork.inputBits p bitsCap := by
    unfold SEAKernelGcdWork.inputBits
    omega
  have space : SEAKernelGcdWork.width length right ≤ SEAKernelGcdWork.width lengthCap rightCap := by
    have maximum := max_le_max width rightWidth
    unfold SEAKernelGcdWork.width
    omega
  have divided := CurveResiduePolynomialPrices.gcd_division_mono p.size _ _ p.size _ _ (Nat.le_refl _) raw space
  have finished := raw_finish_mono p bits length bitsCap lengthCap height width
  have multiplied := CurveResiduePolynomialPrices.multiplication_mono p.size _ p.size _ (Nat.le_refl _) space
  unfold SEAKernelGcdWork.budget SEAKernelGcdLoopWork.budget SEAKernelGcdWork.canonicalFinishBudget
  gcongr

theorem comparison_mono (length cap : Nat) (width : length ≤ cap) :
    SEAKernelGcdScreens.comparisonBudget length ≤ SEAKernelGcdScreens.comparisonBudget cap := by
  have indices := Nat.size_le_size (show length+4 ≤ cap+4 by omega)
  unfold SEAKernelGcdScreens.comparisonBudget
  gcongr

def screenPrice (p height width : Nat) : Nat :=
  SEAKernelValidationInputs.budget p height height width+
    2*SEAKernelGcdWork.budget p height width width+2*SEAKernelGcdScreens.comparisonBudget width+8

theorem screen_bound (p parameters bits length heightCap widthCap : Nat)
    (parametersWithin : parameters ≤ heightCap) (height : bits ≤ heightCap) (width : length ≤ widthCap)
    (cubic : 4 ≤ widthCap) :
    SEAKernelGcdScreens.budget p parameters bits length ≤ screenPrice p heightCap widthCap := by
  have prepared := validation_mono p parameters bits length heightCap heightCap widthCap parametersWithin height width
  have first := gcd_mono p bits length (length-1) heightCap widthCap widthCap height width (by omega)
  have second := gcd_mono p bits length 4 heightCap widthCap widthCap height width cubic
  have compared := comparison_mono length widthCap width
  unfold SEAKernelGcdScreens.budget screenPrice
  omega

theorem original_screen_bound (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (bounded : SEASeriesReductionWork.Bounded low p.size) (level : Nat) (width : low.length ≤ level) :
    let h := SEAElkiesOriginalImageInputs.height p a b low 1 none
    SEAKernelGcdScreens.budget p h h (SEAKernelGcdRawFinish.kernel low).length ≤
      screenPrice p (SEAElkiesKernelPriceInputs.parameterHeight p a b) (max 4 (level+1)) := by
  have height := SEAElkiesKernelPriceInputs.height_exact p (Fact.out : Nat.Prime p).pos a b low bounded
  apply screen_bound p _ _ _ _ _ height.le height.le _ (Nat.le_max_left _ _)
  unfold SEAKernelGcdRawFinish.kernel
  simp only [List.length_append, List.length_singleton]
  exact (Nat.add_le_add_right width 1).trans (Nat.le_max_right _ _)

end Cryptopals.CurveKernelScreenInputPrices
