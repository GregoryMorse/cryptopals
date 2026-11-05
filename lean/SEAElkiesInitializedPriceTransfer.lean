import SEAElkiesPricingTransfer
import SEAElkiesKernelPriceInputs
import SEAElkiesCheckedTail

set_option autoImplicit false
set_option Elab.async false

/-! The initialized retry budget transfers between equally sized raw
kernel arrays with field-size cells. Common height and width are derived
from original p,a,b; context transport changes no runtime computation. -/
namespace Cryptopals.SEAElkiesInitializedPriceTransfer

open SEAElkiesOriginalImageInputs SEAElkiesKernelPriceInputs SEAElkiesInitialDomain

theorem budget_mono (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (level : 3≤ell)
    (left right : List Int) (leftPositive : 0<left.length) (rightPositive : 0<right.length)
    (leftBound : SEASeriesReductionWork.Bounded left p.size) (rightBound : SEASeriesReductionWork.Bounded right p.size)
    (length : left.length=right.length)
    (bits : SEAElkiesKernelPointWork.inputBits left 1≤SEAElkiesKernelPointWork.inputBits right 1) :
    SEAElkiesInitializedRetry.budget csharp p a b ell left level leftPositive≤
      SEAElkiesInitializedRetry.budget csharp p a b ell right level rightPositive := by
  have heights : height p a b left 1 none=height p a b right 1 none :=
    (height_exact p (Fact.out : Nat.Prime p).pos a b left leftBound).trans
      (height_exact p (Fact.out : Nat.Prime p).pos a b right rightBound).symm
  have widths := equal_width left right length
  let first := context csharp p a b left leftPositive
  let second := context csharp p a b right rightPositive
  let firstInput := inputs csharp p a b left ell level leftPositive
  let secondInput := inputs csharp p a b right ell level rightPositive
  have degree : first.initial.length=second.initial.length := by
    dsimp only [first,second]
    rw [degree_preserved,degree_preserved,length]
  have initial := SEAElkiesPricingTransfer.initial_reindex_congr heights widths first second degree rfl
  have uniform := SEAElkiesPricingTransfer.uniform_reindex_mono heights widths first second
    firstInput secondInput rfl length bits
  have constructor : SchoofModulusConstructionWork.budget csharp (height p a b left 1 none) (width left none)=
      SchoofModulusConstructionWork.budget csharp (height p a b right 1 none) (width right none) := by
    rw [heights,widths]
  have factor : 4*left.length-1≤4*right.length-1 := by rw [length]
  have products := Nat.mul_le_mul factor uniform
  unfold SEAElkiesInitializedRetry.budget
  dsimp only
  change SchoofModulusConstructionWork.budget csharp (height p a b left 1 none) (width left none)+
      SchoofPreparedStartContracts.initialBudget first+
      (4*left.length-1)*SEAElkiesRetryUniformBudget.uniformBudget first firstInput+6≤
    SchoofModulusConstructionWork.budget csharp (height p a b right 1 none) (width right none)+
      SchoofPreparedStartContracts.initialBudget second+
      (4*right.length-1)*SEAElkiesRetryUniformBudget.uniformBudget second secondInput+6
  omega

theorem tail_budget_mono (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (level : 3≤ell)
    (left right : List Int) (leftPositive : 0<left.length) (rightPositive : 0<right.length)
    (leftBound : SEASeriesReductionWork.Bounded left p.size) (rightBound : SEASeriesReductionWork.Bounded right p.size)
    (length : left.length=right.length)
    (bits : SEAElkiesKernelPointWork.inputBits left 1≤SEAElkiesKernelPointWork.inputBits right 1) :
    SEAElkiesCheckedTail.budget csharp p a b ell left level leftPositive≤
      SEAElkiesCheckedTail.budget csharp p a b ell right level rightPositive := by
  have heights : height p a b left 1 none=height p a b right 1 none :=
    (height_exact p (Fact.out : Nat.Prime p).pos a b left leftBound).trans
      (height_exact p (Fact.out : Nat.Prime p).pos a b right rightBound).symm
  have kernelLength : (SEAKernelGcdRawFinish.kernel left).length=(SEAKernelGcdRawFinish.kernel right).length := by
    simp only [SEAKernelGcdRawFinish.kernel,List.length_append,List.length_singleton,length]
  have scan := budget_mono csharp p a b ell level left right leftPositive rightPositive leftBound rightBound length bits
  have fixed :
      SEAKernelGcdScreens.budget p (height p a b left 1 none) (height p a b left 1 none) (SEAKernelGcdRawFinish.kernel left).length+
        SEABezoutUniformWork.budget p (height p a b left 1 none) (SEAKernelGcdRawFinish.kernel left).length+
        SEAFreshMembershipWork.budget csharp p (height p a b left 1 none) (height p a b left 1 none) (SEAKernelGcdRawFinish.kernel left).length ell=
      SEAKernelGcdScreens.budget p (height p a b right 1 none) (height p a b right 1 none) (SEAKernelGcdRawFinish.kernel right).length+
        SEABezoutUniformWork.budget p (height p a b right 1 none) (SEAKernelGcdRawFinish.kernel right).length+
        SEAFreshMembershipWork.budget csharp p (height p a b right 1 none) (height p a b right 1 none) (SEAKernelGcdRawFinish.kernel right).length ell := by
    rw [heights,kernelLength]
  unfold SEAElkiesCheckedTail.budget
  dsimp only
  omega

end Cryptopals.SEAElkiesInitializedPriceTransfer
