import SEAElkiesInitializedPriceTransfer
import SEAElkiesCheckedWork

set_option autoImplicit false
set_option Elab.async false

/-! A checked-wrapper envelope from original p,a,b,ell and the derived
kernel degree. A p-valued pricing array represents the maximal allowed
coefficient bit size. It is a budget template, never an algorithm input. -/
namespace Cryptopals.SEAElkiesCheckedKernelEnvelope

open SEAElkiesOriginalImageInputs SEAElkiesKernelPriceInputs

theorem dropLast_bounded (values : List Int) (bits : Nat) (bounded : SEASeriesReductionWork.Bounded values bits) :
    SEASeriesReductionWork.Bounded values.dropLast bits :=
  fun value member => bounded value (List.dropLast_subset values member)

theorem source_budget_mono (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (a b : Int) (ell : Nat) (level : 3≤ell) (left right : List Int)
    (room : 2≤left.length) (length : left.length=right.length)
    (leftBound : SEASeriesReductionWork.Bounded left p.size) (rightBound : SEASeriesReductionWork.Bounded right p.size)
    (cellBits : SEAElkiesOriginalImageInputs.cellBits left≤SEAElkiesOriginalImageInputs.cellBits right)
    (bits : SEAElkiesKernelPointWork.inputBits left.dropLast 1≤SEAElkiesKernelPointWork.inputBits right.dropLast 1) :
    SEAElkiesCheckedWork.budget csharp p a b ell left≤SEAElkiesCheckedWork.budget csharp p a b ell right := by
  have leftPositive : 0<left.dropLast.length := by simp only [List.length_dropLast]; omega
  have rightPositive : 0<right.dropLast.length := by simp only [List.length_dropLast]; omega
  have lowLength : left.dropLast.length=right.dropLast.length := by simp only [List.length_dropLast,length]
  have leftLowBound := dropLast_bounded left p.size leftBound
  have rightLowBound := dropLast_bounded right p.size rightBound
  have heights : height p a b left.dropLast 1 none=height p a b right.dropLast 1 none :=
    (height_exact p (Fact.out : Nat.Prime p).pos a b _ leftLowBound).trans
      (height_exact p (Fact.out : Nat.Prime p).pos a b _ rightLowBound).symm
  have curve : SEAElkiesCheckedGuards.curveBudget p (height p a b left.dropLast 1 none)=
      SEAElkiesCheckedGuards.curveBudget p (height p a b right.dropLast 1 none) := by rw [heights]
  have shape : SEAElkiesCheckedGuards.shapeBudget ell (SEAElkiesOriginalImageInputs.cellBits left) left.length≤
      SEAElkiesCheckedGuards.shapeBudget ell (SEAElkiesOriginalImageInputs.cellBits right) right.length := by
    unfold SEAElkiesCheckedGuards.shapeBudget SEAElkiesCheckedGuards.shapeBits
    rw [length]
    gcongr
  have tail := SEAElkiesInitializedPriceTransfer.tail_budget_mono csharp p a b ell level
    left.dropLast right.dropLast leftPositive rightPositive leftLowBound rightLowBound lowLength bits
  have leftDomain : 3<p ∧ 3≤ell ∧ 0<left.dropLast.length := ⟨field,level,leftPositive⟩
  have rightDomain : 3<p ∧ 3≤ell ∧ 0<right.dropLast.length := ⟨field,level,rightPositive⟩
  have tails : SEAElkiesCheckedWork.tailBudget csharp p a b ell left≤SEAElkiesCheckedWork.tailBudget csharp p a b ell right := by
    unfold SEAElkiesCheckedWork.tailBudget
    rw [dite_eq_left leftDomain,dite_eq_left rightDomain]
    exact tail
  unfold SEAElkiesCheckedWork.budget
  omega

noncomputable def budget (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell degree : Nat) : Nat :=
  SEAElkiesCheckedWork.budget csharp p a b ell (pricingKernel p degree)

theorem source_budget_bound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (a b : Int) (ell : Nat) (level : 3≤ell) (degree : Nat) (positive : 0<degree) (kernel : List Int)
    (length : kernel.length=degree+1) (bounded : SEASeriesReductionWork.Bounded kernel p.size) :
    SEAElkiesCheckedWork.budget csharp p a b ell kernel≤budget csharp p a b ell degree := by
  have pricingBound := appended_bound p (Fact.out : Nat.Prime p).pos (pricingLow p degree) (pricing_bounded p degree)
  have pricingBits := pricing_input_bits p degree (Fact.out : Nat.Prime p).pos positive
  have actualBits := cell_bits_bound kernel p.size bounded
  have lowBits := bounded_input_bits p (Fact.out : Nat.Prime p).pos kernel.dropLast (dropLast_bounded kernel p.size bounded)
  have allBits : SEAElkiesOriginalImageInputs.cellBits (pricingKernel p degree)=p.size := pricingBits
  have lowInputBits : SEAElkiesKernelPointWork.inputBits (pricingKernel p degree).dropLast 1=p.size := by
    rw [pricing_dropLast]
    exact pricingBits
  exact source_budget_mono csharp p field a b ell level kernel (pricingKernel p degree) (by omega)
    (length.trans (pricing_kernel_length p degree).symm) bounded pricingBound
    (actualBits.trans_eq allBits.symm) (lowBits.trans_eq lowInputBits.symm)

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (a b : Int) (ell : Nat) (level : 3≤ell) (degree : Nat) (positive : 0<degree) (kernel : List Int)
    (length : kernel.length=degree+1) (bounded : SEASeriesReductionWork.Bounded kernel p.size) :
    (SEAElkiesCheckedWork.compute csharp p a b ell kernel).cost≤budget csharp p a b ell degree :=
  (SEAElkiesCheckedWork.complete_cost csharp p a b ell kernel).trans
    (source_budget_bound csharp p field a b ell level degree positive kernel length bounded)

end Cryptopals.SEAElkiesCheckedKernelEnvelope
