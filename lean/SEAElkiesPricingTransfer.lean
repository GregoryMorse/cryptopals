import SEAElkiesRetryUniformBudget

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1800000

/-! Structural transfer of the exact existing retry prices. The only
coefficient-sensitive input price is the original kernel's maximum bit
size. Degree switches remain intact: no degree monotonicity is assumed.
Finite maxima range over degree/host shapes, never over curve solutions. -/
namespace Cryptopals.SEAElkiesPricingTransfer

open SchoofPointRuntime SEAElkiesRetainedRetryStep SEAElkiesRetryUniformBudget

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem cap_mono (left right : Context p height width) (leftPrice rightPrice : Context p height width→Nat)
    (bounded : ∀ first second : Context p height width, first.initial.length=second.initial.length →
      first.csharp=second.csharp → leftPrice first≤rightPrice second) :
    SchoofFiniteBudgetCap.cap left leftPrice≤SchoofFiniteBudgetCap.cap right rightPrice := by
  unfold SchoofFiniteBudgetCap.cap
  apply Finset.sup_le
  intro degree member
  have within : degree≤width := by have := Finset.mem_range.mp member; omega
  apply max_le
  · exact (bounded (SchoofFiniteBudgetCap.template left false degree) (SchoofFiniteBudgetCap.template right false degree)
      (by simp only [SchoofFiniteBudgetCap.template_length]) rfl).trans
        (SchoofFiniteBudgetCap.member_bound right rightPrice false degree within)
  · exact (bounded (SchoofFiniteBudgetCap.template left true degree) (SchoofFiniteBudgetCap.template right true degree)
      (by simp only [SchoofFiniteBudgetCap.template_length]) rfl).trans
        (SchoofFiniteBudgetCap.member_bound right rightPrice true degree within)

theorem constructor_cap_congr (left right : Context p height width) :
    SchoofRetryUniformBudget.constructorCap left=SchoofRetryUniformBudget.constructorCap right := by
  apply Nat.le_antisymm
  · exact cap_mono left right _ _ (fun first second degree host =>
      (SchoofRetryUniformBudget.constructor_shape first second degree host).le)
  · exact cap_mono right left _ _ (fun first second degree host =>
      (SchoofRetryUniformBudget.constructor_shape first second degree host).le)

theorem split_congr (left right first second : Context p height width)
    (degree : first.initial.length=second.initial.length) :
    SchoofRetryUniformBudget.splitEnvelope left first=SchoofRetryUniformBudget.splitEnvelope right second := by
  simp only [SchoofRetryUniformBudget.splitEnvelope,
    SchoofRetryBudgetShape.prefix_congr first second degree,
    SchoofRetryBudgetShape.coefficient_congr first second degree,
    SchoofRetryBudgetShape.signs_congr first second degree,degree,constructor_cap_congr left right]

omit [Fact (Nat.Prime p)] in
theorem kernel_mono (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (left right : List Int) (leftLead rightLead : Int)
    (length : left.length=right.length)
    (bits : SEAElkiesKernelPointWork.inputBits left leftLead≤SEAElkiesKernelPointWork.inputBits right rightLead) :
    SEAElkiesKernelPointWork.budget first left leftLead≤SEAElkiesKernelPointWork.budget second right rightLead := by
  unfold SEAElkiesKernelPointWork.budget SEAElkiesKernelLoopWork.budget SEAElkiesKernelRowWork.budget
  simp only [SEAElkiesKernelPointWork.counterBits,degree,length]
  unfold SchoofPairScaleWork.budget
  gcongr

omit [Fact (Nat.Prime p)] in
theorem row_mono (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (left right : List Int) (leftLead rightLead : Int)
    (length : left.length=right.length)
    (bits : SEAElkiesKernelPointWork.inputBits left leftLead≤SEAElkiesKernelPointWork.inputBits right rightLead)
    (scalarBits count counterBits : Nat) :
    SEAElkiesSignedRowWork.genericBudget first left leftLead scalarBits count counterBits≤
      SEAElkiesSignedRowWork.genericBudget second right rightLead scalarBits count counterBits := by
  have point := kernel_mono first first rfl left right leftLead rightLead length bits
  rw [←SEAElkiesRetryUniformBudget.row_congr first second degree right rightLead scalarBits count counterBits]
  unfold SEAElkiesSignedRowWork.genericBudget
  omega

omit [Fact (Nat.Prime p)] in
theorem selection_mono (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp)
    (ell : Nat) (left right : List Int) (leftLead rightLead : Int) (length : left.length=right.length)
    (bits : SEAElkiesKernelPointWork.inputBits left leftLead≤SEAElkiesKernelPointWork.inputBits right rightLead) :
    SEAElkiesScanSelection.budget first ell left leftLead≤SEAElkiesScanSelection.budget second ell right rightLead := by
  have row := row_mono first first rfl left right leftLead rightLead length bits ell.size ell ell.size
  rw [←SEAElkiesRetryUniformBudget.selection_congr first second degree host ell right rightLead]
  unfold SEAElkiesScanSelection.budget SEAElkiesScanBudget.completeBudget SEAElkiesScanBudget.uniformBudget
  gcongr

omit [Fact (Nat.Prime p)] in
theorem visit_mono (left right first second : Context p height width) (leftInput : Inputs left) (rightInput : Inputs right)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp)
    (ell : leftInput.ell=rightInput.ell) (length : leftInput.kernelLow.length=rightInput.kernelLow.length)
    (bits : SEAElkiesKernelPointWork.inputBits leftInput.kernelLow leftInput.kernelLead≤
      SEAElkiesKernelPointWork.inputBits rightInput.kernelLow rightInput.kernelLead) :
    visitPrice left leftInput first≤visitPrice right rightInput second := by
  have selection := selection_mono first second degree host rightInput.ell leftInput.kernelLow rightInput.kernelLow
    leftInput.kernelLead rightInput.kernelLead length bits
  simp only [visitPrice,SEAElkiesRetainedScanWork.budget,SEAElkiesRetainedScanWork.queries,rebase,
    ell,SEAElkiesRetryUniformBudget.image_congr first second degree host,queryBudget,degree]
  omega

theorem parent_mono (left right first second : Context p height width) (leftInput : Inputs left) (rightInput : Inputs right)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp)
    (ell : leftInput.ell=rightInput.ell) (length : leftInput.kernelLow.length=rightInput.kernelLow.length)
    (bits : SEAElkiesKernelPointWork.inputBits leftInput.kernelLow leftInput.kernelLead≤
      SEAElkiesKernelPointWork.inputBits rightInput.kernelLow rightInput.kernelLead) :
    parentPrice left leftInput first≤parentPrice right rightInput second := by
  have visits := visit_mono left right first second leftInput rightInput degree host ell length bits
  simp only [parentPrice,split_congr left right first second degree,ell]
  omega

theorem uniform_mono (left right : Context p height width) (leftInput : Inputs left) (rightInput : Inputs right)
    (ell : leftInput.ell=rightInput.ell) (length : leftInput.kernelLow.length=rightInput.kernelLow.length)
    (bits : SEAElkiesKernelPointWork.inputBits leftInput.kernelLow leftInput.kernelLead≤
      SEAElkiesKernelPointWork.inputBits rightInput.kernelLow rightInput.kernelLead) :
    uniformBudget left leftInput≤uniformBudget right rightInput := by
  exact cap_mono left right _ _ (fun first second degree host =>
    parent_mono left right first second leftInput rightInput degree host ell length bits)

omit [Fact (Nat.Prime p)] in
theorem initial_reindex_congr {leftHeight rightHeight leftWidth rightWidth : Nat}
    (sameHeight : leftHeight=rightHeight) (sameWidth : leftWidth=rightWidth)
    (left : Context p leftHeight leftWidth) (right : Context p rightHeight rightWidth)
    (degree : left.initial.length=right.initial.length) (host : left.csharp=right.csharp) :
    SchoofPreparedStartContracts.initialBudget left=SchoofPreparedStartContracts.initialBudget right := by
  cases sameHeight
  cases sameWidth
  exact SchoofRetryBudgetShape.initialization_congr left right degree host

theorem uniform_reindex_mono {leftHeight rightHeight leftWidth rightWidth : Nat}
    (sameHeight : leftHeight=rightHeight) (sameWidth : leftWidth=rightWidth)
    (left : Context p leftHeight leftWidth) (right : Context p rightHeight rightWidth)
    (leftInput : Inputs left) (rightInput : Inputs right)
    (ell : leftInput.ell=rightInput.ell) (length : leftInput.kernelLow.length=rightInput.kernelLow.length)
    (bits : SEAElkiesKernelPointWork.inputBits leftInput.kernelLow leftInput.kernelLead≤
      SEAElkiesKernelPointWork.inputBits rightInput.kernelLow rightInput.kernelLead) :
    uniformBudget left leftInput≤uniformBudget right rightInput := by
  cases sameHeight
  cases sameWidth
  exact uniform_mono left right leftInput rightInput ell length bits

end Cryptopals.SEAElkiesPricingTransfer
