import SEAElkiesParentLoopWork
import SEAElkiesRegularAttemptMeaning

set_option autoImplicit false
set_option Elab.async false

/-! A complete parent return is a canonical actual curve-trace residue.
The selected eta root belongs to the executed complete root list. Both
hosts and coefficient/Newton choices give the same canonical trace when
they return, even if their intermediate successful kernels differ. -/
namespace Cryptopals.SEAElkiesParentLoopMeaning

open SEAElkiesParentLoopWork SEAEtaNewtonLayout

theorem returned_actual_trace (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (value.trace : ZMod ell)=(SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) := by
  obtain ⟨ready,before,root,_,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route value returned
  exact SEAElkiesRegularAttemptMeaning.returned_actual_trace csharp p ell a b integerRelation verification route ready before root value accepted

theorem returned_trace_range (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) : value.trace<ell := by
  obtain ⟨ready,before,root,_,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route value returned
  exact SEAElkiesRegularAttemptMeaning.returned_trace_range csharp p ell a b integerRelation verification route ready before root value accepted

theorem returned_eta_root (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (SEAEtaUniversalNewton59.fiber ell verification
      (6912*(a : ZMod p)^3/(4*(a : ZMod p)^3+27*(b : ZMod p)^2))).IsRoot (value.root : ZMod p) := by
  obtain ⟨ready,before,root,member,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route value returned
  have actualRoot := SEAElkiesRegularAttemptWork.returned_root csharp p ell a b integerRelation verification route ready before root value accepted
  rw [actualRoot]
  apply (SEAElkiesRootPrefixMeaning.returned_original_curve_roots csharp p ell a b integerRelation verification route ready before (root : ZMod p)).mp
  rw [SEAElkiesQuadraticRootMeaning.cast_coefficients_map]
  exact List.mem_map_of_mem member

theorem returned_separate_velu (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    SEAVeluSourceArrayHead.sourceArrayTarget (a : ZMod p) (b : ZMod p) (SchoofIntBridge.castCoefficients p value.kernel)=
      SEAVeluIntegerTargetBridge.castTarget p value.target := by
  obtain ⟨ready,before,root,_,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route value returned
  exact SEAElkiesRegularAttemptMeaning.returned_separate_velu csharp p ell a b integerRelation verification route ready before root value accepted

theorem returned_kernel_constructed (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (SEAKernelConstructionPrograms.compute csharp p ell a b value.target.1 value.target.2.1 value.target.2.2).value=some value.kernel := by
  obtain ⟨ready,before,root,_,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route value returned
  exact SEAElkiesRegularAttemptMeaning.returned_built_kernel csharp p ell a b integerRelation verification route ready before root value accepted

theorem returned_kernel_polynomial (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    SEAKernelConstructionHost.polynomial p value.kernel=
      SEAFieldHostKernel59.hostKernel (SEAKernelConstructionPrograms.degree ell) ell
        (a : ZMod p) (b : ZMod p) (value.target.1 : ZMod p) (value.target.2.1 : ZMod p) (value.target.2.2 : ZMod p) := by
  obtain ⟨ready,before,root,_,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route value returned
  exact SEAElkiesRegularAttemptMeaning.returned_kernel_polynomial csharp p ell a b integerRelation verification route ready before root value accepted

theorem returned_paper (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    ∃ ready, (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready) ∧
      SEAVeluIntegerTargetBridge.castTarget p value.target=
        SEAElkiesRegularProposalMeaning.paperTriple p ready.source.source.specialized.relation a b value.root := by
  obtain ⟨ready,before,root,_,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route value returned
  exact ⟨ready,before,SEAElkiesRegularAttemptMeaning.returned_paper csharp p ell a b integerRelation verification route ready before root value accepted⟩

theorem returned_trace_agreement (left right : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (leftInteger rightInteger : Bool) (leftVerification rightVerification : Nat) (leftRoute rightRoute : Route) (leftValue rightValue : Value)
    (leftReturned : (compute left p ell a b leftInteger leftVerification leftRoute).result=some (some leftValue))
    (rightReturned : (compute right p ell a b rightInteger rightVerification rightRoute).result=some (some rightValue)) :
    leftValue.trace=rightValue.trace := by
  have leftBound := returned_trace_range left p ell a b leftInteger leftVerification leftRoute leftValue leftReturned
  have rightBound := returned_trace_range right p ell a b rightInteger rightVerification rightRoute rightValue rightReturned
  have : NeZero ell := ⟨by omega⟩
  have same : (leftValue.trace : ZMod ell)=(rightValue.trace : ZMod ell) :=
    (returned_actual_trace left p ell a b leftInteger leftVerification leftRoute leftValue leftReturned).trans
      (returned_actual_trace right p ell a b rightInteger rightVerification rightRoute rightValue rightReturned).symm
  have values := congrArg ZMod.val same
  simpa only [ZMod.val_natCast,Nat.mod_eq_of_lt leftBound,Nat.mod_eq_of_lt rightBound] using values

theorem complete_correctness (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) :
    (compute csharp p ell a b integerRelation verification route).work≤budget csharp p ell a b integerRelation verification route ∧
      ∀ value, (compute csharp p ell a b integerRelation verification route).result=some (some value) →
        value.trace<ell ∧ (value.trace : ZMod ell)=(SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) := by
  refine ⟨complete_cost csharp p ell a b integerRelation verification route,?_⟩
  intro value returned
  exact ⟨returned_trace_range csharp p ell a b integerRelation verification route value returned,
    returned_actual_trace csharp p ell a b integerRelation verification route value returned⟩

end Cryptopals.SEAElkiesParentLoopMeaning
