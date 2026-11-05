import SEAElkiesRegularAttemptWork
import SEAElkiesKernelAttemptMeaning
import SEAElkiesRegularProposalMeaning
import SEAKernelConstructionHost

set_option autoImplicit false
set_option Elab.async false

/-! A returned regular root attempt gives the actual curve trace, the
literal constructed kernel and the separate accepted Vélu comparison.
The proposal retains the full signed paper expression and its derivative. -/
namespace Cryptopals.SEAElkiesRegularAttemptMeaning

open SEAElkiesRegularAttemptWork SEAEtaNewtonLayout

theorem kernel_completes (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (targetA targetB coordinateSum : Int) :
    ∃ kernel, (SEAKernelConstructionPrograms.compute csharp p ell a b targetA targetB coordinateSum).value=some kernel := by
  have domain := SEAElkiesAttemptInputs.domain csharp p ell a b integerRelation verification route ready before
  have field := SEAElkiesRootPrefixWork.returned_large csharp p ell a b integerRelation verification route ready before
  have odd := domain.2.1.eq_two_or_odd.resolve_left (by omega)
  exact (SEAKernelConstructionCompletion.return_iff_characteristic csharp p ell (by omega)
    domain.1 domain.2.1 odd a b targetA targetB coordinateSum).mpr domain.2.2

theorem returned_actual_trace (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (root : Int) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route ready before root).value=some value) :
    (value.trace : ZMod ell)=(SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) := by
  obtain ⟨target,_,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route ready before root value returned
  exact SEAElkiesKernelAttemptMeaning.returned_actual_trace csharp p a b ell root target value accepted

theorem returned_trace_range (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (root : Int) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route ready before root).value=some value) : value.trace<ell := by
  obtain ⟨target,_,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route ready before root value returned
  exact SEAElkiesKernelAttemptMeaning.returned_trace_range csharp p a b ell root target value accepted

theorem returned_paper (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (root : Int) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route ready before root).value=some value) :
    SEAVeluIntegerTargetBridge.castTarget p value.target=
      SEAElkiesRegularProposalMeaning.paperTriple p ready.source.source.specialized.relation a b value.root := by
  obtain ⟨target,proposed,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route ready before root value returned
  have fields := SEAElkiesKernelAttemptWork.returned_fields csharp p a b ell root target value accepted
  have domain := SEAElkiesAttemptInputs.domain csharp p ell a b integerRelation verification route ready before
  have : Fact (Nat.Prime ell) := ⟨domain.2.1⟩
  rw [fields.1,fields.2]
  exact SEAElkiesRegularProposalMeaning.returned_paper csharp p ell domain.1 domain.2.2 integerRelation verification route
    (SEAElkiesAttemptInputs.relationFromReturn csharp p ell a b integerRelation verification route ready before) a b root target proposed

theorem returned_built_kernel (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (root : Int) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route ready before root).value=some value) :
    (SEAKernelConstructionPrograms.compute csharp p ell a b value.target.1 value.target.2.1 value.target.2.2).value=some value.kernel := by
  obtain ⟨target,_,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route ready before root value returned
  rw [(SEAElkiesKernelAttemptWork.returned_fields csharp p a b ell root target value accepted).2]
  exact SEAElkiesKernelAttemptWork.returned_built_kernel csharp p a b ell root target value accepted

theorem returned_separate_velu (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (root : Int) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route ready before root).value=some value) :
    SEAVeluSourceArrayHead.sourceArrayTarget (a : ZMod p) (b : ZMod p) (SchoofIntBridge.castCoefficients p value.kernel)=
      SEAVeluIntegerTargetBridge.castTarget p value.target := by
  obtain ⟨target,_,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route ready before root value returned
  exact SEAElkiesKernelAttemptWork.returned_separate_velu csharp p a b ell root target value accepted

theorem returned_kernel_polynomial (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (root : Int) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route ready before root).value=some value) :
    SEAKernelConstructionHost.polynomial p value.kernel=
      SEAFieldHostKernel59.hostKernel (SEAKernelConstructionPrograms.degree ell) ell
        (a : ZMod p) (b : ZMod p) (value.target.1 : ZMod p) (value.target.2.1 : ZMod p) (value.target.2.2 : ZMod p) := by
  have field := SEAElkiesRootPrefixWork.returned_large csharp p ell a b integerRelation verification route ready before
  exact SEAKernelConstructionHost.returned_polynomial csharp p ell (by omega) a b value.target.1 value.target.2.1 value.target.2.2
    value.kernel (returned_built_kernel csharp p ell a b integerRelation verification route ready before root value returned)

end Cryptopals.SEAElkiesRegularAttemptMeaning
