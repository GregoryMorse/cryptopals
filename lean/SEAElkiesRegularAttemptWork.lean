import SEAElkiesAttemptInputs
import SEAElkiesKernelAttemptWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete work of one actual regular eta-root attempt from the cached
root prefix. The principal bound uses original inputs only. Each reached
helper is computed once, including failed proposals and discarded kernels. -/
namespace Cryptopals.SEAElkiesRegularAttemptWork

open SEAWorkResult SEAEtaNewtonLayout

abbrev Value := SEAElkiesKernelAttemptWork.Value

def proposal (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (root : Int) : Result (Int×Int×Int) :=
  let result := SEAElkiesAttemptInputs.proposal csharp p ell a b integerRelation verification route ready before root
  ⟨result.value,result.work⟩

noncomputable def compute (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (root : Int) : Result Value :=
  bind (proposal csharp p ell a b integerRelation verification route ready before root)
    (SEAElkiesKernelAttemptWork.compute csharp p a b ell root)

noncomputable def budget (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) : Nat :=
  SEAElkiesRegularProposalWork.budget csharp p ell integerRelation verification a b p.size+
    SEAElkiesKernelAttemptWork.budget csharp p a b ell+1

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (root : Int) (member : root∈ready.roots) :
    (compute csharp p ell a b integerRelation verification route ready before root).work≤
      budget csharp p ell a b integerRelation verification := by
  have initial : Bounded (SEAVeluPreparedWork.Canonical p)
      (SEAElkiesRegularProposalWork.budget csharp p ell integerRelation verification a b p.size)
      (proposal csharp p ell a b integerRelation verification route ready before root) :=
    ⟨SEAElkiesAttemptInputs.proposal_cost csharp p ell a b integerRelation verification route ready before root member,
      fun target returned => SEAElkiesAttemptInputs.proposal_canonical csharp p ell a b integerRelation verification route ready before root target returned⟩
  exact (bind_bounded _ (fun _ => True) _ _ _ _ initial
    (fun target canonical => ⟨SEAElkiesKernelAttemptWork.complete_cost csharp p a b ell root target canonical,fun _ _ => True.intro⟩)).1

theorem returned_witness (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (root : Int) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route ready before root).value=some value) :
    ∃ target,(SEAElkiesAttemptInputs.proposal csharp p ell a b integerRelation verification route ready before root).value=some target ∧
      (SEAElkiesKernelAttemptWork.compute csharp p a b ell root target).value=some value :=
  returned_bind _ _ value returned

theorem returned_root (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (root : Int) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route ready before root).value=some value) : value.root=root := by
  obtain ⟨target,_,accepted⟩ := returned_witness csharp p ell a b integerRelation verification route ready before root value returned
  exact (SEAElkiesKernelAttemptWork.returned_fields csharp p a b ell root target value accepted).1

end Cryptopals.SEAElkiesRegularAttemptWork
