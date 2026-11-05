import SEAElkiesRootPrefixMeaning
import SEAElkiesRegularProposalWork

set_option autoImplicit false
set_option Elab.async false

/-! Original-curve/root-prefix evidence supplies the complete regular
attempt domain and its cached relation. No generator invocation is added
here, and no coefficient or root-height certificate is supplied externally. -/
namespace Cryptopals.SEAElkiesAttemptInputs

open SEAEtaNewtonLayout

theorem domain (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesRootPrefixWork.Value)
    (returned : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    3≤ell ∧ ell.Prime ∧ ell<p := by
  have fixed := (SEAElkiesRootPrefixWork.returned_inputs csharp p ell a b integerRelation verification route value returned).1
  have relation := SEAElkiesFixedPrefixWork.returned_source csharp p ell a b integerRelation verification route value.source fixed
  have prelude := (SEAElkiesRelationPrefixWork.returned_inputs csharp p ell a b integerRelation verification route value.source.source relation).1
  have reached := SEAElkiesRelationPrefixWork.reached_domain csharp p ell a b value.source.source.j prelude
  exact ⟨reached.1,reached.2.1,reached.2.2.1⟩

def relationFromReturn (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesRootPrefixWork.Value)
    (returned : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    SEAElkiesRegularProposalWork.Input csharp p ell integerRelation verification route := by
  refine ⟨value.source.source.specialized.relation,?_⟩
  have fixed := (SEAElkiesRootPrefixWork.returned_inputs csharp p ell a b integerRelation verification route value returned).1
  have relation := SEAElkiesFixedPrefixWork.returned_source csharp p ell a b integerRelation verification route value.source fixed
  have previous := SEAElkiesRelationPrefixWork.returned_inputs csharp p ell a b integerRelation verification route value.source.source relation
  have ready := domain csharp p ell a b integerRelation verification route value returned
  have : Fact (Nat.Prime ell) := ⟨ready.2.1⟩
  have actual := SEAElkiesGeneratedSpecializationWork.returned_exact csharp p ell ready.1 ready.2.2
    integerRelation verification route value.source.source.j value.source.source.specialized previous.2
  exact congrArg SEAElkiesGeneratedSpecializationWork.Value.relation actual

theorem cached_relation (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesRootPrefixWork.Value)
    (returned : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (relationFromReturn csharp p ell a b integerRelation verification route value returned).relation=
      value.source.source.specialized.relation := rfl

def proposal (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesRootPrefixWork.Value)
    (returned : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value))
    (g : Int) : SEAElkiesRegularProposalWork.Report := by
  have ready := domain csharp p ell a b integerRelation verification route value returned
  have : Fact (Nat.Prime ell) := ⟨ready.2.1⟩
  exact SEAElkiesRegularProposalWork.compute csharp p ell ready.1 ready.2.2 integerRelation verification route
    (relationFromReturn csharp p ell a b integerRelation verification route value returned) a b g

theorem proposal_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesRootPrefixWork.Value)
    (returned : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value))
    (g : Int) (member : g∈value.roots) :
    (proposal csharp p ell a b integerRelation verification route value returned g).work≤
      SEAElkiesRegularProposalWork.budget csharp p ell integerRelation verification a b p.size := by
  have ready := domain csharp p ell a b integerRelation verification route value returned
  have : Fact (Nat.Prime ell) := ⟨ready.2.1⟩
  exact SEAElkiesRegularProposalWork.complete_cost csharp p ell ready.1 ready.2.2 integerRelation verification route
    (relationFromReturn csharp p ell a b integerRelation verification route value returned) a b g p.size
    (SEAElkiesRootPrefixMeaning.returned_bits csharp p ell a b integerRelation verification route value returned g member)

theorem proposal_canonical (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesRootPrefixWork.Value)
    (returned : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value))
    (g : Int) (target : Int×Int×Int)
    (proposed : (proposal csharp p ell a b integerRelation verification route value returned g).value=some target) :
    SEAVeluPreparedWork.Canonical p target := by
  have ready := domain csharp p ell a b integerRelation verification route value returned
  have : Fact (Nat.Prime ell) := ⟨ready.2.1⟩
  exact SEAElkiesRegularProposalWork.returned_canonical csharp p ell ready.1 ready.2.2 integerRelation verification route
    (relationFromReturn csharp p ell a b integerRelation verification route value returned) a b g target proposed

end Cryptopals.SEAElkiesAttemptInputs
