import SEAElkiesRegularProposalWork
import SEARegularTargetPaper

set_option autoImplicit false
set_option Elab.async false

/-! The cached regular source result retains the signed inverse scale
and exact formal forward derivative of the paper's eta expression. -/
namespace Cryptopals.SEAElkiesRegularProposalMeaning

open SEAEtaNewtonLayout SEAElkiesRegularProposalWork

noncomputable def paperTriple (p : Nat) [Fact (Nat.Prime p)] (relation : SEAEtaGeneratorWork.Relation)
    (a b g : Int) : (ZMod p)×(ZMod p)×(ZMod p) :=
  let target := SEARegularTargetPaper.paperTarget (SEARegularTargetAlgebra.relation relation.coefficients)
    relation.ell relation.s (a : ZMod p) (b : ZMod p) (g : ZMod p)
  (target.a,target.b,target.sum)

theorem returned_paper (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input csharp p ell integerRelation verification route) (a b g : Int) (value : Int×Int×Int)
    (returned : (compute csharp p ell three strict integerRelation verification route input a b g).value=some value) :
    SEAVeluIntegerTargetBridge.castTarget p value=paperTriple p input.relation a b g := by
  obtain ⟨target,found,actual⟩ := returned_witness csharp p ell three strict integerRelation verification route input a b g value returned
  have metadata := input_metadata csharp p ell integerRelation verification route input
  have positive : 0 < input.relation.s := by
    rw [metadata.2]
    exact SEAEtaParameters.source_s_positive ell
  have paper := SEARegularTargetPaper.returned_paper csharp p _ _ input.relation.coefficients
    (input_bounds csharp p ell three strict integerRelation verification route input)
    input.relation.ell input.relation.s positive a b g initialState target found
  rw [actual]
  exact Prod.ext (congrArg SEARegularTargetProgram.Target.a paper)
    (Prod.ext (congrArg SEARegularTargetProgram.Target.b paper) (congrArg SEARegularTargetProgram.Target.sum paper))

theorem returned_within (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input csharp p ell integerRelation verification route) (a b g : Int) (value : Int×Int×Int)
    (returned : (compute csharp p ell three strict integerRelation verification route input a b g).value=some value) :
    SEAVeluTargetNormalize.Within p.size value :=
  SEAVeluTargetNormalize.canonical_within p value
    (returned_canonical csharp p ell three strict integerRelation verification route input a b g value returned)

end Cryptopals.SEAElkiesRegularProposalMeaning
