import SEAAtkinWholeChecked
import SEAAtkinWholeInitial
import SEACanonicalCheckedInputs
import SEAGenericTargetChecked

set_option autoImplicit false
set_option Elab.async false

/-! Executed whole-quotient success supplies the checked branch witness.
Both initial coefficients are decoded from the actual raw constant calls,
and their scale is decoded from the actual fresh manual inverse. -/
namespace Cryptopals.SEAAtkinWholeBranch

open SEAEtaNewtonLayout SEAAtkinWholeInput SEAAtkinWholeChecked
open SEACompiledCanonicalKernel59 SEAUnitCheckedExpression59 SchoofFixedCanonicalArrays

theorem returned_checked (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route)
    (quotient : SEAAtkinWholeTargetWork.Input p) (j scale : Int) (regular : (j : ZMod p)≠1728)
    (scaled : (SEAAtkinWholeScaleWork.compute host p j).value=some scale)
    (state : SEAAtkinWholeTargetWork.State p quotient.initial)
    (answer : List (SEAAtkinWholeTargetWork.Value p quotient.initial.length))
    (returned : (SEAAtkinWholeTargetWork.run host p quotient
      (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) (SEAElkiesRelationWork.width ell)
      input.relation.coefficients (coefficient_bounds host p ell three strict integerRelation verification route input)
      ell input.relation.s (-3*scale) (-2*scale) state).value=some answer) :
    ∃ value : SEAQuotientTargetSemantics.Value p quotient.initial,
      checkedValue (evaluate p ell three strict quotient.initial j) (branchWitness ell verification)=some value := by
  let bits := SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification
  let columns := SEAElkiesRelationWork.width ell
  let bounded := coefficient_bounds host p ell three strict integerRelation verification route input
  let ops := SEAAtkinWholeTargetWork.arithmetic host p quotient bits columns input.relation.coefficients bounded
  let modulus := denote p (quotient.initial++[1])
  let scalar := SEACanonicalCheckedInputs.scalars modulus
  let f := SEAEtaLocalizedNorm59.primeSpecialization p ell (SEAElkiesRelationInput.prime_gap p ell three strict)
  let decode := fun value : SEAAtkinWholeTargetWork.Value p quotient.initial.length =>
    SEAQuotientTargetSemantics.decode p quotient.initial value.val
  change (SEAStateResult.bind (ops.constant (-3*scale)) (fun a =>
    SEAStateResult.bind (ops.constant (-2*scale)) (fun b =>
      SEAGenericTargetProgram.compute ops ell input.relation.s a b (SEAAtkinWholeTargetWork.x p quotient))) state).value=some answer at returned
  obtain ⟨a,aReturned,later⟩ := SEAStateResult.returned_bind _ _ state answer returned
  obtain ⟨b,bReturned,target⟩ := SEAStateResult.returned_bind _ _ _ answer later
  have aValue : decode a=scalar (-3*(j : ZMod p)/((j : ZMod p)-1728)) := by
    calc
      decode a=((-3*scale : Int) : SEAQuotientTargetSemantics.Value p quotient.initial) :=
        SEAAtkinWholeInitial.constant_decodes host p quotient bits columns input.relation.coefficients bounded
          (-3*scale) state a aReturned
      _=scalar (((-3*scale : Int) : ZMod p)) := (map_intCast scalar (-3*scale)).symm
      _=scalar (-3*(j : ZMod p)/((j : ZMod p)-1728)) :=
        congrArg scalar (SEAAtkinWholeInitial.scaled_a_field host p j scale scaled)
  have bValue : decode b=scalar (-2*(j : ZMod p)/((j : ZMod p)-1728)) := by
    calc
      decode b=((-2*scale : Int) : SEAQuotientTargetSemantics.Value p quotient.initial) :=
        SEAAtkinWholeInitial.constant_decodes host p quotient bits columns input.relation.coefficients bounded
          (-2*scale) _ b bReturned
      _=scalar (((-2*scale : Int) : ZMod p)) := (map_intCast scalar (-2*scale)).symm
      _=scalar (-2*(j : ZMod p)/((j : ZMod p)-1728)) :=
        congrArg scalar (SEAAtkinWholeInitial.scaled_b_field host p j scale scaled)
  have aChecked : checkedValue (evaluate p ell three strict quotient.initial j) (sourceAExpression ell)=some (decode a) := by
    rw [aValue]
    exact SEACanonicalCheckedInputs.checked_source_a ell f modulus (j : ZMod p) regular
  have bChecked : checkedValue (evaluate p ell three strict quotient.initial j) (sourceBExpression ell)=some (decode b) := by
    rw [bValue]
    exact SEACanonicalCheckedInputs.checked_source_b ell f modulus (j : ZMod p) regular
  have xChecked : checkedValue (evaluate p ell three strict quotient.initial j) (etaArgument ell)=
      some (decode (SEAAtkinWholeTargetWork.x p quotient)) := by
    rw [show decode (SEAAtkinWholeTargetWork.x p quotient)=AdjoinRoot.root modulus from
      SEAAtkinWholeInitial.x_decodes p quotient]
    exact SEACanonicalCheckedInputs.checked_eta ell f modulus (j : ZMod p)
  have meaning := checked_arithmetic host p ell three strict integerRelation verification route input
    quotient.initial quotient.canonical (by have large := quotient.large; omega) j
  rw [(metadata host p ell integerRelation verification route input).2.1] at target
  exact SEAGenericTargetChecked.returned_branch_checked ops
    (SEAElkiesProposalProgram59.expressionArithmetic (liftCoefficients ell) (relation ell verification))
    (evaluate p ell three strict quotient.initial j) decode meaning ell (SEAEtaParameters.sourceS ell)
    a b (SEAAtkinWholeTargetWork.x p quotient) (sourceAExpression ell) (sourceBExpression ell) (etaArgument ell)
    aChecked bChecked xChecked _ answer target

end Cryptopals.SEAAtkinWholeBranch
