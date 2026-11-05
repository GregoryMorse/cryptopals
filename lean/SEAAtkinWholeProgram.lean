import SEAAtkinWholeHeaderWork
import SEAAtkinWholeFiberWork
import SEAAtkinWholeTargetWork

set_option autoImplicit false
set_option Elab.async false

/-! Literal whole-fiber guard order: header, independent specialization,
shape, fresh quotient, fresh scalar inverse, both raw constants and the
complete generic target. The failed target and failed inverse retain all
prior work. No selected root or supplied unit certificate is an input. -/
namespace Cryptopals.SEAAtkinWholeProgram

open SEAEtaNewtonLayout SEAAtkinWholeInput

structure Report where
  passed : Bool
  work : Nat

noncomputable def compute (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) (j : Int) : Report :=
  let header := SEAAtkinWholeHeaderWork.compute host p ell j
  if accepted : header.accepted=true then
    let strict := (SEAAtkinWholeHeaderWork.accepted_boundaries host p ell j accepted).2
    let specialized := SEAElkiesSpecializeWork.compute host p j input.relation
    let fiber := SEAAtkinWholeFiberWork.fiber host p ell integerRelation verification route input j
    let before := header.work+specialized.work+SEAAtkinDegreeShapeWork.cost ell fiber.cells
    if shape : SEAAtkinDegreeInput.Shape p ell fiber then
      let quotient := SEAAtkinDegreeInput.quotient p ell fiber (by omega) shape
      let setup := SEAQuotientConstructionWork.execute host p quotient.initial
      let scaled := SEAAtkinWholeScaleWork.compute host p j
      match scaled.value with
      | none => ⟨false,before+setup.cost+scaled.work+5⟩
      | some scale =>
          let state : SEAAtkinWholeTargetWork.State p quotient.initial :=
            ⟨setup.cache,SEAQuotientArithmeticWork.initialized_cache host p quotient.initial (by have large := quotient.large; omega)⟩
          let target := SEAAtkinWholeTargetWork.run host p quotient
            (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) (SEAElkiesRelationWork.width ell)
            input.relation.coefficients
            (SEAAtkinWholeInput.coefficient_bounds host p ell three strict integerRelation verification route input)
            ell input.relation.s (-3*scale) (-2*scale) state
          ⟨target.value.isSome,before+setup.cost+scaled.work+constantCost scale+target.cost+16⟩
    else ⟨false,before+3⟩
  else ⟨false,header.work+2⟩

def budget (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (integerRelation : Bool) (verification jBits : Nat) : Nat :=
  SEAAtkinWholeHeaderWork.budget p ell jBits+
  SEAAtkinWholeFiberWork.budget host p ell integerRelation verification jBits+
  SEAAtkinDegreeShapeWork.budget p ell (ell+2)+
  SEAQuotientConstructionWork.budget p.size (ell+1)+SEAAtkinWholeScaleWork.budget p+constantBudget p+
  SEAAtkinWholeTargetWork.bodyBudget host p (ell+1)
    (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) (SEAElkiesRelationWork.width ell)
    (ell+2) ell (SEAEtaParameters.sourceS ell) (p.size+3)+16

end Cryptopals.SEAAtkinWholeProgram
