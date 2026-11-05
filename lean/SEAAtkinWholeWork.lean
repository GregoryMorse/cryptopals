import SEAAtkinWholeProgram

set_option autoImplicit false
set_option Elab.async false

/-! All-outcome original-parameter price for the complete whole-fiber
guard. The canonical j domain comes from the parent's actual prelude.
Neither an accepted order nor successful quotient inverses are premises. -/
namespace Cryptopals.SEAAtkinWholeWork

open SEAEtaNewtonLayout SEAAtkinWholeInput SEAAtkinWholeProgram

attribute [local irreducible] SEAAtkinWholeHeaderWork.compute SEAAtkinWholeHeaderWork.budget
  SEAElkiesSpecializeWork.compute SEAAtkinWholeFiberWork.budget SEAAtkinDegreeShapeWork.cost SEAAtkinDegreeShapeWork.budget
  SEAQuotientConstructionWork.execute SEAQuotientConstructionWork.budget SEAAtkinWholeScaleWork.compute SEAAtkinWholeScaleWork.budget
  SEAAtkinWholeTargetWork.run SEAAtkinWholeTargetWork.bodyBudget

theorem complete_cost (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) (j : Int) (canonical : 0≤j ∧ j<p) :
    (compute host p ell three integerRelation verification route input j).work≤
      budget host p ell integerRelation verification p.size := by
  have jBits := SchoofCrtStepWork.canonical_bits j p p.size canonical (Nat.le_refl _)
  have headerCost := SEAAtkinWholeHeaderWork.complete_cost host p ell p.size j jBits
  have scaleCost := SEAAtkinWholeScaleWork.complete_cost host p j jBits
  unfold compute
  dsimp only
  split
  · rename_i accepted
    have strict := (SEAAtkinWholeHeaderWork.accepted_boundaries host p ell j accepted).2
    let fiber := SEAAtkinWholeFiberWork.fiber host p ell integerRelation verification route input j
    have specializeCost := SEAAtkinWholeFiberWork.complete_cost host p ell three strict integerRelation verification route input j p.size jBits
    have fiberLength : fiber.cells.length=ell+2 := SEAAtkinWholeFiberWork.length host p ell three strict integerRelation verification route input j
    have shapeCost := SEAAtkinDegreeShapeWork.complete_cost p ell fiber
    rw [fiberLength] at shapeCost
    change SEAAtkinDegreeShapeWork.cost ell
      (SEAAtkinWholeFiberWork.fiber host p ell integerRelation verification route input j).cells≤
      SEAAtkinDegreeShapeWork.budget p ell (ell+2) at shapeCost
    split
    · rename_i shape
      let quotient := SEAAtkinDegreeInput.quotient p ell fiber (by omega) shape
      have degree : quotient.initial.length=ell+1 := SEAAtkinDegreeInput.quotient_length p ell fiber (by omega) shape
      have setupCost := SEAQuotientConstructionWork.complete_cost host p p.size (Nat.lt_size_self p) quotient.initial quotient.canonical
      rw [degree] at setupCost
      cases found : (SEAAtkinWholeScaleWork.compute host p j).value with
      | none =>
          dsimp only
          change (SEAAtkinWholeHeaderWork.compute host p ell j).work+
            (SEAElkiesSpecializeWork.compute host p j input.relation).work+
            SEAAtkinDegreeShapeWork.cost ell (SEAAtkinWholeFiberWork.fiber host p ell integerRelation verification route input j).cells+
            (SEAQuotientConstructionWork.execute host p quotient.initial).cost+
            (SEAAtkinWholeScaleWork.compute host p j).work+5≤_
          unfold budget
          omega
      | some scale =>
          have scaleRange := SEAAtkinWholeScaleWork.returned_canonical host p j scale found
          have constants := raw_constants p scale scaleRange
          have bounded := SEAAtkinWholeInput.coefficient_bounds host p ell three strict integerRelation verification route input
          let state : SEAAtkinWholeTargetWork.State p quotient.initial :=
            ⟨(SEAQuotientConstructionWork.execute host p quotient.initial).cache,
              SEAQuotientArithmeticWork.initialized_cache host p quotient.initial (by have large := quotient.large; omega)⟩
          let target := SEAAtkinWholeTargetWork.run host p quotient
            (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) (SEAElkiesRelationWork.width ell)
            input.relation.coefficients bounded ell input.relation.s (-3*scale) (-2*scale) state
          have targetCost : target.cost≤SEAAtkinWholeTargetWork.bodyBudget host p quotient.initial.length
              (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) (SEAElkiesRelationWork.width ell)
              input.relation.coefficients.length ell input.relation.s (p.size+3) :=
            (SEAAtkinWholeTargetWork.run_bounded host p quotient
            (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) (SEAElkiesRelationWork.width ell)
            input.relation.coefficients bounded ell input.relation.s (p.size+3) (-3*scale) (-2*scale)
            constants.1 constants.2.1).1 state True.intro
          conv_rhs at targetCost =>
            rw [degree,SEAAtkinWholeInput.rows host p ell three strict integerRelation verification route input,
              (SEAAtkinWholeInput.metadata host p ell integerRelation verification route input).2.1]
          dsimp only
          change (SEAAtkinWholeHeaderWork.compute host p ell j).work+
            (SEAElkiesSpecializeWork.compute host p j input.relation).work+
            SEAAtkinDegreeShapeWork.cost ell (SEAAtkinWholeFiberWork.fiber host p ell integerRelation verification route input j).cells+
            (SEAQuotientConstructionWork.execute host p quotient.initial).cost+
            (SEAAtkinWholeScaleWork.compute host p j).work+constantCost scale+target.cost+16≤_
          unfold budget
          omega
    · dsimp only
      unfold budget
      omega
  · dsimp only
    unfold budget
    omega

end Cryptopals.SEAAtkinWholeWork
