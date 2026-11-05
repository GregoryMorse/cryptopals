import SEAAtkinWholeBranch
import SEAAtkinWholeProgram
import SEAQuotientNormDomain59

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1600000

/-! The actual independently specialized modulus is the universal eta
fiber. Executed success in this entire quotient therefore establishes
the research denominator-norm domain without a supplied unit witness. -/
namespace Cryptopals.SEAAtkinWholeNorm

open SEAEtaNewtonLayout SEAAtkinWholeInput SchoofFixedCanonicalArrays
open SEACompiledCanonicalKernel59 SEAUnitCheckedExpression59 SEAEtaLocalizedNorm59
open SEACompiledKernelProduct59

theorem quotient_polynomial (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) (j : Int)
    (shape : SEAAtkinDegreeInput.Shape p ell (SEAAtkinWholeFiberWork.fiber host p ell integerRelation verification route input j)) :
    denote p ((SEAAtkinDegreeInput.quotient p ell
      (SEAAtkinWholeFiberWork.fiber host p ell integerRelation verification route input j) (by omega) shape).initial++[1])=
        SEAEtaUniversalNewton59.fiber ell verification (j : ZMod p) := by
  let fiber := SEAAtkinWholeFiberWork.fiber host p ell integerRelation verification route input j
  change denote p (fiber.cells.dropLast++[1])=_
  rw [←SEAAtkinDegreeInput.decomposition p ell fiber shape]
  exact SEAAtkinWholeFiberWork.polynomial host p ell three strict integerRelation verification route input j

theorem norm_of_checked (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (verification : Nat) (initial : List Int) (j : Int)
    (polynomial : denote p (initial++[1])=SEAEtaUniversalNewton59.fiber ell verification (j : ZMod p))
    (checked : ∃ value : SEAQuotientTargetSemantics.Value p initial,
      checkedValue (SEAAtkinWholeChecked.evaluate p ell three strict initial j) (branchWitness ell verification)=some value) :
    (Polynomial.eval₂RingHom
      (primeSpecialization p ell (SEAElkiesRelationInput.prime_gap p ell three strict)) (j : ZMod p))
        (denominatorNorm ell verification)≠0 := by
  change ∃ value : AdjoinRoot (denote p (initial++[1])),
    checkedValue (SEAQuotientDomain59.quotientMap
      (primeSpecialization p ell (SEAElkiesRelationInput.prime_gap p ell three strict))
      (denote p (initial++[1])) (j : ZMod p)) (branchWitness ell verification)=some value at checked
  rw [polynomial] at checked
  obtain ⟨value,accepted⟩ := checked
  exact SEAQuotientNormDomain59.quotient_branch_establishes_norm_domain ell verification (by omega)
    (primeSpecialization p ell (SEAElkiesRelationInput.prime_gap p ell three strict))
    (algebraMap (ZMod p) (AlgebraicClosure (ZMod p))) (j : ZMod p) value accepted

attribute [local irreducible] SEAAtkinWholeHeaderWork.compute SEAElkiesSpecializeWork.compute
  SEAAtkinWholeScaleWork.compute SEAQuotientConstructionWork.execute SEAAtkinWholeTargetWork.run

theorem passed_header (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) (j : Int)
    (passed : (SEAAtkinWholeProgram.compute host p ell three integerRelation verification route input j).passed=true) :
    (SEAAtkinWholeHeaderWork.compute host p ell j).accepted=true := by
  unfold SEAAtkinWholeProgram.compute at passed
  dsimp only at passed
  split at passed
  · assumption
  · cases passed

theorem passed_norm (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) (j : Int)
    (passed : (SEAAtkinWholeProgram.compute host p ell three integerRelation verification route input j).passed=true) :
    (Polynomial.eval₂RingHom
      (primeSpecialization p ell (SEAElkiesRelationInput.prime_gap p ell three strict)) (j : ZMod p))
        (denominatorNorm ell verification)≠0 := by
  unfold SEAAtkinWholeProgram.compute at passed
  dsimp only at passed
  split at passed
  · rename_i header
    have regular := ((SEAAtkinWholeHeaderWork.accepted_iff host p ell j).mp header).2.2
    split at passed
    · rename_i shape
      let fiber := SEAAtkinWholeFiberWork.fiber host p ell integerRelation verification route input j
      let quotient := SEAAtkinDegreeInput.quotient p ell fiber (by omega) shape
      cases scaled : (SEAAtkinWholeScaleWork.compute host p j).value with
      | none => simp only [scaled] at passed; cases passed
      | some scale =>
          let state := SEAAtkinWholeTargetWork.initialState host p quotient
          let target := SEAAtkinWholeTargetWork.run host p quotient
            (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) (SEAElkiesRelationWork.width ell)
            input.relation.coefficients (coefficient_bounds host p ell three strict integerRelation verification route input)
            ell input.relation.s (-3*scale) (-2*scale) state
          have found : target.value.isSome=true := by
            simpa only [scaled,target,state,SEAAtkinWholeTargetWork.initialState,quotient,fiber] using passed
          cases result : target.value with
          | none => simp only [result,Option.isSome_none,Bool.false_eq_true] at found
          | some answer =>
              have checked := SEAAtkinWholeBranch.returned_checked host p ell three strict integerRelation verification route
                input quotient j scale regular scaled state answer result
              exact norm_of_checked p ell three strict verification quotient.initial j
                (quotient_polynomial host p ell three strict integerRelation verification route input j shape) checked
    · cases passed
  · cases passed

end Cryptopals.SEAAtkinWholeNorm
