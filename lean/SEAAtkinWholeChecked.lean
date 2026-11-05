import SEAQuotientCheckedProgram
import SEALocalizedIntegralNorm
import SEACompiledCanonicalKernel59
import SEAQuotientDomain59
import SEAAtkinWholeInput

set_option autoImplicit false
set_option Elab.async false

/-! Derive the concrete generated-partial compatibility used by the
checked quotient interpreter. The caller does not supply an equal
polynomial or a certificate for the research norm. Actual generated
coefficient specifications and the integral norm identity establish it. -/
namespace Cryptopals.SEAAtkinWholeChecked

open SEAEtaNewtonLayout SEAAtkinWholeInput SEAQuotientTargetSemantics SEAQuotientTargetWork
open SchoofCanonicalCoefficients SchoofModularProductWork

noncomputable def evaluate (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (initial : List Int) (j : Int) :
    SEACompiledCanonicalKernel59.SourceRing ell→+*Value p initial :=
  SEAQuotientDomain59.quotientMap
    (SEAEtaLocalizedNorm59.primeSpecialization p ell (SEAElkiesRelationInput.prime_gap p ell three strict))
    (SchoofFixedCanonicalArrays.denote p (initial++[1])) (j : ZMod p)

theorem generated_spec (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) (initial : List Int) :
    SEAEtaNormalizedCore.Spec (Int.castRingHom (Value p initial)) ell verification input.relation.coefficients := by
  have source := SEAElkiesRelationWork.field_spec host p ell three strict integerRelation verification route
  rw [←input.actual] at source
  let scalars : ZMod p→+*Value p initial := (AdjoinRoot.mk _).comp Polynomial.C
  refine ⟨source.1,?_⟩
  intro x within n
  have cell := congrArg scalars (source.2 x within n)
  simpa only [Int.coe_castRingHom,map_intCast] using cell

theorem polynomial_compatibility (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) (initial : List Int) (j : Int) :
    MvPolynomial.map ((evaluate p ell three strict initial j).comp (SEACompiledCanonicalKernel59.liftCoefficients ell))
      (SEACompiledCanonicalKernel59.relation ell verification)=
        SEAQuotientCheckedProgram.nativePolynomial p initial input.relation.coefficients := by
  let nonzero : NeZero ell := ⟨by omega⟩
  exact (SEALocalizedIntegralNorm.actual_polynomial ell verification
    ((evaluate p ell three strict initial j).comp (SEACompiledCanonicalKernel59.liftCoefficients ell))
    input.relation.coefficients (generated_spec host p ell three strict integerRelation verification route input initial)).symm

theorem checked_arithmetic (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input host p ell integerRelation verification route) (initial : List Int)
    (canonical : Canonical p initial) (positive : 0 < initial.length) (j : Int) :
    SEAProgramCheckedSemantics.Meaning
      (arithmetic host p p.size (Nat.lt_size_self p) initial canonical positive
        (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) (SEAElkiesRelationWork.width ell)
        input.relation.coefficients
        (SEAAtkinWholeInput.coefficient_bounds host p ell three strict integerRelation verification route input))
      (SEAGenericTargetProgram.pureArithmetic (SEAElkiesProposalProgram59.expressionArithmetic
        (SEACompiledCanonicalKernel59.liftCoefficients ell) (SEACompiledCanonicalKernel59.relation ell verification)))
      (evaluate p ell three strict initial j) (fun value => decode p initial value.val) :=
  SEAQuotientCheckedProgram.checked_meaning host p p.size (Nat.lt_size_self p) initial canonical positive
    (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) (SEAElkiesRelationWork.width ell)
    input.relation.coefficients (SEAAtkinWholeInput.coefficient_bounds host p ell three strict integerRelation verification route input)
    (SEACompiledCanonicalKernel59.liftCoefficients ell) (evaluate p ell three strict initial j)
    (SEACompiledCanonicalKernel59.relation ell verification)
    (polynomial_compatibility host p ell three strict integerRelation verification route input initial j)

end Cryptopals.SEAAtkinWholeChecked
