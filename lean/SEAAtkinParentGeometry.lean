import SEAAtkinWholeNorm
import SEAAtkinParentProgram
import SEAOriginalAtkinTrace59

set_option autoImplicit false
set_option Elab.async false

/-! Compose the executed parent stages with the existing Frobenius
geometry. The whole-fiber guard derives the denominator domain. The
original/canonical coordinate scaling may negate the trace, and the
complete Atkin candidate set preserves both signs. -/
namespace Cryptopals.SEAAtkinParentGeometry

open SEAEtaNewtonLayout SEAAtkinParentPreludeWork

theorem j_invariant (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b j : Int)
    (ready : (compute host p ell a b).result=some (some j)) :
    (j : ZMod p)=SEAEtaCanonicalModel59.jInvariant (a : ZMod p) (b : ZMod p) := by
  rw [SEAAtkinParentPreludeMeaning.returned_field host p ell a b j ready]
  unfold SEAEtaCanonicalModel59.jInvariant SEAEtaCanonicalModel59.cubicDiscriminant
  congr 1
  ring

theorem generated_polynomial (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (j : Int) (value : SEAElkiesGeneratedSpecializationWork.Value)
    (generated : (SEAElkiesGeneratedSpecializationWork.compute host p ell integerRelation verification route j).value=some value) :
    SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p value.coefficients)=
      SEAEtaUniversalNewton59.fiber ell verification (j : ZMod p) := by
  have details := SEAAtkinParentGeneratedWork.returned_details host p ell integerRelation verification route j value generated
  have values := SEAElkiesSpecializeWork.returned_values host p j value.relation value.coefficients details.2
  have actual := SEAAtkinParentRelationDomain.returned_exact host p ell three integerRelation verification route value.relation details.1
  rw [values,actual]
  exact SEAElkiesSpecializationMeaning.expected_polynomial host p ell three strict integerRelation verification route j

theorem actual_trace_candidate (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (a b j : Int) (ready : (compute host p ell a b).result=some (some j))
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (value : SEAElkiesGeneratedSpecializationWork.Value)
    (generated : (SEAElkiesGeneratedSpecializationWork.compute host p ell integerRelation verification route j).value=some value)
    (order : Nat)
    (degree : (SEAAtkinDegreeWork.compute host p ell
      (SEAAtkinParentGeneratedWork.degreeInput host p ell integerRelation verification route j value generated) (by omega)).value=some order)
    (passed : (SEAAtkinWholeProgram.compute host p ell three integerRelation verification route
      (SEAAtkinWholeInput.fromGenerated host p ell three integerRelation verification route j value generated) j).passed=true) :
    ((SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).frobeniusTrace : ZMod ell)∈
      SEAAtkinCandidateScan.candidates ell (p : ZMod ell) order := by
  classical
  let nonzeroLevel : NeZero ell := ⟨by omega⟩
  let input := SEAAtkinWholeInput.fromGenerated host p ell three integerRelation verification route j value generated
  have header := SEAAtkinWholeNorm.passed_header host p ell three integerRelation verification route input j passed
  have strict := (SEAAtkinWholeHeaderWork.accepted_boundaries host p ell j header).2
  have norm := SEAAtkinWholeNorm.passed_norm host p ell three strict integerRelation verification route input j passed
  have polynomial := generated_polynomial host p ell three strict integerRelation verification route j value generated
  have invariant := j_invariant host p ell a b j ready
  rw [invariant] at norm polynomial
  let elliptic : (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic :=
    SEAAtkinParentPreludeMeaning.returned_elliptic host p ell a b j ready
  have nonzero := SEAAtkinParentPreludeMeaning.returned_coefficients_nonzero host p ell a b j ready
  have source := degree
  rw [SEAAtkinDegreeMeaning.erases] at source
  have fast : SEAAtkinDegreeController.fastDegreeModel p ell value.coefficients=some order := by
    rw [SEAAtkinDegreeController.fast_degree_model_eq_source]
    exact source
  have retained := SEAOriginalAtkinTrace59.original_fast_order_retains_actual_trace p ell verification (by omega)
    (SEAElkiesRelationInput.prime_gap p ell three strict) (a : ZMod p) (b : ZMod p)
    nonzero.1 nonzero.2 norm value.coefficients polynomial order fast
  simpa only [Nat.card_zmod] using retained

end Cryptopals.SEAAtkinParentGeometry
