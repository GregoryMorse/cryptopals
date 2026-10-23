import SEAQuotientNormDomain59
import SEAGeneratedAtkinTrace59

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! The generated-source Atkin theorem now accepts the result of an
explicit whole-fiber unit-check program, rather than assuming nonvanishing
of a symbolic denominator resultant. Both hosts enforce that program before
returning a restriction; full counting-controller integration is separate. -/
namespace Cryptopals.SEAUnitGuardedAtkin59

open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEACyclicKernelFrobenius59
open SEAUnitCheckedExpression59 SEAQuotientDomain59 SEAQuotientNormDomain59
open SEACompiledCanonicalKernel59 SEAGeneratedAtkinTrace59 SEAEtaGeneratedRows59

noncomputable def guardedDegree (p ell terms : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    (admissible : ell+1 < p) (a b : ZMod p) (integerRelation : Bool) : Option Nat :=
  match SEAAtkinDegreeController.fastDegreeModel p ell
      (generatedCells p ell terms integerRelation (sourceJ p a b)) with
  | none => none
  | some order =>
    if (checkedValue
      (quotientMap (primeSpecialization p ell admissible)
        (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)) (jInvariant a b))
      (branchWitness ell terms)).isSome then some order else none

theorem unit_guarded_generated_fast_order
    (p ell terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2 < ell) (admissible : ell+1 < p) (a b : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic] (aNonzero : a≠0) (bNonzero : b≠0)
    (checked : ∃ result, checkedValue
      (quotientMap (primeSpecialization p ell admissible)
        (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)) (jInvariant a b))
      (branchWitness ell terms)=some result)
    (integerRelation : Bool) (order : Nat)
    (accepted : SEAAtkinDegreeController.fastDegreeModel p ell
      (generatedCells p ell terms integerRelation (sourceJ p a b))=some order) :
    ((SchoofTorsionRing.shortCurve a b).frobeniusTrace:ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell (Nat.card (ZMod p):ZMod ell) order := by
  obtain ⟨result,checked⟩ := checked
  have domain := quotient_branch_establishes_norm_domain ell terms large
    (primeSpecialization p ell admissible) (algebraMap (ZMod p) (Ω p)) (jInvariant a b) result checked
  exact generated_fast_order_retains_actual_trace p ell terms large admissible a b
    aNonzero bNonzero domain integerRelation order accepted

theorem guarded_degree_retains_actual_trace
    (p ell terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2 < ell) (admissible : ell+1 < p) (a b : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic] (aNonzero : a≠0) (bNonzero : b≠0)
    (integerRelation : Bool) (order : Nat)
    (accepted : guardedDegree p ell terms admissible a b integerRelation=some order) :
    ((SchoofTorsionRing.shortCurve a b).frobeniusTrace:ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell (Nat.card (ZMod p):ZMod ell) order := by
  cases degree : SEAAtkinDegreeController.fastDegreeModel p ell
      (generatedCells p ell terms integerRelation (sourceJ p a b)) with
  | none => simp only [guardedDegree,degree] at accepted; contradiction
  | some actualOrder =>
    cases checked : checkedValue
        (quotientMap (primeSpecialization p ell admissible)
          (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)) (jInvariant a b))
        (branchWitness ell terms) with
    | none => simp only [guardedDegree,degree,checked,Option.isSome_none] at accepted; contradiction
    | some result =>
      have same : actualOrder=order := Option.some.inj (by
        simpa only [guardedDegree,degree,checked,Option.isSome_some,ite_true] using accepted)
      subst order
      exact unit_guarded_generated_fast_order p ell terms large admissible a b aNonzero bNonzero
        ⟨result,checked⟩ integerRelation actualOrder degree

end Cryptopals.SEAUnitGuardedAtkin59
