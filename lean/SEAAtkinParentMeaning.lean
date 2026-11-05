import SEAAtkinParentGeometry
import SEAAtkinCandidateCompleteness

set_option autoImplicit false
set_option Elab.async false

/-! Accepted original-input parent returns retain the original curve's
actual trace and its opposite, with the complete canonical candidate set.
No successful subcall transcript is an external premise. -/
namespace Cryptopals.SEAAtkinParentMeaning

open SEAEtaNewtonLayout SEAAtkinParentProgram

noncomputable def trace (p : Nat) [Fact (Nat.Prime p)] (a b : Int) : Int :=
  (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).frobeniusTrace

def Complete (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int) (answer : Restriction) : Prop :=
  answer.ell=ell ∧ ell.Prime ∧ answer.traces≠[] ∧
    answer.traces.Pairwise (·<·) ∧ answer.traces.Nodup ∧ answer.traces.length≤ell ∧
    (trace p a b : ZMod ell).val∈answer.traces ∧ (-(trace p a b : ZMod ell)).val∈answer.traces ∧
    ∀ [Fact (Nat.Prime ell)], ∀ t : Nat, t∈answer.traces ↔ t<ell ∧
      (t : ZMod ell)∈SEAAtkinCandidateScan.candidates ell (p : ZMod ell) answer.order

attribute [local irreducible] SEAAtkinParentPreludeWork.compute SEAElkiesGeneratedSpecializationWork.compute
  SEAAtkinDegreeWork.compute SEAAtkinWholeProgram.compute SEAAtkinCandidatePublicWork.compute

theorem returned_complete (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (answer : Restriction)
    (returned : (compute host p ell a b integerRelation verification route).result=some (some answer)) :
    Complete p ell a b answer := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · cases returned
  · rename_i j ready
    have domain := SEAAtkinParentPreludeMeaning.returned_domain host p ell a b j ready
    let prime : Fact (Nat.Prime ell) := ⟨domain.1.2.2.1⟩
    have three : 3≤ell := domain.1.2.1
    split at returned
    · cases returned
    · rename_i value made
      split at returned
      · cases returned
      · rename_i order found
        split at returned
        · rename_i passed
          have retained := SEAAtkinParentGeometry.actual_trace_candidate host p ell three a b j ready
            integerRelation verification route value made order found passed
          split at returned
          · cases returned
          · rename_i values candidates
            split at returned
            · cases returned
            · rename_i nonempty
              have same : (⟨ell,order,values⟩ : Restriction)=answer := Option.some.inj (Option.some.inj returned)
              subst answer
              have ordered := SEAAtkinCandidatePublicMeaning.returned_ordered host ell (p : Int) order values candidates
              have actual := (SEAAtkinCandidatePublicMeaning.returned_field_membership host ell (p : Int) order values candidates
                (trace p a b : ZMod ell)).mpr (by simpa only [Int.cast_natCast,trace] using retained)
              have opposite := (SEAAtkinCandidatePublicMeaning.returned_both_signs host ell (p : Int) order values candidates
                (trace p a b : ZMod ell)).mpr actual
              refine ⟨rfl,domain.1.2.2.1,nonempty,ordered.1,ordered.2.1,ordered.2.2,actual,opposite,?_⟩
              intro certifiedPrime t
              simpa only [Int.cast_natCast] using
                SEAAtkinCandidatePublicMeaning.returned_membership host ell (p : Int) order values candidates t
        · cases returned

end Cryptopals.SEAAtkinParentMeaning
