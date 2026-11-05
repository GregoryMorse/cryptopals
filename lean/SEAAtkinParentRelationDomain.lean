import SEAElkiesRelationWork

set_option autoImplicit false
set_option Elab.async false

/-! The real generator's domain before the later all-roots boundary.
Integer generation has no characteristic restriction. Modular generation
rejects a nonunit Newton denominator before computing any series. A
returned relation derives its own admissibility and original envelopes. -/
namespace Cryptopals.SEAAtkinParentRelationDomain

open SEAElkiesRelationInput SEAEtaNewtonLayout

def Allowed (p ell : Nat) (integerRelation : Bool) : Prop := integerRelation=true ∨ ell<p

theorem integer_admissible (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (verification : Nat) (route : Route) :
    SEAEtaNewtonCoreResults.Admissible (ready host p ell true verification route).context ell := by
  intro q mode
  change none=some q at mode
  cases mode

theorem admissible_iff (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route) :
    SEAEtaNewtonCoreResults.Admissible (ready host p ell integerRelation verification route).context ell ↔
      Allowed p ell integerRelation := by
  cases integerRelation with
  | true =>
      simp only [Allowed,true_or,iff_true]
      exact integer_admissible host p ell verification route
  | false =>
      simp only [Allowed,Bool.false_eq_true,false_or]
      constructor
      · intro admissible
        by_contra strict
        have coprime := admissible p rfl p (Fact.out : Nat.Prime p).pos (by omega)
        have same : p=1 := by simpa only [Nat.coprime_self] using coprime
        exact (Fact.out : Nat.Prime p).ne_one same
      · intro strict
        exact SEAElkiesRelationInput.admissible host p ell three strict false verification route

theorem body_returned_admissible (data : SEAEtaEntryData.Ready) (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAEtaGeneratorWork.body data).relation=some relation) :
    SEAEtaNewtonCoreResults.Admissible data.context data.ell := by
  cases failed : (SEASeriesDenominatorValidation.validate data.context (data.ell+1)).failure with
  | none => exact (SEAEtaEntryDomains.denominator_accepted_iff data.context data.ell).mp failed
  | some bad =>
      rw [(SEAEtaGeneratorWork.body_denominator_rejected data bad failed).1] at returned
      cases returned

theorem returned_admissible (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route)
    (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAElkiesRelationWork.compute host p ell integerRelation verification route).relation=some relation) :
    SEAEtaNewtonCoreResults.Admissible (ready host p ell integerRelation verification route).context ell := by
  have entered := entry_returns host p ell three integerRelation verification route
  have reached := SEAEtaGeneratorWork.returned_body host (input p ell integerRelation verification route) _ entered
  exact body_returned_admissible _ relation (reached.1.symm.trans returned)

theorem compute_returns (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route)
    (allowed : Allowed p ell integerRelation) :
    (SEAElkiesRelationWork.compute host p ell integerRelation verification route).relation=
      some (SEAElkiesRelationWork.relation host p ell integerRelation verification route) := by
  let nonzero : NeZero ell := ⟨by omega⟩
  let readyNonzero : NeZero (ready host p ell integerRelation verification route).ell := ⟨by change ell≠0; omega⟩
  let readyPrime : Fact (Nat.Prime (ready host p ell integerRelation verification route).ell) := ⟨(Fact.out : Nat.Prime ell)⟩
  have admissible := (admissible_iff host p ell three integerRelation verification route).mpr allowed
  have reached := SEAEtaGeneratorWork.returned_body host (input p ell integerRelation verification route) _
    (entry_returns host p ell three integerRelation verification route)
  exact reached.1.trans (SEAEtaGeneratorWork.body_returns (ready host p ell integerRelation verification route) admissible).1

theorem returned_exact (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route)
    (relation : SEAEtaGeneratorWork.Relation)
    (returned : (SEAElkiesRelationWork.compute host p ell integerRelation verification route).relation=some relation) :
    relation=SEAElkiesRelationWork.relation host p ell integerRelation verification route := by
  have allowed := (admissible_iff host p ell three integerRelation verification route).mp
    (returned_admissible host p ell three integerRelation verification route relation returned)
  exact (Option.some.inj ((compute_returns host p ell three integerRelation verification route allowed).symm.trans returned)).symm

theorem rejected (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route)
    (denied : ¬Allowed p ell integerRelation) :
    (SEAElkiesRelationWork.compute host p ell integerRelation verification route).relation=none := by
  cases found : (SEAElkiesRelationWork.compute host p ell integerRelation verification route).relation with
  | none => rfl
  | some relation =>
      exact False.elim (denied ((admissible_iff host p ell three integerRelation verification route).mp
        (returned_admissible host p ell three integerRelation verification route relation found)))

theorem row_count (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route)
    (allowed : Allowed p ell integerRelation) :
    (SEAElkiesRelationWork.relation host p ell integerRelation verification route).coefficients.length=ell+2 := by
  let nonzero : NeZero ell := ⟨by omega⟩
  change (SEAEtaNormalizeWork.compute (SEAEtaNewtonCoreResults.outputs (context host p integerRelation) route ell verification)).rows.length=ell+2
  rw [SEAEtaNormalizeWork.row_count]
  exact SEAEtaNormalizedBounds.source_length (context host p integerRelation) route ell verification
    ((admissible_iff host p ell three integerRelation verification route).mpr allowed)

theorem coefficient_bounds (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route)
    (allowed : Allowed p ell integerRelation) :
    SEAEtaNormalizeWork.InputsBounded (SEAElkiesRelationWork.relation host p ell integerRelation verification route).coefficients
      (SEAElkiesRelationWork.width ell) (SEAElkiesRelationWork.coefficientBits host p ell integerRelation verification) := by
  let nonzero : NeZero ell := ⟨by omega⟩
  apply SEAElkiesRelationWork.normalized_inputs_bounded
  exact SEAEtaNormalizedBounds.original_input_bounds (context host p integerRelation) route ell verification
    ((admissible_iff host p ell three integerRelation verification route).mpr allowed)

theorem leading_row (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route)
    (allowed : Allowed p ell integerRelation) :
    ((SEAElkiesRelationWork.relation host p ell integerRelation verification route).coefficients.getD (ell+1) [])=[1] := by
  let nonzero : NeZero ell := ⟨by omega⟩
  exact SEAEtaNormalizedCore.leading_row (context host p integerRelation) route ell verification
    ((admissible_iff host p ell three integerRelation verification route).mpr allowed)

end Cryptopals.SEAAtkinParentRelationDomain
