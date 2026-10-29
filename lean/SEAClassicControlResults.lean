import SEAClassicControlWork

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Exact successful-control witnesses. The empty nonsquare outcome stays
distinct from failure, and an exceptional result retains its actual root
and sign-stage witnesses. Returned lists are ordered, unique and of size
at most two without any successful-transcript premise in a work theorem. -/
namespace Cryptopals.SEAClassicControlResults

open SEAStateResult SEAHeightProgram SEAClassicBranchFrames SEAClassicTargetValues
open SEAClassicControlWork

theorem unit_returned {T : Type} (action : Action T Unit) (state : Unit) (value : T)
    (returned : (action state).value=some value) : (action ()).value=some value := by
  cases state
  exact returned

theorem regular_result (q : Parameters) (ready : Environment) (outputs : List (Target Int))
    (returned : (SEAClassicControlWork.regular q ready ()).value=some outputs) :
    ∃ after, (branch q true ready ()).value=some after ∧ outputs=[SEAClassicTargetValues.regular q.csharp after] := by
  obtain ⟨after,found,last⟩ := returned_bind _ _ () outputs returned
  change some [SEAClassicTargetValues.regular q.csharp after]=some outputs at last
  exact ⟨after,found,(Option.some.inj last).symm⟩

theorem after_root_result (q : Parameters) (ready : Environment) (root : Int) (outputs : List (Target Int))
    (returned : (afterRoot q ready root ()).value=some outputs) :
    ∃ after, (signs q ready root ()).value=some after ∧ outputs=signed q.csharp after := by
  obtain ⟨after,found,last⟩ := returned_bind _ _ () outputs returned
  change some (signed q.csharp after)=some outputs at last
  exact ⟨after,found,(Option.some.inj last).symm⟩

theorem exceptional_result (q : Parameters) [Fact (Nat.Prime q.p)] (ready : Environment)
    (outputs : List (Target Int)) (returned : (exceptional q ready ()).value=some outputs) :
    ∃ raw, (branch q false ready ()).value=some raw ∧ SEANativeRootCounterWork.Allowed q.csharp q.p ∧
      (((SEAClassicRootBoundary.root q raw q.p.size ()).value=some none ∧ outputs=[]) ∨
        ∃ root after, (SEAClassicRootBoundary.root q raw q.p.size ()).value=some (some root) ∧
          (signs q raw root ()).value=some after ∧ outputs=signed q.csharp after) := by
  obtain ⟨raw,rawFound,later⟩ := returned_bind _ _ () outputs returned
  have laterUnit := unit_returned _ _ outputs later
  obtain ⟨limit,counterFound,rootLater⟩ := returned_bind _ _ () outputs laterUnit
  change (SEANativeRootCounterWork.prepare q.csharp q.p).value=some limit at counterFound
  obtain ⟨allowed,exactLimit⟩ := (SEANativeRootCounterWork.returned_iff q.csharp q.p limit).mp counterFound
  subst limit
  have rootUnit := unit_returned _ _ outputs rootLater
  obtain ⟨result,rootFound,last⟩ := returned_bind _ _ () outputs rootUnit
  refine ⟨raw,rawFound,allowed,?_⟩
  cases result with
  | none =>
    change some ([] : List (Target Int))=some outputs at last
    exact Or.inl ⟨rootFound,(Option.some.inj last).symm⟩
  | some root =>
    have finalUnit := unit_returned (afterRoot q raw root) _ outputs last
    obtain ⟨after,signFound,same⟩ := after_root_result q raw root outputs finalUnit
    exact Or.inr ⟨root,after,rootFound,signFound,same⟩

theorem whole_branch (q : Parameters) [Fact (Nat.Prime q.p)] (outputs : List (Target Int))
    (returned : (compute q ()).value=some outputs) :
    ∃ ready, (prepare q ()).value=some ready ∧
      ((ready (SEAClassicBranchLayout.djRegister q.csharp)=0 ∧ (exceptional q ready ()).value=some outputs) ∨
        (ready (SEAClassicBranchLayout.djRegister q.csharp)≠0 ∧ (SEAClassicControlWork.regular q ready ()).value=some outputs)) := by
  obtain ⟨ready,found,later⟩ := returned_bind _ _ () outputs returned
  change ((if ready (SEAClassicBranchLayout.djRegister q.csharp)=0 then exceptional q ready
    else SEAClassicControlWork.regular q ready) _).value=some outputs at later
  by_cases zero : ready (SEAClassicBranchLayout.djRegister q.csharp)=0
  · rw [ite_eq_left zero] at later
    exact ⟨ready,found,Or.inl ⟨zero,unit_returned _ _ outputs later⟩⟩
  · rw [ite_eq_right zero] at later
    exact ⟨ready,found,Or.inr ⟨zero,unit_returned _ _ outputs later⟩⟩

theorem returned_ordered_unique_pair (q : Parameters) [Fact (Nat.Prime q.p)] (outputs : List (Target Int))
    (returned : (compute q ()).value=some outputs) :
    outputs.length ≤ 2 ∧ outputs.Nodup ∧ outputs.Pairwise (fun left right => left.b < right.b) := by
  obtain ⟨ready,_,branches⟩ := whole_branch q outputs returned
  rcases branches with ⟨_,exceptionalFound⟩ | ⟨_,regularFound⟩
  · obtain ⟨raw,_,_,outcomes⟩ := exceptional_result q ready outputs exceptionalFound
    rcases outcomes with ⟨_,empty⟩ | ⟨root,after,_,_,same⟩
    · subst outputs; simp
    · subst outputs
      refine ⟨?_,signed_unique q.csharp after,signed_ordered q.csharp after⟩
      rw [signed_length]
      split_ifs <;> omega
  · obtain ⟨after,_,same⟩ := regular_result q ready outputs regularFound
    subst outputs
    simp

end Cryptopals.SEAClassicControlResults
