import SEAMatchCandidateWork

set_option autoImplicit false
set_option Elab.async false

/-! Actual source-order collision-member loop. All exits retain the
counter and arithmetic work. An exhausted prefix exposes no result set. -/
namespace Cryptopals.SEAMatchBucketScanWork

open SEAMatchCandidateWork

structure Report where
  result : Except Unit (Option (List Int))
  counter : Nat
  work : Nat

def compute (csharp : Bool) (input : Parameters) (limit : Nat) (right : Int) :
    List Int → Nat → List Int → Report
  | [], counter, accumulated => ⟨.ok (some accumulated), counter, 1⟩
  | left :: rest, counter, accumulated =>
      let fee := SEACrtOrderingWork.administration limit
      if counter = limit then ⟨.ok none, counter, fee+1⟩ else
        let candidate := SEAMatchCandidateWork.compute csharp input left right
        match candidate.result with
        | .error () => ⟨.error (), counter+1, fee+candidate.work+4⟩
        | .ok none =>
            let later := compute csharp input limit right rest (counter+1) accumulated
            ⟨later.result, later.counter, fee+candidate.work+later.work+5⟩
        | .ok (some value) =>
            let inserted := SEAIntegerSetWork.insert value accumulated
            let later := compute csharp input limit right rest (counter+1) inserted.values
            ⟨later.result, later.counter, fee+candidate.work+inserted.work+later.work+6⟩

def Widths (input : Parameters) (values : List Int) : Prop :=
  ∀ value ∈ values, value.natAbs.size ≤ input.bound.size

theorem counter_bounds (csharp : Bool) (input : Parameters) (limit : Nat) (right : Int)
    (lefts : List Int) (counter : Nat) (accumulated : List Int) (fits : counter ≤ limit) :
    counter ≤ (compute csharp input limit right lefts counter accumulated).counter ∧
      (compute csharp input limit right lefts counter accumulated).counter ≤ limit := by
  induction lefts generalizing counter accumulated with
  | nil => exact ⟨Nat.le_refl _, fits⟩
  | cons left rest ih =>
      rw [compute]
      dsimp only
      split
      · exact ⟨Nat.le_refl _, fits⟩
      · rename_i available
        have next : counter+1 ≤ limit := by omega
        split
        · dsimp only
          exact ⟨by omega, next⟩
        · have later := ih (counter+1) accumulated next
          dsimp only
          omega
        · rename_i value accepted
          have later := ih (counter+1) (SEAIntegerSetWork.insert value accumulated).values next
          dsimp only
          omega

theorem complete_invariants (csharp : Bool) (input : Parameters) (limit : Nat) (right : Int)
    (lefts : List Int) (counter : Nat) (accumulated : List Int)
    (positive : ∀ item ∈ input.observations, 0 < item.ell) (fits : counter ≤ limit)
    (capacity : accumulated.length ≤ counter) (unique : accumulated.Nodup) (widths : Widths input accumulated)
    (output : List Int) (returned : (compute csharp input limit right lefts counter accumulated).result = .ok (some output)) :
    output.length ≤ (compute csharp input limit right lefts counter accumulated).counter ∧
      output.Nodup ∧ Widths input output := by
  induction lefts generalizing counter accumulated output with
  | nil =>
      have same : accumulated = output := by simpa only [compute, Except.ok.injEq, Option.some.injEq] using returned
      subst output
      exact ⟨capacity, unique, widths⟩
  | cons left rest ih =>
      by_cases stopped : counter = limit
      · simp only [compute, stopped, ite_true] at returned
        cases returned
      · simp only [compute, stopped, ite_false] at returned ⊢
        have next : counter+1 ≤ limit := by omega
        cases emitted : (SEAMatchCandidateWork.compute csharp input left right).result with
        | error failure =>
            cases failure
            simp only [emitted] at returned
            cases returned
        | ok candidate =>
            cases candidate with
            | none =>
                simp only [emitted] at returned ⊢
                exact ih (counter+1) accumulated next (by omega) unique widths output returned
            | some value =>
                simp only [emitted] at returned ⊢
                have bounded := SEAMatchCandidateWork.accepted_width csharp input left right value positive emitted
                exact ih (counter+1) (SEAIntegerSetWork.insert value accumulated).values next
                  ((SEAIntegerSetWork.insert_length value accumulated).trans (by omega))
                  (SEAIntegerSetWork.insert_nodup value accumulated unique)
                  (SEAIntegerSetWork.insert_widths value accumulated input.bound.size bounded widths) output returned

def emit (csharp : Bool) (input : Parameters) (right left : Int) : Option Int :=
  match (SEAMatchCandidateWork.compute csharp input left right).result with
  | .ok candidate => candidate
  | .error () => none

theorem complete_membership (csharp : Bool) (input : Parameters) (limit : Nat) (right : Int)
    (lefts : List Int) (counter : Nat) (accumulated output : List Int)
    (returned : (compute csharp input limit right lefts counter accumulated).result = .ok (some output)) (query : Int) :
    query ∈ output ↔ query ∈ accumulated ∨ query ∈ lefts.filterMap (emit csharp input right) := by
  induction lefts generalizing counter accumulated output with
  | nil =>
      have same : accumulated = output := by simpa only [compute, Except.ok.injEq, Option.some.injEq] using returned
      subst output
      simp
  | cons left rest ih =>
      unfold compute at returned
      dsimp only at returned
      split at returned
      · cases returned
      · split at returned
        · cases returned
        · rename_i absent
          have later := ih (counter+1) accumulated output returned
          simpa only [List.filterMap_cons, emit, absent, List.mem_cons, or_false] using later
        · rename_i value accepted
          have later := ih (counter+1) (SEAIntegerSetWork.insert value accumulated).values output returned
          rw [SEAIntegerSetWork.insert_membership] at later
          simpa only [List.filterMap_cons, emit, accepted, List.mem_cons, or_assoc] using later

def budget (input : Parameters) (leftBits rightBits limit count : Nat) : Nat :=
  count * (SEAMatchCandidateWork.budget input leftBits rightBits +
    SEAIntegerSetWork.insertBudget input.bound.size limit + SEACrtOrderingWork.administration limit + 6) + 1

theorem complete_cost (csharp : Bool) (input : Parameters) (limit : Nat) (right : Int)
    (lefts : List Int) (counter : Nat) (accumulated : List Int) (leftBits rightBits : Nat)
    (positive : ∀ item ∈ input.observations, 0 < item.ell) (fits : counter ≤ limit)
    (capacity : accumulated.length ≤ counter) (widths : Widths input accumulated)
    (leftWidths : ∀ left ∈ lefts, left.natAbs.size ≤ leftBits) (rightWidth : right.natAbs.size ≤ rightBits) :
    (compute csharp input limit right lefts counter accumulated).work ≤ budget input leftBits rightBits limit lefts.length := by
  induction lefts generalizing counter accumulated with
  | nil => simp [compute, budget]
  | cons left rest ih =>
      have candidate := SEAMatchCandidateWork.complete_cost csharp input left right leftBits rightBits positive
        (leftWidths left List.mem_cons_self) rightWidth
      have restWidths := fun value member => leftWidths value (List.mem_cons_of_mem left member)
      rw [compute]
      dsimp only
      split
      · simp only [budget, List.length_cons, Nat.add_mul, Nat.one_mul]
        omega
      · rename_i available
        have next : counter+1 ≤ limit := by omega
        split
        · simp only [budget, List.length_cons, Nat.add_mul, Nat.one_mul]
          omega
        · have later := ih (counter+1) accumulated next (by omega) widths restWidths
          dsimp only
          simp only [budget, List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢
          omega
        · rename_i value accepted
          have bounded := SEAMatchCandidateWork.accepted_width csharp input left right value positive accepted
          have inserted := SEAIntegerSetWork.insert_complete_cost value accumulated input.bound.size limit
            bounded widths (by omega)
          have later := ih (counter+1) (SEAIntegerSetWork.insert value accumulated).values next
            ((SEAIntegerSetWork.insert_length value accumulated).trans (by omega))
            (SEAIntegerSetWork.insert_widths value accumulated input.bound.size bounded widths) restWidths
          dsimp only
          simp only [budget, List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢
          omega

theorem sufficient_budget (csharp : Bool) (input : Parameters) (limit : Nat) (right : Int)
    (lefts : List Int) (counter : Nat) (accumulated : List Int)
    (enough : counter+lefts.length ≤ limit)
    (safe : ∀ left ∈ lefts, (SEAMatchCandidateWork.compute csharp input left right).result ≠ .error ()) :
    ∃ output, (compute csharp input limit right lefts counter accumulated).result = .ok (some output) ∧
      (compute csharp input limit right lefts counter accumulated).counter = counter+lefts.length := by
  induction lefts generalizing counter accumulated with
  | nil => exact ⟨accumulated, rfl, by simp [compute]⟩
  | cons left rest ih =>
      have available : counter ≠ limit := by simp only [List.length_cons] at enough; omega
      have next : counter+1+rest.length ≤ limit := by simp only [List.length_cons] at enough; omega
      have restSafe := fun value member => safe value (List.mem_cons_of_mem left member)
      rw [compute]
      dsimp only
      simp only [available, ite_false]
      split
      · exact False.elim (safe left List.mem_cons_self (by assumption))
      · obtain ⟨output, returned, counted⟩ := ih (counter+1) accumulated next restSafe
        exact ⟨output, returned, by dsimp only; simp only [List.length_cons]; omega⟩
      · rename_i value _
        obtain ⟨output, returned, counted⟩ := ih (counter+1) (SEAIntegerSetWork.insert value accumulated).values next restSafe
        exact ⟨output, returned, by dsimp only; simp only [List.length_cons]; omega⟩

end Cryptopals.SEAMatchBucketScanWork
