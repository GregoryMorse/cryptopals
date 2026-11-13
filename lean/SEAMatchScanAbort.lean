import SEAMatchScanCompletion

set_option autoImplicit false
set_option Elab.async false

/-! Exact counter meaning of completed and exhausted scans. These
statements count all collision copies, irrespective of candidate acceptance. -/
namespace Cryptopals.SEAMatchScanAbort

open SEAMatchCandidateWork (Parameters)
open SEAMatchScanWork SEAMatchScanCompletion

theorem bucket_aborted_counter (csharp : Bool) (input : Parameters) (limit : Nat) (right : Int)
    (lefts : List Int) (counter : Nat) (accumulated : List Int)
    (aborted : (SEAMatchBucketScanWork.compute csharp input limit right lefts counter accumulated).result = .ok none) :
    (SEAMatchBucketScanWork.compute csharp input limit right lefts counter accumulated).counter = limit := by
  induction lefts generalizing counter accumulated with
  | nil => cases aborted
  | cons left rest ih =>
      by_cases stopped : counter = limit
      · simp only [SEAMatchBucketScanWork.compute, stopped, ite_true]
      · simp only [SEAMatchBucketScanWork.compute, stopped, ite_false] at aborted ⊢
        cases candidate : (SEAMatchCandidateWork.compute csharp input left right).result with
        | error failure =>
            cases failure
            simp only [candidate] at aborted
            cases aborted
        | ok value =>
            cases value with
            | none =>
                simp only [candidate] at aborted ⊢
                exact ih (counter+1) accumulated aborted
            | some value =>
                simp only [candidate] at aborted ⊢
                exact ih (counter+1) (SEAIntegerSetWork.insert value accumulated).values aborted

theorem bucket_complete_counter (csharp : Bool) (input : Parameters) (limit : Nat) (right : Int)
    (lefts : List Int) (counter : Nat) (accumulated output : List Int)
    (returned : (SEAMatchBucketScanWork.compute csharp input limit right lefts counter accumulated).result = .ok (some output)) :
    (SEAMatchBucketScanWork.compute csharp input limit right lefts counter accumulated).counter = counter+lefts.length := by
  induction lefts generalizing counter accumulated output with
  | nil => simp [SEAMatchBucketScanWork.compute]
  | cons left rest ih =>
      by_cases stopped : counter = limit
      · simp only [SEAMatchBucketScanWork.compute, stopped, ite_true] at returned
        cases returned
      · simp only [SEAMatchBucketScanWork.compute, stopped, ite_false] at returned ⊢
        cases candidate : (SEAMatchCandidateWork.compute csharp input left right).result with
        | error failure =>
            cases failure
            simp only [candidate] at returned
            cases returned
        | ok value =>
            cases value with
            | none =>
                dsimp only
                simp only [candidate] at returned
                have counted := ih (counter+1) accumulated output returned
                simp only [List.length_cons]
                omega
            | some value =>
                dsimp only
                simp only [candidate] at returned
                have counted := ih (counter+1) (SEAIntegerSetWork.insert value accumulated).values output returned
                simp only [List.length_cons]
                omega

theorem aborted_counter (csharp : Bool) (input : Parameters) (limit : Nat) (lookup : Lookup)
    (rights : List Int) (counter : Nat) (accumulated : List Int)
    (aborted : (compute csharp input limit lookup rights counter accumulated).result = .ok none) :
    (compute csharp input limit lookup rights counter accumulated).counter = limit := by
  induction rights generalizing counter accumulated with
  | nil => cases aborted
  | cons right rest ih =>
      by_cases stopped : counter = limit
      · simp only [compute, stopped, ite_true]
      · simp only [compute, stopped, ite_false] at aborted ⊢
        cases members : (SEAMatchBucketScanWork.compute csharp input limit right (lookup right).value (counter+1) accumulated).result with
        | error failure =>
            cases failure
            simp only [members] at aborted
            cases aborted
        | ok values =>
            cases values with
            | none =>
                dsimp only
                exact bucket_aborted_counter csharp input limit right (lookup right).value (counter+1) accumulated members
            | some values =>
                simp only [members] at aborted ⊢
                exact ih _ values aborted

theorem complete_counter (csharp : Bool) (input : Parameters) (limit : Nat) (lookup : Lookup)
    (rights : List Int) (counter : Nat) (accumulated output : List Int)
    (returned : (compute csharp input limit lookup rights counter accumulated).result = .ok (some output)) :
    (compute csharp input limit lookup rights counter accumulated).counter = counter+visits lookup rights := by
  induction rights generalizing counter accumulated output with
  | nil => simp [compute, visits, SEAControllerBudgetSufficiency.totalWork]
  | cons right rest ih =>
      by_cases stopped : counter = limit
      · simp only [compute, stopped, ite_true] at returned
        cases returned
      · simp only [compute, stopped, ite_false] at returned ⊢
        cases members : (SEAMatchBucketScanWork.compute csharp input limit right (lookup right).value (counter+1) accumulated).result with
        | error failure =>
            cases failure
            simp only [members] at returned
            cases returned
        | ok values =>
            cases values with
            | none =>
                simp only [members] at returned
                cases returned
            | some values =>
                simp only [members] at returned ⊢
                have head := bucket_complete_counter csharp input limit right (lookup right).value (counter+1) accumulated values members
                have later := ih _ values output returned
                dsimp only [visits, SEAControllerBudgetSufficiency.totalWork] at later ⊢
                omega

theorem complete_iff (csharp : Bool) (input : Parameters) (limit : Nat) (lookup : Lookup)
    (rights : List Int) (counter : Nat) (accumulated : List Int) (fits : counter ≤ limit)
    (safe : ∀ right ∈ rights, ∀ left ∈ (lookup right).value,
      (SEAMatchCandidateWork.compute csharp input left right).result ≠ .error ()) :
    (∃ output, (compute csharp input limit lookup rights counter accumulated).result = .ok (some output)) ↔
      counter+visits lookup rights ≤ limit := by
  constructor
  · rintro ⟨output, returned⟩
    have counted := complete_counter csharp input limit lookup rights counter accumulated output returned
    have bounded := SEAMatchScanWork.counter_bounds csharp input limit lookup rights counter accumulated fits
    omega
  · intro enough
    obtain ⟨output, returned, _⟩ := sufficient_budget csharp input limit lookup rights counter accumulated enough safe
    exact ⟨output, returned⟩

theorem aborted_iff (csharp : Bool) (input : Parameters) (limit : Nat) (lookup : Lookup)
    (rights : List Int) (counter : Nat) (accumulated : List Int) (fits : counter ≤ limit)
    (safe : ∀ right ∈ rights, ∀ left ∈ (lookup right).value,
      (SEAMatchCandidateWork.compute csharp input left right).result ≠ .error ()) :
    (compute csharp input limit lookup rights counter accumulated).result = .ok none ↔
      limit < counter+visits lookup rights := by
  have completion := complete_iff csharp input limit lookup rights counter accumulated fits safe
  have errorFree := SEAMatchScanCompletion.no_error csharp input limit lookup rights counter accumulated safe
  constructor
  · intro aborted
    by_contra enough
    obtain ⟨output, returned⟩ := completion.mpr (by omega)
    rw [aborted] at returned
    cases returned
  · intro insufficient
    cases result : (compute csharp input limit lookup rights counter accumulated).result with
    | error failure =>
        cases failure
        exact False.elim (errorFree result)
    | ok values =>
        cases values with
        | none => rfl
        | some values =>
            have enough := completion.mp ⟨values, result⟩
            omega

end Cryptopals.SEAMatchScanAbort
