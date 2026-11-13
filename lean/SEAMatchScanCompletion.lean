import SEAMatchScanWork

set_option autoImplicit false
set_option Elab.async false

/-! Restriction-error exclusion and sufficient budgets for the actual
paid loops. All collision copies are counted; no unique-bucket premise. -/
namespace Cryptopals.SEAMatchScanCompletion

open SEAMatchCandidateWork SEAMatchScanWork

theorem bucket_no_error (csharp : Bool) (input : Parameters) (limit : Nat) (right : Int)
    (lefts : List Int) (counter : Nat) (accumulated : List Int)
    (safe : ∀ left ∈ lefts, (SEAMatchCandidateWork.compute csharp input left right).result ≠ .error ()) :
    (SEAMatchBucketScanWork.compute csharp input limit right lefts counter accumulated).result ≠ .error () := by
  induction lefts generalizing counter accumulated with
  | nil => simp [SEAMatchBucketScanWork.compute]
  | cons left rest ih =>
      rw [SEAMatchBucketScanWork.compute]
      dsimp only
      split
      · simp
      · split
        · exact False.elim (safe left List.mem_cons_self (by assumption))
        · exact ih (counter+1) accumulated (fun value member => safe value (List.mem_cons_of_mem left member))
        · rename_i value _
          exact ih (counter+1) (SEAIntegerSetWork.insert value accumulated).values
            (fun value member => safe value (List.mem_cons_of_mem left member))

theorem no_error (csharp : Bool) (input : Parameters) (limit : Nat) (lookup : Lookup)
    (rights : List Int) (counter : Nat) (accumulated : List Int)
    (safe : ∀ right ∈ rights, ∀ left ∈ (lookup right).value,
      (SEAMatchCandidateWork.compute csharp input left right).result ≠ .error ()) :
    (SEAMatchScanWork.compute csharp input limit lookup rights counter accumulated).result ≠ .error () := by
  induction rights generalizing counter accumulated with
  | nil => simp [SEAMatchScanWork.compute]
  | cons right rest ih =>
      have members := bucket_no_error csharp input limit right (lookup right).value (counter+1) accumulated
        (safe right List.mem_cons_self)
      rw [SEAMatchScanWork.compute]
      dsimp only
      split
      · simp
      · split
        · exact False.elim (members (by assumption))
        · simp
        · rename_i values _
          exact ih _ values (fun r member => safe r (List.mem_cons_of_mem right member))

def visits (lookup : Lookup) (rights : List Int) : Nat :=
  SEAControllerBudgetSufficiency.totalWork (fun right => (lookup right).value) rights

theorem sufficient_budget (csharp : Bool) (input : Parameters) (limit : Nat) (lookup : Lookup)
    (rights : List Int) (counter : Nat) (accumulated : List Int)
    (enough : counter+visits lookup rights ≤ limit)
    (safe : ∀ right ∈ rights, ∀ left ∈ (lookup right).value,
      (SEAMatchCandidateWork.compute csharp input left right).result ≠ .error ()) :
    ∃ output, (SEAMatchScanWork.compute csharp input limit lookup rights counter accumulated).result = .ok (some output) ∧
      (SEAMatchScanWork.compute csharp input limit lookup rights counter accumulated).counter = counter+visits lookup rights := by
  induction rights generalizing counter accumulated with
  | nil => exact ⟨accumulated, rfl, by simp [SEAMatchScanWork.compute, visits, SEAControllerBudgetSufficiency.totalWork]⟩
  | cons right rest ih =>
      have available : counter ≠ limit := by
        dsimp only [visits, SEAControllerBudgetSufficiency.totalWork] at enough
        omega
      have headEnough : counter+1+(lookup right).value.length ≤ limit := by
        dsimp only [visits, SEAControllerBudgetSufficiency.totalWork] at enough
        omega
      obtain ⟨values, membersReturned, membersCounted⟩ := SEAMatchBucketScanWork.sufficient_budget csharp input limit right
        (lookup right).value counter.succ accumulated headEnough (safe right List.mem_cons_self)
      have restEnough : (SEAMatchBucketScanWork.compute csharp input limit right (lookup right).value (counter+1) accumulated).counter +
          visits lookup rest ≤ limit := by
        rw [membersCounted]
        dsimp only [visits, SEAControllerBudgetSufficiency.totalWork] at enough ⊢
        omega
      obtain ⟨output, returned, counted⟩ := ih _ values restEnough
        (fun r member => safe r (List.mem_cons_of_mem right member))
      simp only [SEAMatchScanWork.compute, available, ite_false, membersReturned]
      refine ⟨output, returned, ?_⟩
      rw [counted, membersCounted]
      dsimp only [visits, SEAControllerBudgetSufficiency.totalWork]
      omega

theorem visits_bound (lookup : Lookup) (rights : List Int) (leftLimit : Nat)
    (limited : ∀ right ∈ rights, (lookup right).value.length ≤ leftLimit) :
    visits lookup rights ≤ rights.length*(leftLimit+1) :=
  SEAControllerBudgetSufficiency.totalWork_le_cartesian _ rights leftLimit limited

end Cryptopals.SEAMatchScanCompletion
