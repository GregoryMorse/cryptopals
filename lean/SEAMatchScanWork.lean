import SEAMatchBucketScanWork
import SEAMatchRightLookupWork
import SEAControllerBudgetSufficiency

set_option autoImplicit false
set_option Elab.async false

/-! Source-order right loop. The internal lookup parameter returns its
actual paid report; the generated entry below instantiates the concrete
scalar/key/bucket computation. Complete and aborted results stay distinct. -/
namespace Cryptopals.SEAMatchScanWork

open SEAMatchCandidateWork SEAMatchBucketScanWork

abbrev Lookup := Int → SEAGroupArithmeticWork.Report (List Int)

def compute (csharp : Bool) (input : Parameters) (limit : Nat) (lookup : Lookup) :
    List Int → Nat → List Int → SEAMatchBucketScanWork.Report
  | [], counter, accumulated => ⟨.ok (some accumulated), counter, 1⟩
  | right :: rest, counter, accumulated =>
      let fee := SEACrtOrderingWork.administration limit
      if counter = limit then ⟨.ok none, counter, fee+1⟩ else
        let found := lookup right
        let members := SEAMatchBucketScanWork.compute csharp input limit right found.value (counter+1) accumulated
        match members.result with
        | .error () => ⟨.error (), members.counter, fee+found.work+members.work+3⟩
        | .ok none => ⟨.ok none, members.counter, fee+found.work+members.work+3⟩
        | .ok (some values) =>
            let later := compute csharp input limit lookup rest members.counter values
            ⟨later.result, later.counter, fee+found.work+members.work+later.work+5⟩

def full (csharp : Bool) (input : Parameters) (lookup : Lookup) (rights : List Int) : List Int :=
  rights.flatMap (fun right => (lookup right).value.filterMap (emit csharp input right))

theorem counter_bounds (csharp : Bool) (input : Parameters) (limit : Nat) (lookup : Lookup)
    (rights : List Int) (counter : Nat) (accumulated : List Int) (fits : counter ≤ limit) :
    counter ≤ (compute csharp input limit lookup rights counter accumulated).counter ∧
      (compute csharp input limit lookup rights counter accumulated).counter ≤ limit := by
  induction rights generalizing counter accumulated with
  | nil => exact ⟨Nat.le_refl _, fits⟩
  | cons right rest ih =>
      rw [compute]
      dsimp only
      split
      · exact ⟨Nat.le_refl _, fits⟩
      · rename_i available
        have next : counter+1 ≤ limit := by omega
        have members := SEAMatchBucketScanWork.counter_bounds csharp input limit right (lookup right).value (counter+1) accumulated next
        split
        · dsimp only; omega
        · dsimp only; omega
        · rename_i values _
          have later := ih (SEAMatchBucketScanWork.compute csharp input limit right (lookup right).value (counter+1) accumulated).counter values members.2
          dsimp only
          omega

theorem complete_membership (csharp : Bool) (input : Parameters) (limit : Nat) (lookup : Lookup)
    (rights : List Int) (counter : Nat) (accumulated output : List Int)
    (returned : (compute csharp input limit lookup rights counter accumulated).result = .ok (some output)) (query : Int) :
    query ∈ output ↔ query ∈ accumulated ∨ query ∈ full csharp input lookup rights := by
  induction rights generalizing counter accumulated output with
  | nil =>
      have same : accumulated = output := by simpa only [compute, Except.ok.injEq, Option.some.injEq] using returned
      subst output
      simp [full]
  | cons right rest ih =>
      unfold compute at returned
      dsimp only at returned
      split at returned
      · cases returned
      · split at returned
        · cases returned
        · cases returned
        · rename_i values membersReturned
          have members := SEAMatchBucketScanWork.complete_membership csharp input limit right (lookup right).value
            (counter+1) accumulated values membersReturned query
          have later := ih (SEAMatchBucketScanWork.compute csharp input limit right (lookup right).value (counter+1) accumulated).counter
            values output returned
          rw [members] at later
          simpa only [full, List.flatMap_cons, List.mem_append, or_assoc] using later

theorem complete_invariants (csharp : Bool) (input : Parameters) (limit : Nat) (lookup : Lookup)
    (rights : List Int) (counter : Nat) (accumulated : List Int)
    (positive : ∀ item ∈ input.observations, 0 < item.ell) (fits : counter ≤ limit)
    (capacity : accumulated.length ≤ counter) (unique : accumulated.Nodup) (widths : Widths input accumulated)
    (output : List Int) (returned : (compute csharp input limit lookup rights counter accumulated).result = .ok (some output)) :
    output.length ≤ (compute csharp input limit lookup rights counter accumulated).counter ∧ output.Nodup ∧ Widths input output := by
  induction rights generalizing counter accumulated output with
  | nil =>
      have same : accumulated = output := by simpa only [compute, Except.ok.injEq, Option.some.injEq] using returned
      subst output
      exact ⟨capacity, unique, widths⟩
  | cons right rest ih =>
      by_cases stopped : counter = limit
      · simp only [compute, stopped, ite_true] at returned
        cases returned
      · simp only [compute, stopped, ite_false] at returned ⊢
        have next : counter+1 ≤ limit := by omega
        have counters := SEAMatchBucketScanWork.counter_bounds csharp input limit right (lookup right).value (counter+1) accumulated next
        cases membersReturned : (SEAMatchBucketScanWork.compute csharp input limit right (lookup right).value (counter+1) accumulated).result with
        | error failure =>
            cases failure
            simp only [membersReturned] at returned
            cases returned
        | ok values =>
            cases values with
            | none =>
                simp only [membersReturned] at returned
                cases returned
            | some values =>
                simp only [membersReturned] at returned ⊢
                have members := SEAMatchBucketScanWork.complete_invariants csharp input limit right (lookup right).value
                  (counter+1) accumulated positive next (by omega) unique widths values membersReturned
                exact ih _ values counters.2 members.1 members.2.1 members.2.2 output returned

def budget (input : Parameters) (leftBits rightBits limit lookupBudget count : Nat) : Nat :=
  count*(lookupBudget + SEAMatchBucketScanWork.budget input leftBits rightBits limit limit +
    SEACrtOrderingWork.administration limit + 5)+1

theorem complete_cost (csharp : Bool) (input : Parameters) (limit : Nat) (lookup : Lookup)
    (rights : List Int) (counter : Nat) (accumulated : List Int) (leftBits rightBits lookupBudget : Nat)
    (positive : ∀ item ∈ input.observations, 0 < item.ell) (fits : counter ≤ limit)
    (capacity : accumulated.length ≤ counter) (unique : accumulated.Nodup) (widths : Widths input accumulated)
    (leftWidths : ∀ right ∈ rights, ∀ left ∈ (lookup right).value, left.natAbs.size ≤ leftBits)
    (rightWidths : ∀ right ∈ rights, right.natAbs.size ≤ rightBits)
    (lengths : ∀ right ∈ rights, (lookup right).value.length ≤ limit)
    (lookupCost : ∀ right ∈ rights, (lookup right).work ≤ lookupBudget) :
    (compute csharp input limit lookup rights counter accumulated).work ≤ budget input leftBits rightBits limit lookupBudget rights.length := by
  induction rights generalizing counter accumulated with
  | nil => simp [compute, budget]
  | cons right rest ih =>
      have found := lookupCost right List.mem_cons_self
      rw [compute]
      dsimp only
      split
      · simp only [budget, List.length_cons, Nat.add_mul, Nat.one_mul]; omega
      · rename_i available
        have next : counter+1 ≤ limit := by omega
        have members := SEAMatchBucketScanWork.complete_cost csharp input limit right (lookup right).value (counter+1) accumulated
          leftBits rightBits positive next (by omega) widths (leftWidths right List.mem_cons_self) (rightWidths right List.mem_cons_self)
        have allowance : SEAMatchBucketScanWork.budget input leftBits rightBits limit (lookup right).value.length ≤
            SEAMatchBucketScanWork.budget input leftBits rightBits limit limit := by
          unfold SEAMatchBucketScanWork.budget
          exact Nat.add_le_add_right (Nat.mul_le_mul_right _ (lengths right List.mem_cons_self)) 1
        have bounded := members.trans allowance
        split
        · simp only [budget, List.length_cons, Nat.add_mul, Nat.one_mul]; omega
        · simp only [budget, List.length_cons, Nat.add_mul, Nat.one_mul]; omega
        · rename_i values membersReturned
          have counters := SEAMatchBucketScanWork.counter_bounds csharp input limit right (lookup right).value (counter+1) accumulated next
          have properties := SEAMatchBucketScanWork.complete_invariants csharp input limit right (lookup right).value
            (counter+1) accumulated positive next (by omega) unique widths values membersReturned
          have later := ih _ values counters.2 properties.1 properties.2.1 properties.2.2
            (fun r member => leftWidths r (List.mem_cons_of_mem right member))
            (fun r member => rightWidths r (List.mem_cons_of_mem right member))
            (fun r member => lengths r (List.mem_cons_of_mem right member))
            (fun r member => lookupCost r (List.mem_cons_of_mem right member))
          dsimp only
          simp only [budget, List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢
          omega

end Cryptopals.SEAMatchScanWork
