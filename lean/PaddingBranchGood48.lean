import Mathlib.Data.Finset.Card

set_option autoImplicit false

namespace Cryptopals.PaddingBranchGood48

noncomputable def branchBad {α : Type*} (decision : Prop) [Decidable decision]
    (badUnit : Finset α) : Finset α :=
  if decision then badUnit else ∅

noncomputable def branchReadout {α : Type*} (decision : Prop) [Decidable decision]
    (unitReadout : α → Option Int) (otherReadout : Option Int) (source : α) :
    Option Int :=
  if decision then unitReadout source else otherReadout

theorem branch_bad_count_128 {α : Type*} (decision : Prop)
    [Decidable decision] (badUnit : Finset α) (total : Nat)
    (unitBound : decision → badUnit.card * 2 ^ 128 ≤ total) :
    (branchBad decision badUnit).card * 2 ^ 128 ≤ total := by
  by_cases observed : decision
  · simpa only [branchBad, observed, ite_true] using unitBound observed
  · simp only [branchBad, observed, ite_false, Finset.card_empty, Nat.zero_mul]
    exact Nat.zero_le _

theorem good_branch_recovers {α : Type*} (decision : Prop)
    [Decidable decision] (badUnit : Finset α)
    (unitReadout : α → Option Int) (otherReadout : Option Int)
    (message : Int)
    (unitSuccess : ∀ source, source ∉ badUnit →
      unitReadout source = some message)
    (otherSuccess : ¬decision → otherReadout = some message)
    (source : α) (good : source ∉ branchBad decision badUnit) :
    branchReadout decision unitReadout otherReadout source = some message := by
  by_cases observed : decision
  · have sourceGood : source ∉ badUnit := by
      simpa only [branchBad, observed, ite_true] using good
    simpa only [branchReadout, observed, ite_true] using
      unitSuccess source sourceGood
  · simpa only [branchReadout, observed, ite_false] using
      otherSuccess observed

end Cryptopals.PaddingBranchGood48
