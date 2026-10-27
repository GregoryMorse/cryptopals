import SchoofPreparedAttemptWork

set_option autoImplicit false

/-! The retry controller's scalar-result guards and two-child merge.
Failed left evaluation short-circuits before the right visit. Successful
answers remain below the supplied auxiliary index; comparison charges use
their actual bit lengths, with an explicit common index-bit bound. -/
namespace Cryptopals.SchoofRetryResultWork

open SchoofPreparedAttemptWork SchoofCandidateListWork

def decode : Result → Option Nat
  | .selected (.unique value) => some value
  | _ => none

theorem decode_iff (answer : Result) (value : Nat) : decode answer=some value ↔ answer=.selected (.unique value) := by
  cases answer with
  | initializationRejected => simp [decode]
  | fieldRejected => simp [decode]
  | selected selected => cases selected <;> simp [decode]

theorem decode_bound (ell : Nat) (answer : Result) (good : ResultGood ell answer)
    (value : Nat) (returned : decode answer=some value) : value<ell := by
  rw [(decode_iff answer value).mp returned] at good
  exact good

def merge : Option Nat → Option Nat → Option Nat
  | some left, some right => if left=right then some left else none
  | _, _ => none

theorem merge_iff (left right : Option Nat) (value : Nat) :
    merge left right=some value ↔ left=some value ∧ right=some value := by
  cases left with
  | none => simp [merge]
  | some left =>
      cases right with
      | none => simp [merge]
      | some right =>
          by_cases same : left=right
          · subst right; simp [merge]
          · simp [merge,same]
            intro leftEq rightEq
            exact same (leftEq.trans rightEq.symm)

theorem merge_none_left (right : Option Nat) : merge none right=none := by cases right <;> rfl

theorem merge_none_right (left : Option Nat) : merge left none=none := by cases left <;> rfl

theorem merge_agrees (value : Nat) : merge (some value) (some value)=some value := by simp [merge]

theorem merge_bound (ell : Nat) (left right : Option Nat)
    (leftBound : ∀ value, left=some value → value<ell)
    (value : Nat) (returned : merge left right=some value) : value<ell :=
  leftBound value ((merge_iff left right value).mp returned).1

def tailFee : Option Nat → Option Nat → Nat
  | none, _ => 2
  | some _, none => 4
  | some left, some right => left.size+right.size+8

def controlBudget (indexBits : Nat) : Nat := 2*indexBits+16

theorem finish_fee (indexBits : Nat) : 6≤controlBudget indexBits := by unfold controlBudget; omega

theorem left_stop_fee (right : Option Nat) : tailFee none right=2 := by cases right <;> rfl

theorem tail_fee_bound (ell indexBits : Nat) (indexBound : ell.size≤ indexBits) (left right : Option Nat)
    (leftBound : ∀ value, left=some value → value<ell)
    (rightBound : ∀ value, right=some value → value<ell) : tailFee left right≤controlBudget indexBits := by
  cases left with
  | none => rw [left_stop_fee]; unfold controlBudget; omega
  | some left =>
      cases right with
      | none => change 4≤2*indexBits+16; omega
      | some right =>
          have lb := (Nat.size_le_size (Nat.le_of_lt (leftBound left rfl))).trans indexBound
          have rb := (Nat.size_le_size (Nat.le_of_lt (rightBound right rfl))).trans indexBound
          change left.size+right.size+8≤2*indexBits+16
          omega

end Cryptopals.SchoofRetryResultWork
