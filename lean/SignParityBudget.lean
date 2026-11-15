import Solution8_60

set_option autoImplicit false

/-! Two-value observation classification. Any complete classification error
is contained in equality of the two candidate observations. -/
namespace Cryptopals.SignParityBudget

def classify {A : Type*} [DecidableEq A] (zero one observation : A) : Option Nat :=
  if observation = zero then some 0 else if observation = one then some 1 else none

theorem classify_sound {A : Type*} [DecidableEq A] (zero one observation : A) (value : Nat)
    (returned : classify zero one observation = some value) : value = 0 ∨ value = 1 := by
  unfold classify at returned
  split_ifs at returned <;> simp_all

theorem classify_correct {A : Type*} [DecidableEq A] (zero one : A) (bit : Nat)
    (bounded : bit < 2) (distinct : zero ≠ one) :
    classify zero one (if bit = 0 then zero else one) = some bit := by
  have cases : bit = 0 ∨ bit = 1 := by omega
  rcases cases with rfl | rfl <;> simp [classify,Ne.symm distinct]

theorem classify_ne_none {A : Type*} [DecidableEq A] (zero one : A) (bit : Nat)
    (bounded : bit < 2) : classify zero one (if bit = 0 then zero else one) ≠ none := by
  have cases : bit = 0 ∨ bit = 1 := by omega
  rcases cases with rfl | rfl
  · simp [classify]
  · by_cases same : one = zero <;> simp [classify,same]

theorem bad_event_subset_collision {A Outcome : Type*} [DecidableEq A]
    (zero one : Outcome → A) (bit : Outcome → Nat) (bounded : ∀ outcome, bit outcome < 2) :
    {outcome | classify (zero outcome) (one outcome)
      (if bit outcome = 0 then zero outcome else one outcome) ≠ some (bit outcome)} ⊆
        {outcome | zero outcome = one outcome} := by
  intro outcome bad
  by_contra distinct
  exact bad (classify_correct _ _ _ (bounded outcome) distinct)

/-- Conservatively retain every earlier comparison and add two. This is
an exact arithmetic contract under a supplied 256-bit wrong-tag law. -/
theorem conditional_total_tag_budget :
    (1418036+2) * 2^128 ≤ 2^256 := by
  decide

end Cryptopals.SignParityBudget
