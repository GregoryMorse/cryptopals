import CollisionJouxController

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionJouxPrefixes

open CollisionJouxController

variable {State : Type} [Fintype State] [DecidableEq State]

omit [Fintype State] [DecidableEq State] in
theorem final_state_append (compress : State → Block → State) (state : State)
    (left right : List (Block × Block)) :
    JouxFull.finalState compress state (left ++ right) =
      JouxFull.finalState compress (JouxFull.finalState compress state left) right := by
  induction left generalizing state with
  | nil => rfl
  | cons pair rest ih => simpa only [List.cons_append, JouxFull.finalState] using ih (compress state pair.1)

omit [Fintype State] [DecidableEq State] in
theorem valid_pairs_append (compress : State → Block → State) (state : State)
    (left right : List (Block × Block)) :
    JouxFull.validPairs compress state (left ++ right) ↔
      JouxFull.validPairs compress state left ∧
      JouxFull.validPairs compress (JouxFull.finalState compress state left) right := by
  induction left generalizing state with
  | nil => simp [JouxFull.validPairs, JouxFull.finalState]
  | cons pair rest ih =>
      simp only [List.cons_append, JouxFull.validPairs, JouxFull.finalState,
        ih (compress state pair.1), and_assoc]

def combine (previous suffix : Report State) : Report State :=
  ⟨previous.pairs ++ suffix.pairs, suffix.state, previous.calls + suffix.calls⟩

omit [DecidableEq State] in
theorem combine_invariant (compress : State → Block → State) (initial : State)
    (previous suffix : Report State) (levels extra : Nat)
    (before : Invariant compress initial levels previous)
    (after : Invariant compress previous.state extra suffix) :
    Invariant compress initial (levels + extra) (combine previous suffix) := by
  rcases before with ⟨prefixCount, prefixValid, prefixWidth, prefixFinal, prefixBound⟩
  rcases after with ⟨suffixCount, suffixValid, suffixWidth, suffixFinal, suffixBound⟩
  refine ⟨by simp [combine, prefixCount, suffixCount], ?_, ?_, ?_, ?_⟩
  · change JouxFull.validPairs compress initial (previous.pairs ++ suffix.pairs)
    rw [valid_pairs_append, prefixFinal]
    exact ⟨prefixValid, suffixValid⟩
  · intro pair member
    rcases List.mem_append.mp member with first | second
    · exact prefixWidth pair first
    · exact suffixWidth pair second
  · change JouxFull.finalState compress initial (previous.pairs ++ suffix.pairs) = suffix.state
    rw [final_state_append, prefixFinal, suffixFinal]
  · change previous.calls + suffix.calls ≤ (levels + extra) * (Fintype.card State + 1)
    rw [Nat.add_mul]
    exact Nat.add_le_add prefixBound suffixBound

def advance (compress : State → Block → State) (encode : State → Nat)
    (domains : Nat → Byte) (level : Nat) (previous : Report State) : Option (Report State) :=
  (build compress encode domains 1 level previous.state).map (combine previous)

theorem advance_total (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (domains : Nat → Byte)
    (initial : State) (level : Nat) (previous : Report State)
    (valid : Invariant compress initial level previous) (fits : Fintype.card State < 256 ^ 15) :
    ∃ next, advance compress encode domains level previous = some next ∧
      Invariant compress initial (level + 1) next ∧
      next.calls ≤ previous.calls + (Fintype.card State + 1) := by
  obtain ⟨suffix, built, after⟩ := build_total compress encode injective domains 1 level previous.state fits
  refine ⟨combine previous suffix, by simp [advance, built],
    combine_invariant compress initial previous suffix level 1 valid after, ?_⟩
  change previous.calls + suffix.calls ≤ previous.calls + (Fintype.card State + 1)
  exact Nat.add_le_add_left (by simpa using after.2.2.2.2) _

end Cryptopals.CollisionJouxPrefixes
