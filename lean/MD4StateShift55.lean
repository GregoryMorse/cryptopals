import MD4ModificationCore

set_option autoImplicit false

namespace Cryptopals.MD4StateShift55

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32

def shiftState (state : Cryptopals.MD4.State) (output : Word) : Cryptopals.MD4.State :=
  ⟨#[state[3], output, state[1], state[2]], by rfl⟩

/-- The register permutation at every MD4 step is independent of its
    nonlinear operation, rotation, and message word. -/
theorem round_step_is_shift (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (round step : Nat) :
    Cryptopals.MD4.roundStep state round step block =
      shiftState state (Cryptopals.MD4.roundStep state round step block)[1] := by
  rfl

@[simp]
theorem shift_four_first (state : Cryptopals.MD4.State)
    (first second third fourth : Word) :
    (shiftState (shiftState (shiftState (shiftState state first) second)
      third) fourth)[0] = first := by rfl

/-- Four successive outputs completely replace the prior register state. -/
theorem four_outputs_determine_state (left right : Cryptopals.MD4.State)
    (first second third fourth : Word) :
    shiftState (shiftState (shiftState (shiftState left first) second) third) fourth =
      shiftState (shiftState (shiftState (shiftState right first) second) third) fourth := by
  rfl

theorem first_prefix_succ_is_shift (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (steps : Nat) :
    firstRoundPrefix state block (steps + 1) =
      shiftState (firstRoundPrefix state block steps)
        (firstRoundPrefix state block (steps + 1))[1] := by
  exact round_step_is_shift (firstRoundPrefix state block steps) block 0 steps

theorem first_five_expansion (state : Cryptopals.MD4.State)
    (block : Vector Word 16) :
    firstRoundPrefix state block 5 =
      shiftState (shiftState (shiftState (shiftState
        (firstRoundPrefix state block 1)
        (firstRoundPrefix state block 2)[1])
        (firstRoundPrefix state block 3)[1])
        (firstRoundPrefix state block 4)[1])
        (firstRoundPrefix state block 5)[1] := by
  calc
    firstRoundPrefix state block 5 =
        shiftState (firstRoundPrefix state block 4)
          (firstRoundPrefix state block 5)[1] := first_prefix_succ_is_shift state block 4
    _ = shiftState (shiftState (firstRoundPrefix state block 3)
          (firstRoundPrefix state block 4)[1])
          (firstRoundPrefix state block 5)[1] := by
          nth_rewrite 1 [first_prefix_succ_is_shift state block 3]
          rfl
    _ = shiftState (shiftState (shiftState (firstRoundPrefix state block 2)
          (firstRoundPrefix state block 3)[1])
          (firstRoundPrefix state block 4)[1])
          (firstRoundPrefix state block 5)[1] := by
          nth_rewrite 1 [first_prefix_succ_is_shift state block 2]
          rfl
    _ = _ := by
          nth_rewrite 1 [first_prefix_succ_is_shift state block 1]
          rfl

/-- Four successive first-round outputs determine the register state,
    irrespective of the state before those four steps. -/
theorem first_four_expansion (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (start : Nat) :
    firstRoundPrefix state block (start + 4) =
      shiftState (shiftState (shiftState (shiftState
        (firstRoundPrefix state block start)
        (firstRoundPrefix state block (start + 1))[1])
        (firstRoundPrefix state block (start + 2))[1])
        (firstRoundPrefix state block (start + 3))[1])
        (firstRoundPrefix state block (start + 4))[1] := by
  calc
    firstRoundPrefix state block (start + 4) =
        shiftState (firstRoundPrefix state block (start + 3))
          (firstRoundPrefix state block (start + 4))[1] := by
          simpa [Nat.add_assoc] using first_prefix_succ_is_shift state block (start + 3)
    _ = shiftState (shiftState (firstRoundPrefix state block (start + 2))
          (firstRoundPrefix state block (start + 3))[1])
          (firstRoundPrefix state block (start + 4))[1] := by
          nth_rewrite 1 [first_prefix_succ_is_shift state block (start + 2)]
          simp only [Nat.add_assoc, Nat.reduceAdd]
    _ = shiftState (shiftState (shiftState (firstRoundPrefix state block (start + 1))
          (firstRoundPrefix state block (start + 2))[1])
          (firstRoundPrefix state block (start + 3))[1])
          (firstRoundPrefix state block (start + 4))[1] := by
          nth_rewrite 1 [first_prefix_succ_is_shift state block (start + 1)]
          simp only [Nat.add_assoc, Nat.reduceAdd]
    _ = _ := by
          nth_rewrite 1 [first_prefix_succ_is_shift state block start]
          rfl

/-- The four-output rejoin argument is valid at any first-round offset. -/
theorem first_four_rejoin (state : Cryptopals.MD4.State)
    (left right : Vector Word 16) (start : Nat)
    (out1 : (firstRoundPrefix state left (start + 1))[1] =
      (firstRoundPrefix state right (start + 1))[1])
    (out2 : (firstRoundPrefix state left (start + 2))[1] =
      (firstRoundPrefix state right (start + 2))[1])
    (out3 : (firstRoundPrefix state left (start + 3))[1] =
      (firstRoundPrefix state right (start + 3))[1])
    (out4 : (firstRoundPrefix state left (start + 4))[1] =
      (firstRoundPrefix state right (start + 4))[1]) :
    firstRoundPrefix state left (start + 4) =
      firstRoundPrefix state right (start + 4) := by
  rw [first_four_expansion state left start,
    first_four_expansion state right start]
  rw [out1, out2, out3, out4]
  exact four_outputs_determine_state _ _ _ _ _ _

/-- Reproducing d1, c1, b1, and a2 rejoins the complete first-round
    state after m4, regardless of the changed a1. -/
theorem first_five_rejoin (state : Cryptopals.MD4.State)
    (left right : Vector Word 16)
    (d1 : (firstRoundPrefix state left 2)[1] =
      (firstRoundPrefix state right 2)[1])
    (c1 : (firstRoundPrefix state left 3)[1] =
      (firstRoundPrefix state right 3)[1])
    (b1 : (firstRoundPrefix state left 4)[1] =
      (firstRoundPrefix state right 4)[1])
    (a2 : (firstRoundPrefix state left 5)[1] =
      (firstRoundPrefix state right 5)[1]) :
    firstRoundPrefix state left 5 = firstRoundPrefix state right 5 := by
  rw [first_five_expansion state left, first_five_expansion state right]
  rw [d1, c1, b1, a2]
  exact four_outputs_determine_state _ _ _ _ _ _

theorem first_step_same_word (state : Cryptopals.MD4.State)
    (left right : Vector Word 16) (step : Nat)
    (same : inputWord left 0 step = inputWord right 0 step) :
    Cryptopals.MD4.roundStep state 0 step left =
      Cryptopals.MD4.roundStep state 0 step right := by
  unfold inputWord at same
  unfold Cryptopals.MD4.roundStep
  rw [same]

theorem first_round_rejoin_continues_from (state : Cryptopals.MD4.State)
    (left right : Vector Word 16) (base count : Nat)
    (within : base + count ≤ 16)
    (joined : firstRoundPrefix state left base =
      firstRoundPrefix state right base)
    (laterWords : ∀ step : Fin 16, base ≤ step.val →
      left[step.val] = right[step.val]) :
    firstRoundPrefix state left (base + count) =
      firstRoundPrefix state right (base + count) := by
  induction count with
  | zero => simpa using joined
  | succ count ih =>
      have stepWithin : base + count < 16 := by omega
      have sameWord : inputWord left 0 (base + count) =
          inputWord right 0 (base + count) := by
        rw [first_round_read left _ stepWithin,
          first_round_read right _ stepWithin]
        exact laterWords ⟨base + count, stepWithin⟩ (by simp)
      have prior := ih (by omega) laterWords
      calc
        firstRoundPrefix state left (base + (count + 1)) =
            Cryptopals.MD4.roundStep
              (firstRoundPrefix state left (base + count)) 0 (base + count) left := by rfl
        _ = Cryptopals.MD4.roundStep
              (firstRoundPrefix state right (base + count)) 0 (base + count) right := by
              rw [prior]
              exact first_step_same_word _ left right _ sameWord
        _ = firstRoundPrefix state right (base + (count + 1)) := by rfl

/-- Once the register state rejoins at step five, unchanged later message
    words preserve equality through the rest of the first round. -/
theorem first_round_rejoin_continues (state : Cryptopals.MD4.State)
    (left right : Vector Word 16)
    (joined : firstRoundPrefix state left 5 = firstRoundPrefix state right 5)
    (laterWords : ∀ step : Fin 16, 5 ≤ step.val →
      left[step.val] = right[step.val])
    (count : Nat) (within : count ≤ 11) :
    firstRoundPrefix state left (5 + count) =
      firstRoundPrefix state right (5 + count) := by
  exact first_round_rejoin_continues_from state left right 5 count
    (by omega) joined laterWords

end Cryptopals.MD4StateShift55
