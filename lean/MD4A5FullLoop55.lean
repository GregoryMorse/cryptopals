import MD4FirstM14Guards55

set_option autoImplicit false

namespace Cryptopals.MD4A5FullLoop55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4A5Selector55
open Cryptopals.MD4B5BitCorrection55
open Cryptopals.MD4C5Bit32Correction55
open Cryptopals.MD4PrefixRepair55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def a5Position (index : Nat) : Prop :=
  index ∈ [18, 19, 21, 25, 26, 28, 31]

private theorem allowed_of_position (index : Nat)
    (valid : a5Position index) : allowedA5Bit index := valid

private theorem rotate_three_target (value : Word) (index : Nat)
    (valid : a5Position index) :
    (value.rotateLeft 3).getLsbD index =
      value.getLsbD (index - 3) := by
  simp only [a5Position, List.mem_cons, List.not_mem_nil, or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals simp

private theorem a5_delta_isolated (index : Nat)
    (valid : a5Position index) :
    let delta : Word := (1 : Word) <<< (index - 3)
    (index - 3) < 32 ∧
      delta.toNat % 2 ^ (index - 3) = 0 ∧
      delta.getLsbD (index - 3) = true := by
  simp only [a5Position, List.mem_cons, List.not_mem_nil, or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals decide +kernel

private theorem forward_a5_bit_flips (a b c d word : Word)
    (index : Nat) (valid : a5Position index) (add : Bool) :
    (forwardSecond a b c d
      (if add then word + ((1 : Word) <<< (index - 3))
        else word - ((1 : Word) <<< (index - 3))) 3).getLsbD index =
      !(forwardSecond a b c d word 3).getLsbD index := by
  let delta : Word := (1 : Word) <<< (index - 3)
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedAdd : a + majority b c d + (word + delta) + 0x5a827999 =
      preimage + delta := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have shiftedSub : a + majority b c d + (word - delta) + 0x5a827999 =
      preimage - delta := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  obtain ⟨within, lowZero, set⟩ := a5_delta_isolated index valid
  cases add
  · change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 3).getLsbD index =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 3).getLsbD index
    rw [shiftedSub, rotate_three_target _ index valid,
      rotate_three_target _ index valid]
    exact sub_isolated_bit_flips preimage delta (index - 3)
      within lowZero set
  · change ((a + majority b c d + (word + delta) + 0x5a827999).rotateLeft 3).getLsbD index =
        !((a + majority b c d + word + 0x5a827999).rotateLeft 3).getLsbD index
    rw [shiftedAdd, rotate_three_target _ index valid,
      rotate_three_target _ index valid]
    exact add_isolated_bit_flips preimage delta (index - 3)
      within lowZero set

private theorem repair_after_zero_keeps_m0 (state : Cryptopals.MD4.State)
    (block : Block) (targets : Fin 16 → Word) (count : Nat)
    (within : count ≤ 4) :
    (repairAfterZero state block targets count)[0] = block[0] := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [repair_succ state block targets count (by omega)]
      have prior :
          (forceFirstRoundStep state (repairAfterZero state block targets count)
            ⟨1 + count, by omega⟩ (targets ⟨1 + count, by omega⟩))[0] =
            (repairAfterZero state block targets count)[0] := by
        unfold forceFirstRoundStep
        exact rewrite_preserves_other_word _ ⟨0, by decide⟩
          ⟨1 + count, by omega⟩ _ ⟨0, by decide⟩
          (by simp [Cryptopals.MD4.wordIndex])
      exact prior.trans (ih (by omega))

private theorem repair_a5_changed_m0 (block : Block) (index : Nat) :
    (repairA5Step block index)[0] = signedA5M0 block index := by
  unfold repairA5Step repairModifiedM0
  rw [repair_after_zero_keeps_m0 _ _ _ 4 (by decide)]
  simp [rewriteWord, Cryptopals.MD4.wordIndex]

private theorem a5_as_final_first_round (block : Block) :
    a5Word block =
      let state := firstRoundPrefix Cryptopals.MD4.initial block 16
      forwardSecond state[0] state[1] state[2] state[3] block[0] 3 := by
  rw [← a5_trace]
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial block 16) 1 0 block)[1] = _
  rw [second_round_step_output]
  simp [inputWord, Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]

/-- Every signed source m0 edit flips the selected a5 bit, independent of
    the sign chosen from a1. Its four-word repair rejoins the full first
    round, so the second-round selector inputs remain fixed. -/
theorem repair_a5_flips_target_bit (block : Block) (index : Nat)
    (valid : a5Position index) :
    (a5Word (repairA5Step block index)).getLsbD index =
      !(a5Word block).getLsbD index := by
  have stateSame : firstRoundPrefix Cryptopals.MD4.initial
      (repairA5Step block index) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
    simpa only [repairA5Step] using
      Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
        Cryptopals.MD4.initial block (signedA5M0 block index)
        16 (by decide)
  rw [a5_as_final_first_round, a5_as_final_first_round]
  dsimp only
  rw [stateSame]
  rw [repair_a5_changed_m0]
  dsimp only [signedA5M0]
  split_ifs
  · exact forward_a5_bit_flips _ _ _ _ block[0] index valid false
  · exact forward_a5_bit_flips _ _ _ _ block[0] index valid true

private theorem a5_delta_below_prior (index prior : Nat)
    (valid : a5Position index) (priorValid : a5Position prior)
    (earlier : prior < index) :
    ((1 : Word) <<< (index - 3)).setWidth (prior - 2) = 0 := by
  simp only [a5Position, List.mem_cons, List.not_mem_nil, or_false]
    at valid priorValid
  rcases valid with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals rcases priorValid with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals first | omega | decide +kernel

private theorem prior_bit_of_same_low (left right : Word) (prior : Nat)
    (priorValid : a5Position prior)
    (same : left.setWidth (prior - 2) = right.setWidth (prior - 2)) :
    left.getLsbD (prior - 3) = right.getLsbD (prior - 3) := by
  have bit := congrArg
    (fun word : BitVec (prior - 2) => word.getLsbD (prior - 3)) same
  simp only [a5Position, List.mem_cons, List.not_mem_nil, or_false]
    at priorValid
  rcases priorValid with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals simpa using bit

private theorem prior_bit_add_high (value delta : Word) (prior : Nat)
    (priorValid : a5Position prior)
    (zero : delta.setWidth (prior - 2) = 0) :
    (value + delta).getLsbD (prior - 3) =
      value.getLsbD (prior - 3) := by
  have within : prior - 2 ≤ 32 := by
    simp only [a5Position, List.mem_cons, List.not_mem_nil, or_false]
      at priorValid
    rcases priorValid with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> omega
  have low := BitVec.setWidth_add value delta (i := prior - 2) within
  simp only [zero, add_zero] at low
  exact prior_bit_of_same_low _ _ prior priorValid low

private theorem prior_bit_sub_high (value delta : Word) (prior : Nat)
    (priorValid : a5Position prior)
    (zero : delta.setWidth (prior - 2) = 0) :
    (value - delta).getLsbD (prior - 3) =
      value.getLsbD (prior - 3) := by
  have within : prior - 2 ≤ 32 := by
    simp only [a5Position, List.mem_cons, List.not_mem_nil, or_false]
      at priorValid
    rcases priorValid with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> omega
  have negZero : (-delta).setWidth (prior - 2) = 0 := by
    rw [BitVec.setWidth_neg_of_le within, zero]
    simp
  simpa [sub_eq_add_neg] using
    prior_bit_add_high value (-delta) prior priorValid negZero

private theorem forward_a5_preserves_prior (a b c d word : Word)
    (index prior : Nat) (valid : a5Position index)
    (priorValid : a5Position prior) (earlier : prior < index)
    (add : Bool) :
    (forwardSecond a b c d
      (if add then word + ((1 : Word) <<< (index - 3))
        else word - ((1 : Word) <<< (index - 3))) 3).getLsbD prior =
      (forwardSecond a b c d word 3).getLsbD prior := by
  let delta : Word := (1 : Word) <<< (index - 3)
  let preimage := a + majority b c d + word + 0x5a827999
  have shiftedAdd : a + majority b c d + (word + delta) + 0x5a827999 =
      preimage + delta := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have shiftedSub : a + majority b c d + (word - delta) + 0x5a827999 =
      preimage - delta := by
    simp [preimage, sub_eq_add_neg, add_assoc, add_comm, add_left_comm]
  have zero := a5_delta_below_prior index prior valid priorValid earlier
  cases add
  · change ((a + majority b c d + (word - delta) + 0x5a827999).rotateLeft 3).getLsbD prior =
        ((a + majority b c d + word + 0x5a827999).rotateLeft 3).getLsbD prior
    rw [shiftedSub, rotate_three_target _ prior priorValid,
      rotate_three_target _ prior priorValid]
    exact prior_bit_sub_high preimage delta prior priorValid zero
  · change ((a + majority b c d + (word + delta) + 0x5a827999).rotateLeft 3).getLsbD prior =
        ((a + majority b c d + word + 0x5a827999).rotateLeft 3).getLsbD prior
    rw [shiftedAdd, rotate_three_target _ prior priorValid,
      rotate_three_target _ prior priorValid]
    exact prior_bit_add_high preimage delta prior priorValid zero

theorem repair_a5_preserves_prior_bit (block : Block)
    (index prior : Nat) (valid : a5Position index)
    (priorValid : a5Position prior) (earlier : prior < index) :
    (a5Word (repairA5Step block index)).getLsbD prior =
      (a5Word block).getLsbD prior := by
  have stateSame : firstRoundPrefix Cryptopals.MD4.initial
      (repairA5Step block index) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
    simpa only [repairA5Step] using
      Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
        Cryptopals.MD4.initial block (signedA5M0 block index)
        16 (by decide)
  rw [a5_as_final_first_round, a5_as_final_first_round]
  dsimp only
  rw [stateSame, repair_a5_changed_m0]
  dsimp only [signedA5M0]
  split_ifs
  · exact forward_a5_preserves_prior _ _ _ _ block[0]
      index prior valid priorValid earlier false
  · exact forward_a5_preserves_prior _ _ _ _ block[0]
      index prior valid priorValid earlier true

/-- The seven source conditions: equality with c4/b4 at the first three
    positions, then the literal target bits 1, 0, 1, 1. -/
def a5TargetBit (block : Block) (index : Nat) : Bool :=
  if index = 18 then
    (firstRoundPrefix Cryptopals.MD4.initial block 16)[2].getLsbD index
  else if index = 19 ∨ index = 21 then
    (firstRoundPrefix Cryptopals.MD4.initial block 16)[1].getLsbD index
  else index ≠ 26

def a5TargetMet (block : Block) (index : Nat) : Prop :=
  (a5Word block).getLsbD index = a5TargetBit block index

private theorem a5_target_reference_unchanged (block : Block)
    (index other : Nat) :
    a5TargetBit (repairA5Step block index) other =
      a5TargetBit block other := by
  unfold a5TargetBit
  rw [show firstRoundPrefix Cryptopals.MD4.initial
      (repairA5Step block index) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 by
    simpa only [repairA5Step] using
      Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
        Cryptopals.MD4.initial block (signedA5M0 block index)
        16 (by decide)]

/-- The source skips an already-correct bit and performs the signed edit
    only when the current bit disagrees with its first-round target. -/
def correctA5IfNeeded (block : Block) (index : Nat) : Block :=
  if (a5Word block).getLsbD index == a5TargetBit block index then
    block else repairA5Step block index

theorem a5_if_needed_meets_target (block : Block) (index : Nat)
    (valid : a5Position index) :
    a5TargetMet (correctA5IfNeeded block index) index := by
  by_cases met : a5TargetMet block index
  · have matched : ((a5Word block).getLsbD index ==
        a5TargetBit block index) = true := by
      unfold a5TargetMet at met
      cases h : (a5Word block).getLsbD index <;>
        cases k : a5TargetBit block index <;> simp_all
    simpa only [correctA5IfNeeded, matched, ↓reduceIte] using met
  · have mismatch : ((a5Word block).getLsbD index ==
        a5TargetBit block index) = false := by
      unfold a5TargetMet at met
      cases h : (a5Word block).getLsbD index <;>
        cases k : a5TargetBit block index <;> simp_all
    simp only [correctA5IfNeeded, mismatch]
    simp only [Bool.false_eq_true, ↓reduceIte]
    unfold a5TargetMet at met ⊢
    rw [repair_a5_flips_target_bit block index valid,
      a5_target_reference_unchanged]
    cases h : (a5Word block).getLsbD index <;>
      cases k : a5TargetBit block index <;> simp_all

theorem a5_if_needed_preserves_prior_target (block : Block)
    (index prior : Nat) (valid : a5Position index)
    (priorValid : a5Position prior) (earlier : prior < index)
    (met : a5TargetMet block prior) :
    a5TargetMet (correctA5IfNeeded block index) prior := by
  by_cases current : a5TargetMet block index
  · have matched : ((a5Word block).getLsbD index ==
        a5TargetBit block index) = true := by
      unfold a5TargetMet at current
      cases h : (a5Word block).getLsbD index <;>
        cases k : a5TargetBit block index <;> simp_all
    simpa only [correctA5IfNeeded, matched, ↓reduceIte] using met
  · have mismatch : ((a5Word block).getLsbD index ==
        a5TargetBit block index) = false := by
      unfold a5TargetMet at current
      cases h : (a5Word block).getLsbD index <;>
        cases k : a5TargetBit block index <;> simp_all
    simp only [correctA5IfNeeded, mismatch]
    simp only [Bool.false_eq_true, ↓reduceIte]
    unfold a5TargetMet at met ⊢
    rw [repair_a5_preserves_prior_bit block index prior valid priorValid
      earlier, a5_target_reference_unchanged]
    exact met

def runA5 (block : Block) : Block :=
  [18, 19, 21, 25, 26, 28, 31].foldl correctA5IfNeeded block

private theorem later_a5_edits_preserve_target (later : List Nat)
    (prior : Nat) (priorValid : a5Position prior)
    (laterValid : ∀ index ∈ later, a5Position index ∧ prior < index)
    (block : Block) (met : a5TargetMet block prior) :
    a5TargetMet (later.foldl correctA5IfNeeded block) prior := by
  induction later generalizing block with
  | nil => simpa using met
  | cons index rest ih =>
      have head := laterValid index (by simp)
      have tail : ∀ next ∈ rest, a5Position next ∧ prior < next := by
        intro next member
        exact laterValid next (by simp [member])
      change a5TargetMet
        (rest.foldl correctA5IfNeeded
          (correctA5IfNeeded block index)) prior
      exact ih tail _
        (a5_if_needed_preserves_prior_target block index prior
          head.1 priorValid head.2 met)

private theorem foldl_a5_meets_member :
    ∀ (edits : List Nat) (block : Block),
      (∀ index ∈ edits, a5Position index) →
      edits.Pairwise (· < ·) →
      ∀ index ∈ edits,
        a5TargetMet (edits.foldl correctA5IfNeeded block) index := by
  intro edits
  induction edits with
  | nil =>
      intro block _ _ index member
      exact False.elim (List.not_mem_nil member)
  | cons head rest ih =>
      intro block valid ordered index member
      have headValid : a5Position head := valid head (by simp)
      have tailValid : ∀ next ∈ rest, a5Position next := by
        intro next nextMember
        exact valid next (by simp [nextMember])
      have headBeforeTail : ∀ next ∈ rest, head < next :=
        (List.pairwise_cons.mp ordered).1
      have tailOrdered : rest.Pairwise (· < ·) :=
        (List.pairwise_cons.mp ordered).2
      simp only [List.foldl_cons]
      rcases List.mem_cons.mp member with same | inTail
      · subst index
        exact later_a5_edits_preserve_target rest head headValid
          (fun next nextMember =>
            ⟨tailValid next nextMember, headBeforeTail next nextMember⟩)
          _ (a5_if_needed_meets_target block head headValid)
      · exact ih _ tailValid tailOrdered index inTail
/-- The source-order, conditionally executed a5 loop establishes all seven
    bit conditions, including the c4 and b4 reference bits. -/
theorem run_a5_meets_all_targets (block : Block) :
    ∀ index, a5Position index → a5TargetMet (runA5 block) index := by
  intro index valid
  unfold runA5
  exact foldl_a5_meets_member [18, 19, 21, 25, 26, 28, 31]
    block (by intro i member; exact member) (by decide) index valid

private theorem foldl_preserves_property (property : Block → Prop)
    (step : ∀ block index, a5Position index → property block →
      property (correctA5IfNeeded block index)) :
    ∀ edits : List Nat, (∀ index ∈ edits, a5Position index) →
      ∀ block, property block →
        property (edits.foldl correctA5IfNeeded block) := by
  intro edits
  induction edits with
  | nil =>
      intro _ block ready
      exact ready
  | cons index rest ih =>
      intro valid block ready
      have head : a5Position index := valid index (by simp)
      have tail : ∀ next ∈ rest, a5Position next := by
        intro next member
        exact valid next (by simp [member])
      change property
        (rest.foldl correctA5IfNeeded (correctA5IfNeeded block index))
      exact ih tail _ (step block index head ready)

private theorem correct_a5_preserves_property (property : Block → Prop)
    (block : Block) (index : Nat) (ready : property block)
    (repaired : property (repairA5Step block index)) :
    property (correctA5IfNeeded block index) := by
  unfold correctA5IfNeeded
  split_ifs
  · exact ready
  · exact repaired

private theorem a5_if_needed_preserves_prepared (block : Block)
    (index : Nat) (valid : a5Position index)
    (ready : preparedForD5 block) :
    preparedForD5 (correctA5IfNeeded block index) := by
  by_cases met : a5TargetMet block index
  · have matched : ((a5Word block).getLsbD index ==
        a5TargetBit block index) = true := by
      unfold a5TargetMet at met
      cases h : (a5Word block).getLsbD index <;>
        cases k : a5TargetBit block index <;> simp_all
    simpa only [correctA5IfNeeded, matched, ↓reduceIte] using ready
  · have mismatch : ((a5Word block).getLsbD index ==
        a5TargetBit block index) = false := by
      unfold a5TargetMet at met
      cases h : (a5Word block).getLsbD index <;>
        cases k : a5TargetBit block index <;> simp_all
    simp only [correctA5IfNeeded, mismatch, Bool.false_eq_true,
      ↓reduceIte]
    exact ⟨repair_a5_step_preserves_guards block index
      (allowed_of_position index valid) ready.1,
      repair_a5_step_preserves_d1_zero block index ready.2⟩

theorem run_a5_preserves_prepared (block : Block)
    (ready : preparedForD5 block) :
    preparedForD5 (runA5 block) := by
  unfold runA5
  exact foldl_preserves_property preparedForD5
    a5_if_needed_preserves_prepared _
    (by intro i member; exact member) block ready

theorem run_a5_preserves_selector_core (block : Block)
    (ready : Cryptopals.MD4FirstM14Guards55.selectorCore block) :
    Cryptopals.MD4FirstM14Guards55.selectorCore (runA5 block) := by
  unfold runA5
  apply foldl_preserves_property _ _ _
    (by intro i member; exact member) block ready
  intro prior index _ core
  exact correct_a5_preserves_property _ prior index core
    (Cryptopals.MD4FirstM14Guards55.a5_repair_preserves_selector_core
      prior index core)

theorem run_a5_preserves_low_guard (block : Block) (bitIndex : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bitIndex) :
    Cryptopals.MD4C5LowLoop55.guards (runA5 block) bitIndex := by
  unfold runA5
  apply foldl_preserves_property
    (fun final => Cryptopals.MD4C5LowLoop55.guards final bitIndex) _ _
    (by intro i member; exact member) block ready
  intro prior index _ guard
  exact correct_a5_preserves_property
    (fun final => Cryptopals.MD4C5LowLoop55.guards final bitIndex)
    prior index guard
    (Cryptopals.MD4C5LowTo28.a5_repair_preserves_low_guard
      prior index bitIndex guard)

theorem run_a5_preserves_first_round (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial (runA5 block) 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  unfold runA5
  apply foldl_preserves_property
    (fun final => firstRoundPrefix Cryptopals.MD4.initial final 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16) _ _
      (by intro i member; exact member) block rfl
  intro prior index _ same
  have repair : firstRoundPrefix Cryptopals.MD4.initial
      (repairA5Step prior index) 16 =
      firstRoundPrefix Cryptopals.MD4.initial prior 16 := by
    simpa only [repairA5Step] using
      Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
        Cryptopals.MD4.initial prior (signedA5M0 prior index)
        16 (by decide)
  exact correct_a5_preserves_property
    (fun final => firstRoundPrefix Cryptopals.MD4.initial final 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16) prior index same
    (repair.trans same)

private theorem a5_target_bit_is_b4 (block : Block)
    (index : Nat) (chosen : index = 19 ∨ index = 21) :
    a5TargetBit block index = (b4Word block).getLsbD index := by
  have ref : (firstRoundPrefix Cryptopals.MD4.initial block 16)[1] =
      b4Word block := by
    rw [first_state_trace]
    rfl
  have not18 : index ≠ 18 := by rcases chosen with rfl | rfl <;> decide
  simp only [a5TargetBit]
  simp [not18, chosen, ref]

theorem run_a5_matches_b4_bit19 (block : Block) :
    (a5Word (runA5 block)).getLsbD 19 =
      (b4Word (runA5 block)).getLsbD 19 := by
  have met := run_a5_meets_all_targets block 19
    (by unfold a5Position; decide)
  unfold a5TargetMet at met
  exact met.trans (a5_target_bit_is_b4 _ 19 (Or.inl rfl))

theorem run_a5_matches_b4_bit21 (block : Block) :
    (a5Word (runA5 block)).getLsbD 21 =
      (b4Word (runA5 block)).getLsbD 21 := by
  have met := run_a5_meets_all_targets block 21
    (by unfold a5Position; decide)
  unfold a5TargetMet at met
  exact met.trans (a5_target_bit_is_b4 _ 21 (Or.inr rfl))

private theorem selector_mask_bit_other (index : Nat)
    (not19 : index ≠ 19) (not21 : index ≠ 21) :
    Cryptopals.MD4FirstM14Guards55.selectorMask.getLsbD index = false := by
  have oneHot (position : Nat) (different : index ≠ position) :
      (Cryptopals.MD4TargetBits55.bit position).getLsbD index = false := by
    simp only [Cryptopals.MD4TargetBits55.bit,
      BitVec.getLsbD_shiftLeft]
    by_cases less : index < position
    · simp [less]
    · have above : position < index := by omega
      have positive : 0 < index - position := by omega
      simp [less, BitVec.getLsbD_one]
      omega
  simp only [Cryptopals.MD4FirstM14Guards55.selectorMask,
    BitVec.getLsbD_or, oneHot 19 not19, oneHot 21 not21,
    Bool.false_or]
/-- The two exact a5/b4 equalities establish the combined m14 selector
    mask needed by both late c5 correction branches. -/
theorem run_a5_matches_b4_selector (block : Block) :
    a5Word (runA5 block) &&&
      Cryptopals.MD4FirstM14Guards55.selectorMask =
    b4Word (runA5 block) &&&
      Cryptopals.MD4FirstM14Guards55.selectorMask := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [BitVec.getLsbD_and]
  by_cases at19 : index = 19
  · subst index
    rw [run_a5_matches_b4_bit19]
  by_cases at21 : index = 21
  · subst index
    rw [run_a5_matches_b4_bit21]
  rw [selector_mask_bit_other index at19 at21]
  simp

theorem d5_after_a5_matches_b4_selector (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards
      (runA5 block)) :
    let final := Cryptopals.MD4D5HighLoop55.runCompleteD5 (runA5 block)
    a5Word final &&& Cryptopals.MD4FirstM14Guards55.selectorMask =
      b4Word final &&& Cryptopals.MD4FirstM14Guards55.selectorMask := by
  let before := runA5 block
  let final := Cryptopals.MD4D5HighLoop55.runCompleteD5 before
  have a5Same : a5Word final = a5Word before := by
    rw [← a5_trace, ← a5_trace]
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (Cryptopals.MD4D5HighLoop55.complete_d5_loop_preserves_a5
        before guards)
  have b4Same : b4Word final = b4Word before := by
    rw [← b4_trace, ← b4_trace]
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (Cryptopals.MD4D5HighLoop55.complete_d5_loop_preserves_first_round
        before guards)
  dsimp only
  rw [a5Same, b4Same]
  exact run_a5_matches_b4_selector block

/-- Compose the source first-round target writes with the full dynamic a5
    correction loop, d5 correction loop, and the proven c5 correction route.
    The earlier conditional a5/b4 selector premise is discharged here. -/
theorem first_round_then_full_a5_d5_c5 (block : Block)
    (middle : List (Fin 16 × (Block → Word)))
    (positions : ∀ edit ∈ middle,
      8 ≤ edit.1.val ∧ edit.1.val ≤ 12) :
    ∃ final,
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final ∧
      Cryptopals.MD4C5LowTo28.d5Targets final := by
  let first := Cryptopals.MD4FirstM14Guards55.preparedM14
    (Cryptopals.MD4FirstLowGuards55.applyLaterEdits
      (Cryptopals.MD4FirstLowGuards55.firstEight block)
      middle)
  let afterA5 := runA5 first
  let afterD5 := Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5
  obtain ⟨d5Ready, low25, low26, firstCore⟩ :=
    Cryptopals.MD4FirstM14Guards55.first_round_source_guards
      block middle positions
  have prepared : preparedForD5 afterA5 :=
    run_a5_preserves_prepared first d5Ready
  have postCore : Cryptopals.MD4FirstM14Guards55.selectorCore afterD5 :=
    Cryptopals.MD4FirstM14Guards55.d5_loop_preserves_selector_core
      afterA5 prepared.1
      (run_a5_preserves_selector_core first firstCore)
  have a5Matches : a5Word afterD5 &&&
      Cryptopals.MD4FirstM14Guards55.selectorMask =
      b4Word afterD5 &&&
        Cryptopals.MD4FirstM14Guards55.selectorMask :=
    d5_after_a5_matches_b4_selector first prepared.1
  obtain ⟨ready28, shields31⟩ :=
    Cryptopals.MD4FirstM14Guards55.m14_guards_of_selector_core
      afterD5 postCore a5Matches
  exact Cryptopals.MD4C5LowTo28.complete_d5_then_c5_from_initial_low_guards
    afterA5 prepared.1
    (run_a5_preserves_low_guard first (9#5) low25)
    (run_a5_preserves_low_guard first (10#5) low26)
    ready28 shields31
end Cryptopals.MD4A5FullLoop55
