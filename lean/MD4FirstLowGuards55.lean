import MD4C5LowTo28
import MD4TargetBits55

set_option autoImplicit false

namespace Cryptopals.MD4FirstLowGuards55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4C5LowTo28
open Cryptopals.MD4C5M5Correction55
open Cryptopals.MD4TargetBits55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private def lowMask : Word := bit 16 ||| bit 17

/-- The exact a2 target operations immediately preceding d2 in the
    Naito/multi-step first-round generator. -/
def a2Target (raw b1 : Word) : Word :=
  let first := raw ||| bit 7 ||| bit 10
  let second := first &&& ~~~(bit 25)
  let third := align second b1 (bit 13)
  align third b1 (bit 16 ||| bit 17 ||| bit 21)

/-- The exact d2 target operations of the Python Naito/multi-step route.
    Zero-based bits 16 and 17 are cleared for the later c5 corrections. -/
def d2Target (raw a2 : Word) : Word :=
  let first := raw &&& ~~~(bit 13)
  let second := first ||| bit 25
  let third := align second a2 (bit 18 ||| bit 19 ||| bit 20 ||| bit 21)
  let fourth := third &&& ~~~lowMask
  align fourth a2 (bit 22)

theorem d2_target_first_path_bits (raw a2 : Word) :
    (d2Target raw a2).getLsbD 13 = false ∧
    (d2Target raw a2).getLsbD 25 = true ∧
    (d2Target raw a2).getLsbD 18 = a2.getLsbD 18 ∧
    (d2Target raw a2).getLsbD 19 = a2.getLsbD 19 ∧
    (d2Target raw a2).getLsbD 20 = a2.getLsbD 20 ∧
    (d2Target raw a2).getLsbD 21 = a2.getLsbD 21 := by
  simp [d2Target, lowMask, align, bit]

/-- The exact c2 target operations with Naito and multi-step flags enabled. -/
def c2Target (raw d2 : Word) : Word :=
  let first := raw &&& ~~~(bit 13 ||| bit 18 ||| bit 19 ||| bit 21)
  let second := first ||| bit 20
  let third := align second d2 (bit 12 ||| bit 14)
  let fourth := third &&& ~~~lowMask
  fourth &&& ~~~(bit 22)

theorem c2_target_first_path_bits (raw d2 : Word) :
    (c2Target raw d2).getLsbD 13 = false ∧
    (c2Target raw d2).getLsbD 18 = false ∧
    (c2Target raw d2).getLsbD 19 = false ∧
    (c2Target raw d2).getLsbD 21 = false ∧
    (c2Target raw d2).getLsbD 20 = true ∧
    (c2Target raw d2).getLsbD 12 = d2.getLsbD 12 ∧
    (c2Target raw d2).getLsbD 14 = d2.getLsbD 14 := by
  simp [c2Target, lowMask, align, bit]

theorem c2_target_bit16_cleared (raw d2 : Word) :
    (c2Target raw d2).getLsbD 16 = false := by
  simp [c2Target, lowMask, align, bit]

/-- The exact b2 target operations with Naito and multi-step flags enabled. -/
def b2Target (raw c2 : Word) : Word :=
  let first := raw ||| bit 12 ||| bit 13
  let second := first &&& ~~~(bit 14 ||| bit 18 ||| bit 19 ||| bit 20 ||| bit 21)
  let third := align second c2 (bit 16)
  let fourth := third &&& ~~~lowMask
  let fifth := fourth ||| bit 30
  fifth &&& ~~~(bit 22)

theorem b2_target_first_path_bits (raw c2 : Word) :
    (b2Target raw c2).getLsbD 12 = true ∧
    (b2Target raw c2).getLsbD 13 = true ∧
    (b2Target raw c2).getLsbD 14 = false ∧
    (b2Target raw c2).getLsbD 18 = false ∧
    (b2Target raw c2).getLsbD 19 = false ∧
    (b2Target raw c2).getLsbD 20 = false ∧
    (b2Target raw c2).getLsbD 21 = false ∧
    (b2Target raw c2).getLsbD 16 = false := by
  simp [b2Target, lowMask, align, bit]

private theorem d2_target_low_zero (raw a2 : Word) :
    d2Target raw a2 &&& lowMask = 0 := by
  unfold d2Target
  rw [align_disjoint _ _ _ lowMask (by decide +kernel)]
  exact clear_mask _ lowMask

private theorem c2_target_low_zero (raw d2 : Word) :
    c2Target raw d2 &&& lowMask = 0 := by
  unfold c2Target
  rw [clear_disjoint _ _ lowMask (by decide +kernel)]
  exact clear_mask _ lowMask

private theorem b2_target_low_zero (raw c2 : Word) :
    b2Target raw c2 &&& lowMask = 0 := by
  unfold b2Target
  rw [clear_disjoint _ _ lowMask (by decide +kernel)]
  rw [set_disjoint _ _ lowMask (by decide +kernel)]
  exact clear_mask _ lowMask

theorem d2_target_bit22_aligned (raw a2 : Word) :
    d2Target raw a2 &&& bit 22 = a2 &&& bit 22 := by
  unfold d2Target
  exact align_mask _ a2 (bit 22)

theorem c2_target_bit22_cleared (raw d2 : Word) :
    c2Target raw d2 &&& bit 22 = 0 := by
  unfold c2Target
  exact clear_mask _ (bit 22)

theorem b2_target_bit22_cleared (raw c2 : Word) :
    b2Target raw c2 &&& bit 22 = 0 := by
  unfold b2Target
  exact clear_mask _ (bit 22)

def afterD2 (block : Block) : Block :=
  forceFirstRoundStep Cryptopals.MD4.initial block ⟨5, by decide⟩
    (d2Target (firstRoundPrefix Cryptopals.MD4.initial block 6)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 5)[1])

def afterA2 (block : Block) : Block :=
  let prior := Cryptopals.MD4NaitoPrefix55.preparedPrefix block
  forceFirstRoundStep Cryptopals.MD4.initial prior ⟨4, by decide⟩
    (a2Target (firstRoundPrefix Cryptopals.MD4.initial prior 5)[1]
      (firstRoundPrefix Cryptopals.MD4.initial prior 4)[1])

def afterC2 (block : Block) : Block :=
  let prior := afterD2 block
  forceFirstRoundStep Cryptopals.MD4.initial prior ⟨6, by decide⟩
    (c2Target (firstRoundPrefix Cryptopals.MD4.initial prior 7)[1]
      (firstRoundPrefix Cryptopals.MD4.initial prior 6)[1])

def preparedLow (block : Block) : Block :=
  let prior := afterC2 block
  forceFirstRoundStep Cryptopals.MD4.initial prior ⟨7, by decide⟩
    (b2Target (firstRoundPrefix Cryptopals.MD4.initial prior 8)[1]
      (firstRoundPrefix Cryptopals.MD4.initial prior 7)[1])

/-- Exact source target writes through b2, beginning with Naito's prepared
    a1–b1 prefix. Later first-round targets are handled separately. -/
def firstEight (block : Block) : Block := preparedLow (afterA2 block)

private theorem low_zero_implies_bit_zero (value : Word) (bitIndex : BitVec 5)
    (position : bitIndex = 9#5 ∨ bitIndex = 10#5)
    (zero : value &&& lowMask = 0) :
    value &&& stateMask bitIndex = 0 := by
  have included : lowMask &&& stateMask bitIndex = stateMask bitIndex := by
    rcases position with rfl | rfl <;> decide +kernel
  calc
    value &&& stateMask bitIndex =
        value &&& (lowMask &&& stateMask bitIndex) := by rw [included]
    _ = (value &&& lowMask) &&& stateMask bitIndex := by
      rw [BitVec.and_assoc]
    _ = 0 := by simp [zero]

private theorem after_c2_keeps_d2 (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial (afterC2 block) 6 =
      firstRoundPrefix Cryptopals.MD4.initial (afterD2 block) 6 := by
  unfold afterC2
  exact force_first_round_step_preserves_prefix Cryptopals.MD4.initial
    (afterD2 block) ⟨6, by decide⟩ _ 6 (by decide)

private theorem prepared_low_keeps_prefix (block : Block) (count : Nat)
    (early : count ≤ 7) :
    firstRoundPrefix Cryptopals.MD4.initial (preparedLow block) count =
      firstRoundPrefix Cryptopals.MD4.initial (afterC2 block) count := by
  unfold preparedLow
  exact force_first_round_step_preserves_prefix Cryptopals.MD4.initial
    (afterC2 block) ⟨7, by decide⟩ _ count early

private theorem prepared_low_d2 (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedLow block) 6)[1] =
      d2Target (firstRoundPrefix Cryptopals.MD4.initial block 6)[1]
        (firstRoundPrefix Cryptopals.MD4.initial block 5)[1] := by
  rw [prepared_low_keeps_prefix block 6 (by decide), after_c2_keeps_d2]
  unfold afterD2
  exact force_first_round_step_forces_output Cryptopals.MD4.initial
    block ⟨5, by decide⟩ _

private theorem prepared_low_c2 (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedLow block) 7)[1] =
      c2Target (firstRoundPrefix Cryptopals.MD4.initial (afterD2 block) 7)[1]
        (firstRoundPrefix Cryptopals.MD4.initial (afterD2 block) 6)[1] := by
  rw [prepared_low_keeps_prefix block 7 (by decide)]
  unfold afterC2
  exact force_first_round_step_forces_output Cryptopals.MD4.initial
    (afterD2 block) ⟨6, by decide⟩ _

private theorem prepared_low_b2 (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedLow block) 8)[1] =
      b2Target (firstRoundPrefix Cryptopals.MD4.initial (afterC2 block) 8)[1]
        (firstRoundPrefix Cryptopals.MD4.initial (afterC2 block) 7)[1] := by
  unfold preparedLow
  exact force_first_round_step_forces_output Cryptopals.MD4.initial
    (afterC2 block) ⟨7, by decide⟩ _

/-- The source writes through b2 establish three of the four guards for
    Naito's distinct c6 bit-31 correction. -/
theorem first_eight_high_guards (block : Block) :
    let final := firstEight block
    (firstRoundPrefix Cryptopals.MD4.initial final 6)[1] &&& bit 22 =
      (firstRoundPrefix Cryptopals.MD4.initial final 5)[1] &&& bit 22 ∧
    (firstRoundPrefix Cryptopals.MD4.initial final 7)[1] &&& bit 22 = 0 ∧
    (firstRoundPrefix Cryptopals.MD4.initial final 8)[1] &&& bit 22 = 0 := by
  let prior := afterA2 block
  have sameA2 : firstRoundPrefix Cryptopals.MD4.initial
      (preparedLow prior) 5 =
      firstRoundPrefix Cryptopals.MD4.initial prior 5 := by
    rw [prepared_low_keeps_prefix prior 5 (by decide)]
    unfold afterC2
    rw [force_first_round_step_preserves_prefix
      Cryptopals.MD4.initial (afterD2 prior) ⟨6, by decide⟩ _ 5
        (by decide)]
    unfold afterD2
    exact force_first_round_step_preserves_prefix
      Cryptopals.MD4.initial prior ⟨5, by decide⟩ _ 5 (by decide)
  dsimp only
  simp only [firstEight]
  constructor
  · rw [prepared_low_d2, congrArg
      (fun state : Cryptopals.MD4.State => state[1]) sameA2]
    exact d2_target_bit22_aligned _ _
  constructor
  · rw [prepared_low_c2]
    exact c2_target_bit22_cleared _ _
  · rw [prepared_low_b2]
    exact b2_target_bit22_cleared _ _

/-- Exact first-round source operations at d2, c2 and b2 force the three
    low-bit guards used by either checked c5 branch, for every input block. -/
theorem prepared_low_guards (block : Block) (bitIndex : BitVec 5)
    (position : bitIndex = 9#5 ∨ bitIndex = 10#5) :
    Cryptopals.MD4C5LowLoop55.guards (preparedLow block) bitIndex := by
  apply (low_guard_iff_first_round_outputs (preparedLow block) bitIndex).2
  constructor
  · rw [prepared_low_d2]
    exact low_zero_implies_bit_zero _ bitIndex position
      (d2_target_low_zero _ _)
  constructor
  · rw [prepared_low_c2]
    exact low_zero_implies_bit_zero _ bitIndex position
      (c2_target_low_zero _ _)
  · rw [prepared_low_b2]
    exact low_zero_implies_bit_zero _ bitIndex position
      (b2_target_low_zero _ _)

/-- Any later first-round output forcing acts on m8 or later and cannot
    disturb d2, c2 or b2. Its target may depend on the current block. -/
theorem later_force_preserves_low_guard (block : Block)
    (step : Fin 16) (later : 8 ≤ step.val) (target : Word)
    (bitIndex : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bitIndex) :
    Cryptopals.MD4C5LowLoop55.guards
      (forceFirstRoundStep Cryptopals.MD4.initial block step target)
      bitIndex := by
  apply (low_guard_iff_first_round_outputs _ bitIndex).2
  have old := (low_guard_iff_first_round_outputs block bitIndex).1 ready
  simpa only [force_first_round_step_preserves_prefix
      Cryptopals.MD4.initial block step target 6 (by omega),
    force_first_round_step_preserves_prefix
      Cryptopals.MD4.initial block step target 7 (by omega),
    force_first_round_step_preserves_prefix
      Cryptopals.MD4.initial block step target 8 (by omega)] using old

/-- All first-round forcing from m4 onward preserves the prepared selector
    guards and the d1 sign used by the later signed d5 correction. -/
theorem later_force_preserves_d5_prepared (block : Block)
    (step : Fin 16) (later : 4 ≤ step.val) (target : Word)
    (ready : Cryptopals.MD4A5Selector55.preparedForD5 block) :
    Cryptopals.MD4A5Selector55.preparedForD5
      (forceFirstRoundStep Cryptopals.MD4.initial block step target) := by
  rcases ready with ⟨guards, sign⟩
  unfold forceFirstRoundStep
  exact ⟨Cryptopals.MD4NaitoPrefix55.later_first_round_word_preserves_guards
      block step later _ guards,
    Cryptopals.MD4NaitoPrefix55.later_first_round_word_preserves_d1_zero
      block step later _ sign⟩

/-- A list of source-order later target functions models steps m8–m15;
    each target may use all outputs of the preceding steps. -/
def applyLaterEdits (block : Block)
    (edits : List (Fin 16 × (Block → Word))) : Block :=
  edits.foldl (fun current edit =>
    forceFirstRoundStep Cryptopals.MD4.initial current edit.1
      (edit.2 current)) block

theorem later_edits_preserve_low_guard
    (edits : List (Fin 16 × (Block → Word))) :
    ∀ (block : Block) (bitIndex : BitVec 5),
      (∀ edit ∈ edits, 8 ≤ edit.1.val) →
      Cryptopals.MD4C5LowLoop55.guards block bitIndex →
      Cryptopals.MD4C5LowLoop55.guards
        (applyLaterEdits block edits) bitIndex := by
  induction edits with
  | nil =>
      intro block bitIndex _ ready
      simpa [applyLaterEdits] using ready
  | cons edit rest ih =>
      intro block bitIndex valid ready
      have head := valid edit (by simp)
      have tail : ∀ next ∈ rest, 8 ≤ next.1.val := by
        intro next member
        exact valid next (by simp [member])
      change Cryptopals.MD4C5LowLoop55.guards
        (applyLaterEdits
          (forceFirstRoundStep Cryptopals.MD4.initial block edit.1
            (edit.2 block)) rest) bitIndex
      exact ih _ bitIndex tail
        (later_force_preserves_low_guard block edit.1 head
          (edit.2 block) bitIndex ready)

theorem later_edits_preserve_d5_prepared
    (edits : List (Fin 16 × (Block → Word))) :
    ∀ (block : Block),
      (∀ edit ∈ edits, 8 ≤ edit.1.val) →
      Cryptopals.MD4A5Selector55.preparedForD5 block →
      Cryptopals.MD4A5Selector55.preparedForD5
        (applyLaterEdits block edits) := by
  induction edits with
  | nil =>
      intro block _ ready
      simpa [applyLaterEdits] using ready
  | cons edit rest ih =>
      intro block valid ready
      have head := valid edit (by simp)
      have tail : ∀ next ∈ rest, 8 ≤ next.1.val := by
        intro next member
        exact valid next (by simp [member])
      change Cryptopals.MD4A5Selector55.preparedForD5
        (applyLaterEdits
          (forceFirstRoundStep Cryptopals.MD4.initial block edit.1
            (edit.2 block)) rest)
      exact ih _ tail
        (later_force_preserves_d5_prepared block edit.1
          (by omega) (edit.2 block) ready)

private theorem prepared_low_preserves_d5_prepared (block : Block)
    (ready : Cryptopals.MD4A5Selector55.preparedForD5 block) :
    Cryptopals.MD4A5Selector55.preparedForD5 (preparedLow block) := by
  have d2 : Cryptopals.MD4A5Selector55.preparedForD5
      (afterD2 block) := by
    unfold afterD2
    exact later_force_preserves_d5_prepared block ⟨5, by decide⟩
      (by decide) _ ready
  have c2 : Cryptopals.MD4A5Selector55.preparedForD5
      (afterC2 block) := by
    unfold afterC2
    exact later_force_preserves_d5_prepared (afterD2 block)
      ⟨6, by decide⟩ (by decide) _ d2
  unfold preparedLow
  exact later_force_preserves_d5_prepared (afterC2 block)
    ⟨7, by decide⟩ (by decide) _ c2

theorem first_eight_d5_prepared (block : Block) :
    Cryptopals.MD4A5Selector55.preparedForD5 (firstEight block) := by
  have prefixReady : Cryptopals.MD4A5Selector55.preparedForD5
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) :=
    ⟨Cryptopals.MD4NaitoPrefix55.prepared_prefix_guards block,
      Cryptopals.MD4NaitoPrefix55.prepared_prefix_d1_zero block⟩
  have afterA2Ready : Cryptopals.MD4A5Selector55.preparedForD5
      (afterA2 block) := by
    unfold afterA2
    exact later_force_preserves_d5_prepared
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block)
      ⟨4, by decide⟩ (by decide) _ prefixReady
  exact prepared_low_preserves_d5_prepared _ afterA2Ready

/-- Through the first eight source target writes and any later first-round
    target functions at m8–m15, the d5 selectors and both low c5 guards
    hold for every starting block. -/
theorem first_round_guards (block : Block)
    (edits : List (Fin 16 × (Block → Word)))
    (later : ∀ edit ∈ edits, 8 ≤ edit.1.val) :
    let final := applyLaterEdits (firstEight block) edits
    Cryptopals.MD4A5Selector55.preparedForD5 final ∧
      Cryptopals.MD4C5LowLoop55.guards final (9#5) ∧
      Cryptopals.MD4C5LowLoop55.guards final (10#5) := by
  exact ⟨later_edits_preserve_d5_prepared edits
      (firstEight block) later (first_eight_d5_prepared block),
    later_edits_preserve_low_guard edits (firstEight block) (9#5) later
      (prepared_low_guards (afterA2 block) (9#5) (Or.inl rfl)),
    later_edits_preserve_low_guard edits (firstEight block) (10#5) later
      (prepared_low_guards (afterA2 block) (10#5) (Or.inr rfl))⟩

/-- All source target writes through b2 and arbitrary later first-round
    writes feed the a5–d5–c5 composition. The m14 guards remain explicit
    until their source-stage preservation is proved. -/
theorem first_round_then_a5_d5_c5 (block : Block)
    (laterEdits : List (Fin 16 × (Block → Word)))
    (later : ∀ edit ∈ laterEdits, 8 ≤ edit.1.val)
    (a5Edits : List (Nat × Bool))
    (valid : ∀ edit ∈ a5Edits,
      Cryptopals.MD4A5Selector55.allowedA5Bit edit.1)
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared
      (Cryptopals.MD4D5HighLoop55.runCompleteD5
        (Cryptopals.MD4A5Selector55.applyA5Edits
          (applyLaterEdits (firstEight block) laterEdits) a5Edits)))
    (shields31 : Cryptopals.MD4C5M14Tail55.selectorShields
      (Cryptopals.MD4D5HighLoop55.runCompleteD5
        (Cryptopals.MD4A5Selector55.applyA5Edits
          (applyLaterEdits (firstEight block) laterEdits) a5Edits))) :
    ∃ final,
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final ∧
      Cryptopals.MD4C5LowTo28.d5Targets final := by
  let first := applyLaterEdits (firstEight block) laterEdits
  obtain ⟨prepared, low25, low26⟩ := first_round_guards block laterEdits later
  exact complete_a5_d5_then_c5_from_initial_low_guards first
    a5Edits valid prepared low25 low26 ready28 shields31

end Cryptopals.MD4FirstLowGuards55
