import MD4C5LowLoop55
import MD4C5Bit29Correction55
import MD4C5M14Tail55

set_option autoImplicit false

namespace Cryptopals.MD4C5LowTo28

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4C5Bit32Correction55
open Cryptopals.MD4C5M5Correction55
open Cryptopals.MD4C6Bit32Correction55
open Cryptopals.MD4C5M8Loop55
open Cryptopals.MD4C5M14Tail55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private theorem low_keeps_c4 (block : Block) (bit : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit) :
    c4Word (Cryptopals.MD4C5M6Fallback55.correction block bit) =
      c4Word block := by
  unfold c4Word
  rw [Cryptopals.MD4C5M6Fallback55.correction_rejoins_prefix14
    block bit ready,
    Cryptopals.MD4C5M6Fallback55.correction_other_word
      block bit ⟨14, by decide⟩ (by decide)]

private theorem low_keeps_b4 (block : Block) (bit : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit) :
    b4Word (Cryptopals.MD4C5M6Fallback55.correction block bit) =
      b4Word block := by
  unfold b4Word
  rw [Cryptopals.MD4C5M6Fallback55.correction_rejoins_prefix14
    block bit ready,
    low_keeps_c4 block bit ready,
    Cryptopals.MD4C5M6Fallback55.correction_other_word
      block bit ⟨15, by decide⟩ (by decide)]

private theorem low_keeps_a5 (block : Block) (bit : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit) :
    a5Word (Cryptopals.MD4C5M6Fallback55.correction block bit) =
      a5Word block := by
  unfold a5Word
  rw [Cryptopals.MD4C5M6Fallback55.correction_rejoins_prefix14
    block bit ready,
    low_keeps_b4 block bit ready,
    low_keeps_c4 block bit ready,
    Cryptopals.MD4C5M6Fallback55.correction_other_word
      block bit ⟨0, by decide⟩ (by decide)]

/-- Either accepted low-c5 branch leaves all three source words of the
    earlier a5 path constraints intact. -/
theorem checked25_preserves_a5_source_words (block after25 : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct25Checked block =
      some after25) :
    c4Word after25 = c4Word block ∧
    b4Word after25 = b4Word block ∧
    a5Word after25 = a5Word block := by
  unfold Cryptopals.MD4C5LowLoop55.correct25Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact ⟨rfl, rfl, rfl⟩
  · cases accepted
    exact ⟨low_keeps_c4 block (9#5) ready,
      low_keeps_b4 block (9#5) ready,
      low_keeps_a5 block (9#5) ready⟩

theorem checked26_preserves_a5_source_words (block after26 : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct26Checked block =
      some after26) :
    c4Word after26 = c4Word block ∧
    b4Word after26 = b4Word block ∧
    a5Word after26 = a5Word block := by
  unfold Cryptopals.MD4C5LowLoop55.correct26Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact ⟨rfl, rfl, rfl⟩
  · cases accepted
    exact ⟨low_keeps_c4 block (10#5) ready,
      low_keeps_b4 block (10#5) ready,
      low_keeps_a5 block (10#5) ready⟩

theorem low_correction_preserves_prepared28 (block : Block)
    (bit : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit)
    (prepared : Cryptopals.MD4C5Bit29Correction55.prepared block) :
    Cryptopals.MD4C5Bit29Correction55.prepared
      (Cryptopals.MD4C5M6Fallback55.correction block bit) := by
  dsimp only [Cryptopals.MD4C5Bit29Correction55.prepared] at prepared ⊢
  rw [Cryptopals.MD4C5M6Fallback55.correction_rejoins_prefix14
    block bit ready, low_keeps_c4 block bit ready,
    low_keeps_b4 block bit ready, low_keeps_a5 block bit ready]
  exact prepared

theorem low_correction_preserves_shields31 (block : Block)
    (bit : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit)
    (shields : Cryptopals.MD4C5M14Tail55.selectorShields block) :
    Cryptopals.MD4C5M14Tail55.selectorShields
      (Cryptopals.MD4C5M6Fallback55.correction block bit) := by
  dsimp only [Cryptopals.MD4C5M14Tail55.selectorShields] at shields ⊢
  rw [Cryptopals.MD4C5M6Fallback55.correction_rejoins_prefix14
    block bit ready, low_keeps_c4 block bit ready,
    low_keeps_b4 block bit ready, low_keeps_a5 block bit ready]
  exact shields

theorem checked25_preserves_prepared28 (block after25 : Block)
    (prepared : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct25Checked block =
      some after25) :
    Cryptopals.MD4C5Bit29Correction55.prepared after25 := by
  unfold Cryptopals.MD4C5LowLoop55.correct25Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact prepared
  · cases accepted
    exact low_correction_preserves_prepared28 block (9#5) ready prepared

theorem checked26_preserves_prepared28 (block after26 : Block)
    (prepared : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct26Checked block =
      some after26) :
    Cryptopals.MD4C5Bit29Correction55.prepared after26 := by
  unfold Cryptopals.MD4C5LowLoop55.correct26Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact prepared
  · cases accepted
    exact low_correction_preserves_prepared28 block (10#5) ready prepared

theorem checked25_preserves_shields31 (block after25 : Block)
    (shields : Cryptopals.MD4C5M14Tail55.selectorShields block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct25Checked block =
      some after25) :
    Cryptopals.MD4C5M14Tail55.selectorShields after25 := by
  unfold Cryptopals.MD4C5LowLoop55.correct25Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact shields
  · cases accepted
    exact low_correction_preserves_shields31 block (9#5) ready shields

theorem checked26_preserves_shields31 (block after26 : Block)
    (shields : Cryptopals.MD4C5M14Tail55.selectorShields block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct26Checked block =
      some after26) :
    Cryptopals.MD4C5M14Tail55.selectorShields after26 := by
  unfold Cryptopals.MD4C5LowLoop55.correct26Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact shields
  · cases accepted
    exact low_correction_preserves_shields31 block (10#5) ready shields

theorem initially_ready_low_stage_preserves_m14_guards (block : Block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (prepared28 : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (shields31 : Cryptopals.MD4C5M14Tail55.selectorShields block) :
    ∃ after25 final,
      Cryptopals.MD4C5LowLoop55.correct25Checked block = some after25 ∧
      Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some final ∧
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5Bit29Correction55.prepared final ∧
      Cryptopals.MD4C5M14Tail55.selectorShields final := by
  obtain ⟨after25, final, first, second, target25, target26⟩ :=
    Cryptopals.MD4C5LowLoop55.initially_ready_low_branches_succeed
      block ready25 ready26
  have after25Prepared := checked25_preserves_prepared28
    block after25 prepared28 first
  have after25Shields := checked25_preserves_shields31
    block after25 shields31 first
  exact ⟨after25, final, first, second, target25, target26,
    checked26_preserves_prepared28 after25 final after25Prepared second,
    checked26_preserves_shields31 after25 final after25Shields second⟩

instance (block : Block) :
    Decidable (Cryptopals.MD4C5Bit29Correction55.prepared block) := by
  unfold Cryptopals.MD4C5Bit29Correction55.prepared
  infer_instance

/-- The source tests the current c5 bit before the guarded m14 edit. -/
def correct28Checked (block : Block) : Option Block :=
  if Cryptopals.MD4C5LowLoop55.target block 28 then some block
  else if Cryptopals.MD4C5Bit29Correction55.prepared block then
    some (Cryptopals.MD4C5Bit29Correction55.correction block)
  else none

theorem checked28_preserves_a5_source_bits (block final : Block)
    (accepted : correct28Checked block = some final) :
    (c4Word final).getLsbD 18 = (c4Word block).getLsbD 18 ∧
    b4Word final = b4Word block ∧
    a5Word final = a5Word block := by
  unfold correct28Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact ⟨rfl, rfl, rfl⟩
  · cases accepted
    have low := BitVec.setWidth_add (c4Word block)
      Cryptopals.MD4C5Bit29Correction55.mask19 (i := 19) (by decide)
    have zero : Cryptopals.MD4C5Bit29Correction55.mask19.setWidth 19 = 0 :=
      by decide +kernel
    simp only [zero, add_zero] at low
    have bit := congrArg (fun word : BitVec 19 => word.getLsbD 18) low
    have c4 :
        (c4Word (Cryptopals.MD4C5Bit29Correction55.correction block)).getLsbD 18 =
          (c4Word block).getLsbD 18 := by
      rw [Cryptopals.MD4C5Bit29Correction55.correction_c4_step block ready]
      simpa using bit
    have trace := Cryptopals.MD4C5Bit29Correction55.correction_trace block ready
    exact ⟨c4, by simpa only [b4_trace] using trace.1,
      by simpa only [a5_trace] using trace.2.1⟩

theorem correct28_output_meets_target (block final : Block)
    (accepted : correct28Checked block = some final) :
    Cryptopals.MD4C5LowLoop55.target final 28 := by
  unfold correct28Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact met
  · cases accepted
    exact Cryptopals.MD4C5Bit29Correction55.correction_meets_c5_bit29
      block ready (by simpa only [Cryptopals.MD4C5LowLoop55.target] using met)

theorem correct28_accepts_ready (block : Block)
    (ready : Cryptopals.MD4C5Bit29Correction55.prepared block) :
    ∃ final, correct28Checked block = some final := by
  by_cases met : Cryptopals.MD4C5LowLoop55.target block 28
  · exact ⟨block, by simp [correct28Checked, met]⟩
  · exact ⟨Cryptopals.MD4C5Bit29Correction55.correction block,
      by simp [correct28Checked, met, ready]⟩

private theorem prior_bit_of_low19 (left right : Word) (index : Nat)
    (valid : index = 25 ∨ index = 26)
    (same : left.setWidth 19 = right.setWidth 19) :
    left.getLsbD (index - 9) = right.getLsbD (index - 9) := by
  have bit := congrArg
    (fun word : BitVec 19 => word.getLsbD (index - 9)) same
  rcases valid with rfl | rfl
  all_goals simpa using bit

private theorem rotate_nine_prior (value : Word) (index : Nat)
    (valid : index = 25 ∨ index = 26) :
    (value.rotateLeft 9).getLsbD index =
      value.getLsbD (index - 9) := by
  rcases valid with rfl | rfl
  all_goals simp

private theorem forward_c5_add19_keeps_prior
    (a b c d word : Word) (index : Nat)
    (valid : index = 25 ∨ index = 26) :
    (forwardSecond (a + Cryptopals.MD4C5Bit29Correction55.mask19)
      b c d word 9).getLsbD index =
      (forwardSecond a b c d word 9).getLsbD index := by
  let mask := Cryptopals.MD4C5Bit29Correction55.mask19
  let preimage := a + majority b c d + word + 0x5a827999
  have shifted : a + mask + majority b c d + word + 0x5a827999 =
      preimage + mask := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have zero : mask.setWidth 19 = 0 := by decide +kernel
  have low := BitVec.setWidth_add preimage mask (i := 19) (by decide)
  simp only [zero, add_zero] at low
  change ((a + mask + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD index =
    ((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD index
  rw [shifted, rotate_nine_prior _ index valid,
    rotate_nine_prior _ index valid]
  exact prior_bit_of_low19 _ _ index valid low

theorem correction28_preserves_prior_c5 (block : Block)
    (ready : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (index : Nat) (valid : index = 25 ∨ index = 26) :
    (secondPrefix
      (Cryptopals.MD4C5Bit29Correction55.correction block) 3)[1].getLsbD index =
      (secondPrefix block 3)[1].getLsbD index := by
  let corrected := Cryptopals.MD4C5Bit29Correction55.correction block
  have trace := Cryptopals.MD4C5Bit29Correction55.correction_trace block ready
  have hb4 : b4Word corrected = b4Word block := by
    simpa only [b4_trace] using trace.1
  have ha5 : a5Word corrected = a5Word block := by
    simpa only [a5_trace] using trace.2.1
  have hd5 : d5Word corrected = d5Word block := by
    simpa only [d5_trace] using trace.2.2.1
  rw [c5_trace, c5_trace]
  unfold c5Word
  rw [Cryptopals.MD4C5Bit29Correction55.correction_c4_step block ready,
    hb4, ha5, hd5,
    Cryptopals.MD4C5Bit29Correction55.correction_word8 block]
  exact forward_c5_add19_keeps_prior _ _ _ _ block[8] index valid

theorem checked28_preserves_prior_target (block final : Block)
    (index : Nat) (valid : index = 25 ∨ index = 26)
    (met : Cryptopals.MD4C5LowLoop55.target block index)
    (accepted : correct28Checked block = some final) :
    Cryptopals.MD4C5LowLoop55.target final index := by
  unfold correct28Checked at accepted
  split_ifs at accepted with same ready
  · cases accepted
    exact met
  · cases accepted
    unfold Cryptopals.MD4C5LowLoop55.target at met ⊢
    rw [correction28_preserves_prior_c5 block ready index valid,
      (Cryptopals.MD4C5Bit29Correction55.correction_trace block ready).2.2.1]
    exact met

theorem initially_ready_three_c5_targets (block : Block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared block) :
    ∃ after25 after26 final,
      Cryptopals.MD4C5LowLoop55.correct25Checked block = some after25 ∧
      Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26 ∧
      correct28Checked after26 = some final ∧
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 := by
  obtain ⟨after25, after26, first, second, target25, target26⟩ :=
    Cryptopals.MD4C5LowLoop55.initially_ready_low_branches_succeed
      block ready25 ready26
  have prepared25 := checked25_preserves_prepared28
    block after25 ready28 first
  have prepared26 := checked26_preserves_prepared28
    after25 after26 prepared25 second
  obtain ⟨final, third⟩ := correct28_accepts_ready after26 prepared26
  exact ⟨after25, after26, final, first, second, third,
    checked28_preserves_prior_target after26 final 25 (Or.inl rfl)
      target25 third,
    checked28_preserves_prior_target after26 final 26 (Or.inr rfl)
      target26 third,
    correct28_output_meets_target after26 final third⟩

private theorem add19_keeps_mask21 (value : Word)
    (clear19 : value &&& Cryptopals.MD4C5Bit29Correction55.mask19 = 0) :
    (value + Cryptopals.MD4C5Bit29Correction55.mask19) &&&
      Cryptopals.MD4C5Bit32Correction55.mask21 =
      value &&& Cryptopals.MD4C5Bit32Correction55.mask21 := by
  have bit21 :
      (value + Cryptopals.MD4C5Bit29Correction55.mask19).getLsbD 21 =
        value.getLsbD 21 := by
    rw [add_disjoint_eq_xor value
      Cryptopals.MD4C5Bit29Correction55.mask19 clear19]
    have zero : Cryptopals.MD4C5Bit29Correction55.mask19.getLsbD 21 =
        false := by decide +kernel
    simp only [BitVec.getLsbD_xor, zero, Bool.xor_false]
  have mask : Cryptopals.MD4C5Bit32Correction55.mask21 =
      BitVec.twoPow 32 21 := by decide +kernel
  rw [mask, BitVec.and_twoPow, BitVec.and_twoPow, bit21]

theorem correction28_preserves_shields31 (block : Block)
    (ready : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (shields : Cryptopals.MD4C5M14Tail55.selectorShields block) :
    Cryptopals.MD4C5M14Tail55.selectorShields
      (Cryptopals.MD4C5Bit29Correction55.correction block) := by
  let corrected := Cryptopals.MD4C5Bit29Correction55.correction block
  have trace := Cryptopals.MD4C5Bit29Correction55.correction_trace block ready
  have hb4 : b4Word corrected = b4Word block := by
    simpa only [b4_trace] using trace.1
  have ha5 : a5Word corrected = a5Word block := by
    simpa only [a5_trace] using trace.2.1
  dsimp only [Cryptopals.MD4C5M14Tail55.selectorShields] at shields ⊢
  rw [Cryptopals.MD4C5Bit29Correction55.correction_rejoins_prefix14,
    hb4, ha5,
    Cryptopals.MD4C5Bit29Correction55.correction_c4_step block ready,
    add19_keeps_mask21 (c4Word block) ready.1]
  exact shields

theorem checked28_preserves_shields31 (block final : Block)
    (shields : Cryptopals.MD4C5M14Tail55.selectorShields block)
    (accepted : correct28Checked block = some final) :
    Cryptopals.MD4C5M14Tail55.selectorShields final := by
  unfold correct28Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact shields
  · cases accepted
    exact correction28_preserves_shields31 block ready shields

/-- The five c5 equality targets are established in production order. The
    temporary c5 bit-30 carry is consumed by the final Table 3 branch. -/
theorem initially_ready_complete_c5_stage (block : Block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (shields31 : selectorShields block) :
    ∃ after25 after26 after28 final,
      Cryptopals.MD4C5LowLoop55.correct25Checked block = some after25 ∧
      Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26 ∧
      correct28Checked after26 = some after28 ∧
      correct31Checked (runSignedM8Tail after28) = some final ∧
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      bit29Met final ∧ bit31Met final := by
  obtain ⟨after25, after26, first, second, target25, target26,
      prepared26, shields26⟩ :=
    initially_ready_low_stage_preserves_m14_guards block
      ready25 ready26 ready28 shields31
  obtain ⟨after28, third⟩ := correct28_accepts_ready after26 prepared26
  have shields28 := checked28_preserves_shields31
    after26 after28 shields26 third
  have target25After28 := checked28_preserves_prior_target
    after26 after28 25 (Or.inl rfl) target25 third
  have target26After28 := checked28_preserves_prior_target
    after26 after28 26 (Or.inr rfl) target26 third
  have target28After28 := correct28_output_meets_target
    after26 after28 third
  let afterM8 := runSignedM8Tail after28
  obtain ⟨final, fourth, target31⟩ :=
    signed_tail_then_checked31_accepts after28 shields28
  have atM8 (index : Nat) (valid : lowerTargetPosition index)
      (met : Cryptopals.MD4C5LowLoop55.target after28 index) :
      lowerTargetMet afterM8 index :=
    signed_tail_preserves_lower_target after28 index valid met
  have atFinal (index : Nat) (valid : lowerTargetPosition index)
      (met : Cryptopals.MD4C5LowLoop55.target after28 index) :
      Cryptopals.MD4C5LowLoop55.target final index := by
    have earlier := atM8 index valid met
    have prior : priorC5Position index := by
      simp only [lowerTargetPosition, List.mem_cons, List.not_mem_nil,
        or_false] at valid
      rcases valid with rfl | rfl | rfl
      all_goals unfold priorC5Position; decide
    exact checked31_preserves_prior_c5_target afterM8 final index
      prior earlier fourth
  have target29M8 := (signed_tail_meets_both after28).1
  have target29Final := checked31_preserves_prior_c5_target
    afterM8 final 29 (by unfold priorC5Position; decide)
    target29M8 fourth
  exact ⟨after25, after26, after28, final, first, second, third, fourth,
    atFinal 25 (by unfold lowerTargetPosition; decide) target25After28,
    atFinal 26 (by unfold lowerTargetPosition; decide) target26After28,
    atFinal 28 (by unfold lowerTargetPosition; decide) target28After28,
    target29Final, target31⟩

def d5Targets (block : Block) : Prop :=
  Cryptopals.MD4D5HighLoop55.bit18TargetMet block ∧
    ∀ index, Cryptopals.MD4D5HighLoop55.highPosition index →
      Cryptopals.MD4D5HighLoop55.highTargetMet block index

private theorem shift_contains_b (state : Cryptopals.MD4.State)
    (output : Word) :
    (Cryptopals.MD4StateShift55.shiftState state output)[2] = state[1] := by
  rfl

private theorem b4_as_second1 (block : Block) :
    (secondPrefix block 1)[2] = b4Word block := by
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial block 16) 1 0 block)[2] = _
  rw [Cryptopals.MD4StateShift55.round_step_is_shift]
  rw [shift_contains_b]
  exact b4_trace block

private theorem d5_targets_of_same_words (left right : Block)
    (d5 : d5Word right = d5Word left)
    (a5 : a5Word right = a5Word left)
    (b4 : b4Word right = b4Word left)
    (targets : d5Targets left) : d5Targets right := by
  rcases targets with ⟨bit18, high⟩
  constructor
  · unfold Cryptopals.MD4D5HighLoop55.bit18TargetMet at bit18 ⊢
    rw [d5_trace, a5_trace] at bit18 ⊢
    rw [d5, a5]
    exact bit18
  · intro index valid
    have old := high index valid
    unfold Cryptopals.MD4D5HighLoop55.highTargetMet at old ⊢
    rw [d5_trace, b4_as_second1] at old ⊢
    rw [d5, b4]
    exact old

theorem low_correction_preserves_d5_targets (block : Block)
    (bit : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit)
    (targets : d5Targets block) :
    d5Targets (Cryptopals.MD4C5M6Fallback55.correction block bit) := by
  have sameD5 : d5Word
      (Cryptopals.MD4C5M6Fallback55.correction block bit) =
      d5Word block := by
    have state := congrArg (fun s : Cryptopals.MD4.State => s[1])
      (Cryptopals.MD4C5M6Fallback55.correction_preserves_through_d5
        block bit ready)
    simpa only [d5_trace] using state
  exact d5_targets_of_same_words block
    (Cryptopals.MD4C5M6Fallback55.correction block bit)
    sameD5 (low_keeps_a5 block bit ready)
    (low_keeps_b4 block bit ready) targets

theorem checked25_preserves_d5_targets (block after25 : Block)
    (targets : d5Targets block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct25Checked block =
      some after25) :
    d5Targets after25 := by
  unfold Cryptopals.MD4C5LowLoop55.correct25Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact targets
  · cases accepted
    exact low_correction_preserves_d5_targets block (9#5) ready targets

theorem checked26_preserves_d5_targets (block after26 : Block)
    (targets : d5Targets block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct26Checked block =
      some after26) :
    d5Targets after26 := by
  unfold Cryptopals.MD4C5LowLoop55.correct26Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact targets
  · cases accepted
    exact low_correction_preserves_d5_targets block (10#5) ready targets

theorem correction28_preserves_d5_targets (block : Block)
    (ready : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (targets : d5Targets block) :
    d5Targets (Cryptopals.MD4C5Bit29Correction55.correction block) := by
  let corrected := Cryptopals.MD4C5Bit29Correction55.correction block
  have trace := Cryptopals.MD4C5Bit29Correction55.correction_trace block ready
  have hb4 : b4Word corrected = b4Word block := by
    simpa only [b4_trace] using trace.1
  have ha5 : a5Word corrected = a5Word block := by
    simpa only [a5_trace] using trace.2.1
  have hd5 : d5Word corrected = d5Word block := by
    simpa only [d5_trace] using trace.2.2.1
  exact d5_targets_of_same_words block corrected hd5 ha5 hb4 targets

theorem checked28_preserves_d5_targets (block after28 : Block)
    (targets : d5Targets block)
    (accepted : correct28Checked block = some after28) :
    d5Targets after28 := by
  unfold correct28Checked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact targets
  · cases accepted
    exact correction28_preserves_d5_targets block ready targets

theorem initially_ready_complete_c5_preserves_d5 (block : Block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (shields31 : selectorShields block)
    (earlierD5 : d5Targets block) :
    ∃ after25 after26 after28 final,
      Cryptopals.MD4C5LowLoop55.correct25Checked block = some after25 ∧
      Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26 ∧
      correct28Checked after26 = some after28 ∧
      correct31Checked (runSignedM8Tail after28) = some final ∧
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      bit29Met final ∧ bit31Met final ∧ d5Targets final := by
  obtain ⟨after25, after26, after28, final, first, second, third,
      fourth, target25, target26, target28, target29, target31⟩ :=
    initially_ready_complete_c5_stage block
      ready25 ready26 ready28 shields31
  have d5After25 := checked25_preserves_d5_targets
    block after25 earlierD5 first
  have d5After26 := checked26_preserves_d5_targets
    after25 after26 d5After25 second
  have d5After28 := checked28_preserves_d5_targets
    after26 after28 d5After26 third
  have d5AfterM8 : d5Targets (runSignedM8Tail after28) :=
    ⟨signed_tail_preserves_d5_bit18_target after28 d5After28.1,
      fun index valid => signed_tail_preserves_d5_high_target
        after28 index (d5After28.2 index valid)⟩
  have d5Final : d5Targets final :=
    ⟨checked31_preserves_d5_bit18_target _ final d5AfterM8.1 fourth,
      fun index valid => checked31_preserves_d5_high_target _ final
        index (d5AfterM8.2 index valid) fourth⟩
  exact ⟨after25, after26, after28, final, first, second, third,
    fourth, target25, target26, target28, target29, target31, d5Final⟩

/-- The complete d5 loop feeds the checked c5 stage when its source-visible
    low-bit and m14 guards hold on the post-d5 block. -/
theorem complete_d5_then_c5 (block : Block)
    (d5Guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 block) (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 block) (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 block))
    (shields31 : selectorShields
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 block)) :
    ∃ final,
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      bit29Met final ∧ bit31Met final ∧ d5Targets final := by
  let afterD5 := Cryptopals.MD4D5HighLoop55.runCompleteD5 block
  have d5Ready : d5Targets afterD5 :=
    Cryptopals.MD4D5HighLoop55.complete_d5_loop_meets_targets
      block d5Guards
  obtain ⟨_, _, _, final, _, _, _, _, target25, target26,
      target28, target29, target31, d5Final⟩ :=
    initially_ready_complete_c5_preserves_d5 afterD5
      ready25 ready26 ready28 shields31 d5Ready
  exact ⟨final, target25, target26, target28, target29,
    target31, d5Final⟩

/-- The low c5 guard observes the actual d2, c2 and b2 outputs of the
    first round. This form lets earlier repair proofs transport the guard. -/
theorem low_guard_iff_first_round_outputs (block : Block) (bit : BitVec 5) :
    Cryptopals.MD4C5LowLoop55.guards block bit ↔
      (firstRoundPrefix Cryptopals.MD4.initial block 6)[1] &&& stateMask bit = 0 ∧
      (firstRoundPrefix Cryptopals.MD4.initial block 7)[1] &&& stateMask bit = 0 ∧
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] &&& stateMask bit = 0 := by
  simp [Cryptopals.MD4C5LowLoop55.guards,
    Cryptopals.MD4C5M6Fallback55.prepared, firstRoundPrefix,
    Cryptopals.MD4.roundStep, forwardFirst, choose,
    Cryptopals.MD4.shift, Cryptopals.MD4.wordIndex]

private theorem low_guard_of_replayed_outputs (before after : Block)
    (bit : BitVec 5)
    (d2 : (firstRoundPrefix Cryptopals.MD4.initial after 6)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial before 6)[1])
    (c2 : (firstRoundPrefix Cryptopals.MD4.initial after 7)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial before 7)[1])
    (b2 : (firstRoundPrefix Cryptopals.MD4.initial after 8)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial before 8)[1])
    (ready : Cryptopals.MD4C5LowLoop55.guards before bit) :
    Cryptopals.MD4C5LowLoop55.guards after bit := by
  apply (low_guard_iff_first_round_outputs after bit).2
  simpa only [d2, c2, b2] using
    (low_guard_iff_first_round_outputs before bit).1 ready

/-- Each m4 edit replays d2, c2 and b2, even though the a2 output changes. -/
theorem d5_high_repair_preserves_low_guard (block : Block)
    (index : Nat) (bit : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit) :
    Cryptopals.MD4C5LowLoop55.guards
      (Cryptopals.MD4D5HighLoop55.repairHighStep block index) bit := by
  apply low_guard_of_replayed_outputs block _ bit _ _ _ ready
  · simpa only [Cryptopals.MD4D5HighLoop55.repairHighStep] using
      Cryptopals.MD4GeneralRepair55.modify_and_repair_restores_next_four
        Cryptopals.MD4.initial block ⟨4, by decide⟩
        (Cryptopals.MD4D5HighLoop55.signedM4 block index)
        ⟨5, by decide⟩ (by decide)
  · simpa only [Cryptopals.MD4D5HighLoop55.repairHighStep] using
      Cryptopals.MD4GeneralRepair55.modify_and_repair_restores_next_four
        Cryptopals.MD4.initial block ⟨4, by decide⟩
        (Cryptopals.MD4D5HighLoop55.signedM4 block index)
        ⟨6, by decide⟩ (by decide)
  · simpa only [Cryptopals.MD4D5HighLoop55.repairHighStep] using
      Cryptopals.MD4GeneralRepair55.modify_and_repair_restores_next_four
        Cryptopals.MD4.initial block ⟨4, by decide⟩
        (Cryptopals.MD4D5HighLoop55.signedM4 block index)
        ⟨7, by decide⟩ (by decide)

/-- Naito's signed m1 branch changes d1; its checked replay still restores
    all three later outputs needed for both low c5 branches. -/
theorem d5_bit18_repair_preserves_low_guard (block : Block)
    (bit : BitVec 5)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit) :
    Cryptopals.MD4C5LowLoop55.guards
      (Cryptopals.MD4D5M1Correction55.correction block) bit := by
  apply low_guard_of_replayed_outputs block _ bit _ _ _ ready
  · exact Cryptopals.MD4D5M1Correction55.correction_replays_other_first_round_outputs
      block guards ⟨5, by decide⟩ (by decide)
  · exact Cryptopals.MD4D5M1Correction55.correction_replays_other_first_round_outputs
      block guards ⟨6, by decide⟩ (by decide)
  · exact Cryptopals.MD4D5M1Correction55.correction_replays_other_first_round_outputs
      block guards ⟨7, by decide⟩ (by decide)

private theorem d5_bit18_checked_preserves_low_guard (block : Block)
    (bit : BitVec 5)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit) :
    Cryptopals.MD4C5LowLoop55.guards
      (Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded block) bit := by
  unfold Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded
  split_ifs
  · exact ready
  · exact d5_bit18_repair_preserves_low_guard block bit guards ready

private theorem d5_high_checked_preserves_low_guard (block : Block)
    (index : Nat) (bit : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit) :
    Cryptopals.MD4C5LowLoop55.guards
      (Cryptopals.MD4D5HighLoop55.repairHighIfNeeded block index) bit := by
  unfold Cryptopals.MD4D5HighLoop55.repairHighIfNeeded
  split_ifs
  · exact ready
  · exact d5_high_repair_preserves_low_guard block index bit ready

private theorem d5_high_loop_preserves_low_guard (block : Block)
    (bit : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit) :
    Cryptopals.MD4C5LowLoop55.guards
      (Cryptopals.MD4D5HighLoop55.runHighD5 block) bit := by
  simp only [Cryptopals.MD4D5HighLoop55.runHighD5,
    List.foldl_cons, List.foldl_nil]
  exact d5_high_checked_preserves_low_guard _ 31 bit
    (d5_high_checked_preserves_low_guard _ 28 bit
      (d5_high_checked_preserves_low_guard _ 26 bit
        (d5_high_checked_preserves_low_guard block 25 bit ready)))

/-- The entire production d5 correction preserves each prepared low c5 guard.
    Thus the bit-25 and bit-26 premises need only be checked before d5. -/
theorem complete_d5_preserves_low_guard (block : Block)
    (bit : BitVec 5)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit) :
    Cryptopals.MD4C5LowLoop55.guards
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 block) bit := by
  unfold Cryptopals.MD4D5HighLoop55.runCompleteD5
  exact d5_high_loop_preserves_low_guard _ bit
    (d5_bit18_checked_preserves_low_guard block bit guards ready)

/-- Source-order composition can use the low guards from the prepared first
    round. The d5 stage transports them without another probability premise. -/
theorem complete_d5_then_c5_from_initial_low_guards (block : Block)
    (d5Guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 block))
    (shields31 : selectorShields
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 block)) :
    ∃ final,
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      bit29Met final ∧ bit31Met final ∧ d5Targets final := by
  exact complete_d5_then_c5 block d5Guards
    (complete_d5_preserves_low_guard block (9#5) d5Guards ready25)
    (complete_d5_preserves_low_guard block (10#5) d5Guards ready26)
    ready28 shields31

/-- Each signed m0 edit rejoins the first round at a2, before the three
    outputs observed by the c5 low-bit guards. -/
theorem a5_repair_preserves_low_guard (block : Block)
    (index : Nat) (bit : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bit) :
    Cryptopals.MD4C5LowLoop55.guards
      (Cryptopals.MD4A5Selector55.repairA5Step block index) bit := by
  apply low_guard_of_replayed_outputs block _ bit _ _ _ ready
  · simpa only [Cryptopals.MD4A5Selector55.repairA5Step] using
      congrArg (fun state : Cryptopals.MD4.State => state[1])
        (Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
          Cryptopals.MD4.initial block
          (Cryptopals.MD4A5Selector55.signedA5M0 block index)
          6 (by decide))
  · simpa only [Cryptopals.MD4A5Selector55.repairA5Step] using
      congrArg (fun state : Cryptopals.MD4.State => state[1])
        (Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
          Cryptopals.MD4.initial block
          (Cryptopals.MD4A5Selector55.signedA5M0 block index)
          7 (by decide))
  · simpa only [Cryptopals.MD4A5Selector55.repairA5Step] using
      congrArg (fun state : Cryptopals.MD4.State => state[1])
        (Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
          Cryptopals.MD4.initial block
          (Cryptopals.MD4A5Selector55.signedA5M0 block index)
          8 (by decide))

/-- The source's seven optional a5 edits, including all skipped branches,
    transport both low c5 guards without a probabilistic assumption. -/
theorem a5_edits_preserve_low_guard (edits : List (Nat × Bool)) :
    ∀ (block : Block) (bit : BitVec 5),
      Cryptopals.MD4C5LowLoop55.guards block bit →
      Cryptopals.MD4C5LowLoop55.guards
        (Cryptopals.MD4A5Selector55.applyA5Edits block edits) bit := by
  induction edits with
  | nil =>
      intro block bit ready
      simpa [Cryptopals.MD4A5Selector55.applyA5Edits] using ready
  | cons edit rest ih =>
      intro block bit ready
      have next : Cryptopals.MD4C5LowLoop55.guards
          (Cryptopals.MD4A5Selector55.applyA5Edit block edit) bit := by
        unfold Cryptopals.MD4A5Selector55.applyA5Edit
        split_ifs
        · exact a5_repair_preserves_low_guard block edit.1 bit ready
        · exact ready
      change Cryptopals.MD4C5LowLoop55.guards
        (Cryptopals.MD4A5Selector55.applyA5Edits
          (Cryptopals.MD4A5Selector55.applyA5Edit block edit) rest) bit
      exact ih _ bit next

/-- The a5 and d5 source loops jointly preserve the prepared c5 low guards.
    Only the later m14 selectors are premises on the post-d5 block. -/
theorem complete_a5_d5_then_c5_from_initial_low_guards (block : Block)
    (edits : List (Nat × Bool))
    (valid : ∀ edit ∈ edits, Cryptopals.MD4A5Selector55.allowedA5Bit edit.1)
    (prepared : Cryptopals.MD4A5Selector55.preparedForD5 block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared
      (Cryptopals.MD4D5HighLoop55.runCompleteD5
        (Cryptopals.MD4A5Selector55.applyA5Edits block edits)))
    (shields31 : selectorShields
      (Cryptopals.MD4D5HighLoop55.runCompleteD5
        (Cryptopals.MD4A5Selector55.applyA5Edits block edits))) :
    ∃ final,
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      bit29Met final ∧ bit31Met final ∧ d5Targets final := by
  let afterA5 := Cryptopals.MD4A5Selector55.applyA5Edits block edits
  have d5Guards : Cryptopals.MD4D5M1Correction55.selectorGuards afterA5 :=
    (Cryptopals.MD4A5Selector55.apply_a5_edits_preserves_prepared
      edits block valid prepared).1
  exact complete_d5_then_c5_from_initial_low_guards afterA5 d5Guards
    (a5_edits_preserve_low_guard edits block (9#5) ready25)
    (a5_edits_preserve_low_guard edits block (10#5) ready26)
    ready28 shields31

end Cryptopals.MD4C5LowTo28
