import MD4C5M8Loop55
import MD4C5Bit32Correction55

set_option autoImplicit false

namespace Cryptopals.MD4C5M14Tail55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4GeneralRepair55
open Cryptopals.MD4SecondRound55
open Cryptopals.MD4C5M8Correction55
open Cryptopals.MD4C5M8Loop55

abbrev Word := BitVec 32

private theorem corrected_keeps_prefix14 (block : Vector Word 16)
    (bit : BitVec 5) :
    firstRoundPrefix Cryptopals.MD4.initial (corrected block bit) 14 =
      firstRoundPrefix Cryptopals.MD4.initial block 14 := by
  exact modify_and_repair_preserves_later_first_round
    Cryptopals.MD4.initial block ⟨8, by decide⟩ (signedM8 block bit)
    14 (by decide)

private theorem corrected_keeps_outside_word (block : Vector Word 16)
    (bit : BitVec 5) (word : Fin 16)
    (outside : word.val < 8 ∨ 13 ≤ word.val) :
    (corrected block bit)[word.val] = block[word.val] := by
  rcases outside with earlier | later
  · exact modify_and_repair_keeps_earlier_word
      Cryptopals.MD4.initial block ⟨8, by decide⟩
      (signedM8 block bit) word earlier
  · exact modify_and_repair_keeps_later_words
      Cryptopals.MD4.initial block ⟨8, by decide⟩
      (signedM8 block bit) word later

private theorem correct29_keeps_prefix14 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial
      (correct29IfNeeded block) 14 =
      firstRoundPrefix Cryptopals.MD4.initial block 14 := by
  by_cases met : bit29Met block
  · simp [correct29IfNeeded, met]
  · simpa [correct29IfNeeded, met] using
      corrected_keeps_prefix14 block (20 : BitVec 5)

private theorem correct30_keeps_prefix14 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial
      (correct30IfNeeded block) 14 =
      firstRoundPrefix Cryptopals.MD4.initial block 14 := by
  by_cases set : bit30Set block
  · simp [correct30IfNeeded, set]
  · simpa [correct30IfNeeded, set] using
      corrected_keeps_prefix14 block (21 : BitVec 5)

theorem signed_tail_keeps_prefix14 (block : Vector Word 16) :
    firstRoundPrefix Cryptopals.MD4.initial
      (runSignedM8Tail block) 14 =
      firstRoundPrefix Cryptopals.MD4.initial block 14 := by
  rw [runSignedM8Tail, correct30_keeps_prefix14,
    correct29_keeps_prefix14]

private theorem correct29_keeps_outside_word (block : Vector Word 16)
    (word : Fin 16) (outside : word.val < 8 ∨ 13 ≤ word.val) :
    (correct29IfNeeded block)[word.val] = block[word.val] := by
  by_cases met : bit29Met block
  · simp [correct29IfNeeded, met]
  · simpa [correct29IfNeeded, met] using
      corrected_keeps_outside_word block (20 : BitVec 5) word outside

private theorem correct30_keeps_outside_word (block : Vector Word 16)
    (word : Fin 16) (outside : word.val < 8 ∨ 13 ≤ word.val) :
    (correct30IfNeeded block)[word.val] = block[word.val] := by
  by_cases set : bit30Set block
  · simp [correct30IfNeeded, set]
  · simpa [correct30IfNeeded, set] using
      corrected_keeps_outside_word block (21 : BitVec 5) word outside

theorem signed_tail_keeps_outside_word (block : Vector Word 16)
    (word : Fin 16) (outside : word.val < 8 ∨ 13 ≤ word.val) :
    (runSignedM8Tail block)[word.val] = block[word.val] := by
  rw [runSignedM8Tail,
    correct30_keeps_outside_word _ word outside,
    correct29_keeps_outside_word _ word outside]

theorem signed_tail_keeps_c4 (block : Vector Word 16) :
    Cryptopals.MD4C5Bit32Correction55.c4Word
      (runSignedM8Tail block) =
      Cryptopals.MD4C5Bit32Correction55.c4Word block := by
  unfold Cryptopals.MD4C5Bit32Correction55.c4Word
  rw [signed_tail_keeps_prefix14,
    signed_tail_keeps_outside_word block ⟨14, by decide⟩ (Or.inr (by decide))]

theorem signed_tail_keeps_b4 (block : Vector Word 16) :
    Cryptopals.MD4C5Bit32Correction55.b4Word
      (runSignedM8Tail block) =
      Cryptopals.MD4C5Bit32Correction55.b4Word block := by
  unfold Cryptopals.MD4C5Bit32Correction55.b4Word
  rw [signed_tail_keeps_prefix14, signed_tail_keeps_c4,
    signed_tail_keeps_outside_word block ⟨15, by decide⟩ (Or.inr (by decide))]

theorem signed_tail_keeps_a5 (block : Vector Word 16) :
    Cryptopals.MD4C5Bit32Correction55.a5Word
      (runSignedM8Tail block) =
      Cryptopals.MD4C5Bit32Correction55.a5Word block := by
  unfold Cryptopals.MD4C5Bit32Correction55.a5Word
  rw [signed_tail_keeps_prefix14, signed_tail_keeps_b4,
    signed_tail_keeps_c4,
    signed_tail_keeps_outside_word block ⟨0, by decide⟩ (Or.inl (by decide))]

def selectorShields (block : Vector Word 16) : Prop :=
  let prior := firstRoundPrefix Cryptopals.MD4.initial block 14
  let c4 := Cryptopals.MD4C5Bit32Correction55.c4Word block
  let b4 := Cryptopals.MD4C5Bit32Correction55.b4Word block
  let a5 := Cryptopals.MD4C5Bit32Correction55.a5Word block
  c4 &&& Cryptopals.MD4C5Bit32Correction55.mask21 = 0 ∧
    prior[1] &&& Cryptopals.MD4C5Bit32Correction55.mask21 =
      prior[2] &&& Cryptopals.MD4C5Bit32Correction55.mask21 ∧
    b4 &&& Cryptopals.MD4C5Bit32Correction55.mask21 =
      prior[1] &&& Cryptopals.MD4C5Bit32Correction55.mask21 ∧
    a5 &&& Cryptopals.MD4C5Bit32Correction55.mask21 =
      b4 &&& Cryptopals.MD4C5Bit32Correction55.mask21

theorem signed_tail_preserves_shields (block : Vector Word 16)
    (shields : selectorShields block) :
    selectorShields (runSignedM8Tail block) := by
  dsimp only [selectorShields] at shields ⊢
  rw [signed_tail_keeps_prefix14,
    signed_tail_keeps_c4, signed_tail_keeps_b4,
    signed_tail_keeps_a5]
  exact shields

theorem shields_and_carry_prepare_table3 (block : Vector Word 16)
    (shields : selectorShields block)
    (carry : bit30Set block) :
    Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block := by
  have hc5 :
      (Cryptopals.MD4C5Bit32Correction55.c5Word block).getLsbD 30 =
        true := by
    simpa only [bit30Set,
      Cryptopals.MD4C5Bit32Correction55.c5_trace] using carry
  rcases shields with ⟨c4Zero, d4a4, b4d4, a5b4⟩
  dsimp only [Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock,
    Cryptopals.MD4C5Bit32Correction55.table3Prepared]
  exact ⟨c4Zero, d4a4, b4d4, a5b4, hc5⟩

theorem signed_tail_prepares_table3 (block : Vector Word 16)
    (shields : selectorShields block) :
    Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock
      (runSignedM8Tail block) := by
  exact shields_and_carry_prepare_table3 _
    (signed_tail_preserves_shields block shields)
    (signed_tail_meets_both block).2

def bit31Met (block : Vector Word 16) : Prop :=
  (secondPrefix block 3)[1].getLsbD 31 =
    (secondPrefix block 2)[1].getLsbD 31

instance (block : Vector Word 16) : Decidable (bit31Met block) := by
  unfold bit31Met
  infer_instance

instance (block : Vector Word 16) :
    Decidable (Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block) := by
  unfold Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock
    Cryptopals.MD4C5Bit32Correction55.table3Prepared
  infer_instance

/-- A failed selector check rejects the candidate, as in the production
    route. Correct bits are skipped; eligible mismatches receive Table 3. -/
def correct31Checked (block : Vector Word 16) :
    Option (Vector Word 16) :=
  if bit31Met block then some block
  else if Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block then
    some (Cryptopals.MD4C5Bit32Correction55.table3Correction block)
  else none

/-- Table 3 changes c4 at bit 21, leaving the bit-18 c4 reference used by
    a5 and the complete b4/a5 words unchanged. -/
theorem checked31_preserves_a5_source_bits (block final : Vector Word 16)
    (accepted : correct31Checked block = some final) :
    (Cryptopals.MD4C5Bit32Correction55.c4Word final).getLsbD 18 =
      (Cryptopals.MD4C5Bit32Correction55.c4Word block).getLsbD 18 ∧
    Cryptopals.MD4C5Bit32Correction55.b4Word final =
      Cryptopals.MD4C5Bit32Correction55.b4Word block ∧
    Cryptopals.MD4C5Bit32Correction55.a5Word final =
      Cryptopals.MD4C5Bit32Correction55.a5Word block := by
  unfold correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact ⟨rfl, rfl, rfl⟩
  · cases accepted
    have low := BitVec.setWidth_add
      (Cryptopals.MD4C5Bit32Correction55.c4Word block)
      Cryptopals.MD4C5Bit32Correction55.mask21 (i := 19) (by decide)
    have zero : Cryptopals.MD4C5Bit32Correction55.mask21.setWidth 19 = 0 :=
      by decide +kernel
    simp only [zero, add_zero] at low
    have bit := congrArg (fun word : BitVec 19 => word.getLsbD 18) low
    have c4 :
        (Cryptopals.MD4C5Bit32Correction55.c4Word
          (Cryptopals.MD4C5Bit32Correction55.table3Correction block)).getLsbD 18 =
          (Cryptopals.MD4C5Bit32Correction55.c4Word block).getLsbD 18 := by
      rw [Cryptopals.MD4C5Bit32Correction55.correction_c4 block guards.1]
      simpa using bit
    have trace := Cryptopals.MD4C5Bit32Correction55.correction_trace block guards
    exact ⟨c4,
      by simpa only [Cryptopals.MD4C5Bit32Correction55.b4_trace] using trace.1,
      by simpa only [Cryptopals.MD4C5Bit32Correction55.a5_trace] using trace.2.1⟩

theorem correct31_checked_output_meets_target (block final : Vector Word 16)
    (accepted : correct31Checked block = some final) :
    bit31Met final := by
  by_cases met : bit31Met block
  · simp only [correct31Checked, met, ↓reduceIte] at accepted
    cases accepted
    exact met
  · by_cases guards :
        Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block
    · simp only [correct31Checked, met, guards, ↓reduceIte] at accepted
      cases accepted
      exact Cryptopals.MD4C5Bit32Correction55.correction_meets_c5_bit32
        block guards (by simpa only [bit31Met] using met)
    · simp [correct31Checked, met, guards] at accepted

theorem correct31_checked_accepts_prepared (block : Vector Word 16)
    (guards : Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block) :
    ∃ final, correct31Checked block = some final := by
  by_cases met : bit31Met block
  · exact ⟨block, by simp [correct31Checked, met]⟩
  · exact ⟨Cryptopals.MD4C5Bit32Correction55.table3Correction block,
      by simp [correct31Checked, met, guards]⟩

theorem signed_tail_then_checked31_accepts (block : Vector Word 16)
    (shields : selectorShields block) :
    ∃ final,
      correct31Checked (runSignedM8Tail block) = some final ∧
        bit31Met final := by
  obtain ⟨final, accepted⟩ := correct31_checked_accepts_prepared
    (runSignedM8Tail block) (signed_tail_prepares_table3 block shields)
  exact ⟨final, accepted,
    correct31_checked_output_meets_target _ final accepted⟩

def priorC5Position (index : Nat) : Prop :=
  index ∈ [25, 26, 28, 29]

private theorem prior_bit_of_same_low_twentyone (left right : Word)
    (index : Nat) (valid : priorC5Position index)
    (same : left.setWidth 21 = right.setWidth 21) :
    left.getLsbD (index - 9) = right.getLsbD (index - 9) := by
  have bit := congrArg
    (fun word : BitVec 21 => word.getLsbD (index - 9)) same
  simp only [priorC5Position, List.mem_cons, List.not_mem_nil,
    or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl
  all_goals simpa using bit

private theorem rotate_nine_prior_bit (value : Word) (index : Nat)
    (valid : priorC5Position index) :
    (value.rotateLeft 9).getLsbD index =
      value.getLsbD (index - 9) := by
  simp only [priorC5Position, List.mem_cons, List.not_mem_nil,
    or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl
  all_goals simp

private theorem first_word_high_preserves_prior (a b c d word : Word)
    (index : Nat) (valid : priorC5Position index) :
    (forwardSecond
      (a + Cryptopals.MD4C5Bit32Correction55.mask21) b c d word 9).getLsbD index =
      (forwardSecond a b c d word 9).getLsbD index := by
  let mask := Cryptopals.MD4C5Bit32Correction55.mask21
  let preimage := a + majority b c d + word + 0x5a827999
  have shifted : a + mask + majority b c d + word + 0x5a827999 =
      preimage + mask := by
    simp [preimage, add_assoc, add_comm, add_left_comm]
  have zero : mask.setWidth 21 = 0 := by decide +kernel
  have low := BitVec.setWidth_add preimage mask (i := 21) (by decide)
  simp only [zero, add_zero] at low
  change ((a + mask + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD index =
    ((a + majority b c d + word + 0x5a827999).rotateLeft 9).getLsbD index
  rw [shifted, rotate_nine_prior_bit _ index valid,
    rotate_nine_prior_bit _ index valid]
  exact prior_bit_of_same_low_twentyone _ _ index valid low

theorem table3_preserves_prior_c5_bit (block : Vector Word 16)
    (guards : Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block)
    (index : Nat) (valid : priorC5Position index) :
    (secondPrefix
      (Cryptopals.MD4C5Bit32Correction55.table3Correction block) 3)[1].getLsbD index =
      (secondPrefix block 3)[1].getLsbD index := by
  dsimp only [Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock,
    Cryptopals.MD4C5Bit32Correction55.table3Prepared] at guards
  rcases guards with ⟨c4Zero, d4a4, b4d4, a5b4, _⟩
  rw [Cryptopals.MD4C5Bit32Correction55.c5_trace,
    Cryptopals.MD4C5Bit32Correction55.c5_trace]
  unfold Cryptopals.MD4C5Bit32Correction55.c5Word
  rw [Cryptopals.MD4C5Bit32Correction55.correction_c4 block c4Zero,
    Cryptopals.MD4C5Bit32Correction55.correction_d5 block
      c4Zero d4a4 b4d4 a5b4,
    Cryptopals.MD4C5Bit32Correction55.correction_a5 block
      c4Zero d4a4 b4d4,
    Cryptopals.MD4C5Bit32Correction55.correction_b4 block
      c4Zero d4a4,
    Cryptopals.MD4C5Bit32Correction55.correction_other_word block
      ⟨8, by decide⟩ (by decide)]
  exact first_word_high_preserves_prior _ _ _ _ block[8] index valid

theorem checked31_preserves_prior_c5_target
    (block final : Vector Word 16) (index : Nat)
    (valid : priorC5Position index)
    (met : (secondPrefix block 3)[1].getLsbD index =
      (secondPrefix block 2)[1].getLsbD index)
    (accepted : correct31Checked block = some final) :
    (secondPrefix final 3)[1].getLsbD index =
      (secondPrefix final 2)[1].getLsbD index := by
  by_cases same : bit31Met block
  · simp only [correct31Checked, same, ↓reduceIte] at accepted
    cases accepted
    exact met
  · by_cases guards :
        Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block
    · simp only [correct31Checked, same, guards, ↓reduceIte] at accepted
      cases accepted
      rw [table3_preserves_prior_c5_bit block guards index valid,
        (Cryptopals.MD4C5Bit32Correction55.correction_trace block guards).2.2.1]
      exact met
    · simp [correct31Checked, same, guards] at accepted

private theorem shifted_state_contains_b (state : Cryptopals.MD4.State)
    (output : Word) :
    (Cryptopals.MD4StateShift55.shiftState state output)[2] = state[1] := by
  rfl

private theorem b4_as_a5_state (block : Vector Word 16) :
    (secondPrefix block 1)[2] =
      (firstRoundPrefix Cryptopals.MD4.initial block 16)[1] := by
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix Cryptopals.MD4.initial block 16) 1 0 block)[2] =
      (firstRoundPrefix Cryptopals.MD4.initial block 16)[1]
  rw [Cryptopals.MD4StateShift55.round_step_is_shift]
  exact shifted_state_contains_b _ _

theorem checked31_preserves_d5_bit18_target
    (block final : Vector Word 16)
    (met : Cryptopals.MD4D5HighLoop55.bit18TargetMet block)
    (accepted : correct31Checked block = some final) :
    Cryptopals.MD4D5HighLoop55.bit18TargetMet final := by
  by_cases same : bit31Met block
  · simp only [correct31Checked, same, ↓reduceIte] at accepted
    cases accepted
    exact met
  · by_cases guards :
        Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block
    · simp only [correct31Checked, same, guards, ↓reduceIte] at accepted
      cases accepted
      have trace := Cryptopals.MD4C5Bit32Correction55.correction_trace
        block guards
      unfold Cryptopals.MD4D5HighLoop55.bit18TargetMet at met ⊢
      rw [trace.2.2.1, trace.2.1]
      exact met
    · simp [correct31Checked, same, guards] at accepted

theorem checked31_preserves_d5_high_target
    (block final : Vector Word 16) (index : Nat)
    (met : Cryptopals.MD4D5HighLoop55.highTargetMet block index)
    (accepted : correct31Checked block = some final) :
    Cryptopals.MD4D5HighLoop55.highTargetMet final index := by
  by_cases same : bit31Met block
  · simp only [correct31Checked, same, ↓reduceIte] at accepted
    cases accepted
    exact met
  · by_cases guards :
        Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block
    · simp only [correct31Checked, same, guards, ↓reduceIte] at accepted
      cases accepted
      have trace := Cryptopals.MD4C5Bit32Correction55.correction_trace
        block guards
      unfold Cryptopals.MD4D5HighLoop55.highTargetMet at met ⊢
      rw [trace.2.2.1,
        b4_as_a5_state (Cryptopals.MD4C5Bit32Correction55.table3Correction block),
        trace.1, ← b4_as_a5_state block]
      exact met
    · simp [correct31Checked, same, guards] at accepted

/-- The source-order c5 suffix is complete once the earlier low-bit
    corrections and the four selector shields hold. Bit 30 is needed
    before Table 3, but is not asserted after its carry is consumed. -/
theorem checked_c5_suffix_after_complete_d5 (block : Vector Word 16)
    (d5Guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (shields : selectorShields
      (Cryptopals.MD4D5HighLoop55.runCompleteD5 block))
    (lower : ∀ index, lowerTargetPosition index →
      lowerTargetMet
        (Cryptopals.MD4D5HighLoop55.runCompleteD5 block) index) :
    let afterD5 := Cryptopals.MD4D5HighLoop55.runCompleteD5 block
    let afterM8 := runSignedM8Tail afterD5
    ∃ final, correct31Checked afterM8 = some final ∧
      bit31Met final ∧ bit29Met final ∧
      (∀ index, lowerTargetPosition index → lowerTargetMet final index) ∧
      Cryptopals.MD4D5HighLoop55.bit18TargetMet final ∧
      (∀ index, Cryptopals.MD4D5HighLoop55.highPosition index →
        Cryptopals.MD4D5HighLoop55.highTargetMet final index) := by
  let afterD5 := Cryptopals.MD4D5HighLoop55.runCompleteD5 block
  let afterM8 := runSignedM8Tail afterD5
  obtain ⟨final, accepted, high⟩ :=
    signed_tail_then_checked31_accepts afterD5 shields
  have tail := signed_tail_after_complete_d5 block d5Guards
  refine ⟨final, accepted, high, ?_, ?_, ?_, ?_⟩
  · exact checked31_preserves_prior_c5_target afterM8 final 29
      (by unfold priorC5Position; decide) tail.1 accepted
  · intro index valid
    have before := signed_tail_preserves_lower_target afterD5 index
      valid (lower index valid)
    have priorValid : priorC5Position index := by
      simp only [lowerTargetPosition, List.mem_cons, List.not_mem_nil,
        or_false] at valid
      rcases valid with rfl | rfl | rfl
      all_goals unfold priorC5Position; decide
    exact checked31_preserves_prior_c5_target afterM8 final index priorValid
      before accepted
  · exact checked31_preserves_d5_bit18_target afterM8 final tail.2.2.1
      accepted
  · intro index valid
    exact checked31_preserves_d5_high_target afterM8 final index
      (tail.2.2.2 index valid) accepted

end Cryptopals.MD4C5M14Tail55
