import MD4NaitoPrefix55
import MD4PrefixRepair55

set_option autoImplicit false

namespace Cryptopals.MD4A5Selector55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4D5M1Correction55
open Cryptopals.MD4PrefixRepair55

abbrev Word := BitVec 32

def allowedA5Bit (index : Nat) : Prop :=
  index ∈ [18, 19, 21, 25, 26, 28, 31]

private theorem high_delta_low_eleven (index : Nat)
    (allowed : allowedA5Bit index) :
    (BitVec.setWidth 11 ((1 : Word) <<< (index - 3))) = 0 := by
  simp only [allowedA5Bit, List.mem_cons, List.not_mem_nil,
    or_false] at allowed
  rcases allowed with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals decide +kernel

private theorem bit10_of_same_low_eleven (left right : Word)
    (same : left.setWidth 11 = right.setWidth 11) :
    left.getLsbD 10 = right.getLsbD 10 := by
  have bit := congrArg (fun word : BitVec 11 => word.getLsbD 10) same
  simpa using bit

private theorem bit10_add_high (value delta : Word)
    (zero : delta.setWidth 11 = 0) :
    (value + delta).getLsbD 10 = value.getLsbD 10 := by
  have low := BitVec.setWidth_add value delta (i := 11) (by decide)
  simp only [zero, add_zero] at low
  exact bit10_of_same_low_eleven _ _ low

private theorem bit10_sub_high (value delta : Word)
    (zero : delta.setWidth 11 = 0) :
    (value - delta).getLsbD 10 = value.getLsbD 10 := by
  have negZero : (-delta).setWidth 11 = 0 := by
    rw [BitVec.setWidth_neg_of_le (by decide), zero]
    simp
  simpa [sub_eq_add_neg] using bit10_add_high value (-delta) negZero

private theorem rotate_three_bit_thirteen (value : Word) :
    (value.rotateLeft 3).getLsbD 13 = value.getLsbD 10 := by
  simp

private theorem masked_eq_of_bit_thirteen (left right : Word)
    (same : left.getLsbD 13 = right.getLsbD 13) :
    left &&& mask = right &&& mask := by
  change left &&& (BitVec.twoPow 32 13) =
    right &&& (BitVec.twoPow 32 13)
  rw [BitVec.and_twoPow, BitVec.and_twoPow, same]

private theorem forward_first_add_high (a b c d word delta : Word)
    (zero : delta.setWidth 11 = 0) :
    (forwardFirst a b c d (word + delta) 3).getLsbD 13 =
      (forwardFirst a b c d word 3).getLsbD 13 := by
  simp only [forwardFirst, rotate_three_bit_thirteen]
  simpa only [add_assoc] using
    bit10_add_high (a + choose b c d + word) delta zero

private theorem forward_first_sub_high (a b c d word delta : Word)
    (zero : delta.setWidth 11 = 0) :
    (forwardFirst a b c d (word - delta) 3).getLsbD 13 =
      (forwardFirst a b c d word 3).getLsbD 13 := by
  simp only [forwardFirst, rotate_three_bit_thirteen]
  simpa only [sub_eq_add_neg, add_assoc] using
    bit10_sub_high (a + choose b c d + word) delta zero

def signedA5M0 (block : Vector Word 16) (index : Nat) : Word :=
  let a1 := (firstRoundPrefix Cryptopals.MD4.initial block 1)[1]
  let delta := (1 : Word) <<< (index - 3)
  if a1.getLsbD index then block[0] - delta else block[0] + delta

def repairA5Step (block : Vector Word 16) (index : Nat) :
    Vector Word 16 :=
  repairModifiedM0 Cryptopals.MD4.initial block (signedA5M0 block index)

private theorem first_output_after_m0 (block : Vector Word 16)
    (newM0 : Word) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (rewriteWord block ⟨0, by decide⟩ ⟨0, by decide⟩ newM0) 1)[1] =
      forwardFirst Cryptopals.MD4.initial[0]
        Cryptopals.MD4.initial[1] Cryptopals.MD4.initial[2]
        Cryptopals.MD4.initial[3] newM0 3 := by
  change (Cryptopals.MD4.roundStep Cryptopals.MD4.initial 0 0
    (rewriteWord block ⟨0, by decide⟩ ⟨0, by decide⟩ newM0))[1] = _
  rw [first_round_step_output, input_word_after_rewrite]
  rfl

private theorem first_output_original (block : Vector Word 16) :
    (firstRoundPrefix Cryptopals.MD4.initial block 1)[1] =
      forwardFirst Cryptopals.MD4.initial[0]
        Cryptopals.MD4.initial[1] Cryptopals.MD4.initial[2]
        Cryptopals.MD4.initial[3] block[0] 3 := by
  change (Cryptopals.MD4.roundStep Cryptopals.MD4.initial 0 0 block)[1] = _
  rw [first_round_step_output, first_round_read block 0 (by decide)]
  rfl

theorem signed_a5_m0_preserves_a1_bit_thirteen (block : Vector Word 16)
    (index : Nat) (allowed : allowedA5Bit index) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (rewriteWord block ⟨0, by decide⟩ ⟨0, by decide⟩
        (signedA5M0 block index)) 1)[1].getLsbD 13 =
      (firstRoundPrefix Cryptopals.MD4.initial block 1)[1].getLsbD 13 := by
  rw [first_output_after_m0, first_output_original]
  have low := high_delta_low_eleven index allowed
  dsimp only [signedA5M0]
  split_ifs
  · exact forward_first_sub_high _ _ _ _ block[0] _ low
  · exact forward_first_add_high _ _ _ _ block[0] _ low

/-- The production a5 repair changes m0, then solves m1 through m4 to
    reproduce the old d1, c1, b1 and a2 outputs. The selector shields
    therefore survive whenever the new a1 keeps its bit-13 value. -/
theorem repair_m0_preserves_selector_guards (block : Vector Word 16)
    (newM0 : Word) (guards : selectorGuards block)
    (a1Bit : (firstRoundPrefix Cryptopals.MD4.initial
      (rewriteWord block ⟨0, by decide⟩ ⟨0, by decide⟩ newM0) 1)[1] &&& mask =
      (firstRoundPrefix Cryptopals.MD4.initial block 1)[1] &&& mask) :
    selectorGuards (repairModifiedM0 Cryptopals.MD4.initial block newM0) := by
  rcases guards with ⟨ha1, hc1, hb1⟩
  unfold selectorGuards
  have hp1 := repair_m0_retains_new_first_step
    Cryptopals.MD4.initial block newM0
  have hp3 := repair_m0_restores_next_four_outputs
    Cryptopals.MD4.initial block newM0 ⟨2, by decide⟩ (by decide)
  have hp4 := repair_m0_restores_next_four_outputs
    Cryptopals.MD4.initial block newM0 ⟨3, by decide⟩ (by decide)
  rw [hp1, hp3, hp4]
  exact ⟨a1Bit.trans ha1, hc1, hb1⟩

theorem signed_a5_m0_preserves_a1_mask (block : Vector Word 16)
    (index : Nat) (allowed : allowedA5Bit index) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (rewriteWord block ⟨0, by decide⟩ ⟨0, by decide⟩
        (signedA5M0 block index)) 1)[1] &&& mask =
      (firstRoundPrefix Cryptopals.MD4.initial block 1)[1] &&& mask :=
  masked_eq_of_bit_thirteen _ _
    (signed_a5_m0_preserves_a1_bit_thirteen block index allowed)

/-- The whole source-shaped m0–m4 repair preserves the d5 correction's
    three selector shields for all seven a5 target positions. -/
theorem repair_a5_step_preserves_guards (block : Vector Word 16)
    (index : Nat) (allowed : allowedA5Bit index)
    (guards : selectorGuards block) :
    selectorGuards (repairA5Step block index) := by
  exact repair_m0_preserves_selector_guards block _ guards
    (signed_a5_m0_preserves_a1_mask block index allowed)

theorem repair_a5_step_preserves_d1_zero (block : Vector Word 16)
    (index : Nat)
    (zero : (firstRoundPrefix Cryptopals.MD4.initial block 2)[1] &&& mask = 0) :
    (firstRoundPrefix Cryptopals.MD4.initial (repairA5Step block index) 2)[1]
      &&& mask = 0 := by
  unfold repairA5Step
  rw [repair_m0_restores_next_four_outputs
    Cryptopals.MD4.initial block (signedA5M0 block index)
    ⟨1, by decide⟩ (by decide)]
  exact zero

def preparedForD5 (block : Vector Word 16) : Prop :=
  selectorGuards block ∧
  (firstRoundPrefix Cryptopals.MD4.initial block 2)[1] &&& mask = 0

def applyA5Edit (block : Vector Word 16) (edit : Nat × Bool) :
    Vector Word 16 :=
  if edit.2 then repairA5Step block edit.1 else block

def applyA5Edits (block : Vector Word 16) (edits : List (Nat × Bool)) :
    Vector Word 16 :=
  edits.foldl applyA5Edit block

theorem apply_a5_edit_preserves_prepared (block : Vector Word 16)
    (edit : Nat × Bool) (allowed : allowedA5Bit edit.1)
    (prepared : preparedForD5 block) :
    preparedForD5 (applyA5Edit block edit) := by
  cases change : edit.2
  · simpa [applyA5Edit, change] using prepared
  · rcases prepared with ⟨guards, zero⟩
    have preserved : preparedForD5 (repairA5Step block edit.1) :=
      ⟨repair_a5_step_preserves_guards block edit.1 allowed guards,
        repair_a5_step_preserves_d1_zero block edit.1 zero⟩
    simpa only [applyA5Edit, change, ↓reduceIte] using preserved

/-- Every subset of the source's seven a5 repairs, in any order, preserves
    the selector guards needed by the subsequent signed d5 branch. -/
theorem apply_a5_edits_preserves_prepared (edits : List (Nat × Bool)) :
    ∀ block : Vector Word 16,
      (∀ edit ∈ edits, allowedA5Bit edit.1) →
      preparedForD5 block →
      preparedForD5 (applyA5Edits block edits) := by
  induction edits with
  | nil =>
      intro block _ prepared
      simpa [applyA5Edits] using prepared
  | cons edit rest ih =>
      intro block valid prepared
      have head : allowedA5Bit edit.1 := valid edit (by simp)
      have tail : ∀ next ∈ rest, allowedA5Bit next.1 := by
        intro next member
        exact valid next (by simp [member])
      change preparedForD5 (applyA5Edits (applyA5Edit block edit) rest)
      exact ih _ tail (apply_a5_edit_preserves_prepared block edit head prepared)

theorem prepared_prefix_survives_a5_edits (block : Vector Word 16)
    (edits : List (Nat × Bool))
    (valid : ∀ edit ∈ edits, allowedA5Bit edit.1) :
    preparedForD5 (applyA5Edits
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) edits) := by
  apply apply_a5_edits_preserves_prepared edits _ valid
  exact ⟨Cryptopals.MD4NaitoPrefix55.prepared_prefix_guards block,
    Cryptopals.MD4NaitoPrefix55.prepared_prefix_d1_zero block⟩

theorem d5_correction_rejoins_after_a5_edits (block : Vector Word 16)
    (edits : List (Nat × Bool))
    (valid : ∀ edit ∈ edits, allowedA5Bit edit.1) :
    let prepared := applyA5Edits
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) edits
    firstRoundPrefix Cryptopals.MD4.initial (correction prepared) 16 =
      firstRoundPrefix Cryptopals.MD4.initial prepared 16 := by
  exact correction_rejoins_first_round_of_guards _
    (prepared_prefix_survives_a5_edits block edits valid).1

theorem d5_correction_meets_target_after_a5_edits (block : Vector Word 16)
    (edits : List (Nat × Bool))
    (valid : ∀ edit ∈ edits, allowedA5Bit edit.1)
    (bad :
      let prepared := applyA5Edits
        (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) edits
      (Cryptopals.MD4SecondRound55.secondPrefix prepared 2)[1].getLsbD 18 ≠
        (Cryptopals.MD4SecondRound55.secondPrefix prepared 1)[1].getLsbD 18) :
    let prepared := applyA5Edits
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) edits
    (Cryptopals.MD4SecondRound55.secondPrefix (correction prepared) 2)[1].getLsbD 18 =
      (Cryptopals.MD4SecondRound55.secondPrefix (correction prepared) 1)[1].getLsbD 18 := by
  exact correction_meets_d5_bit18_of_guards _
    (prepared_prefix_survives_a5_edits block edits valid).1 bad

end Cryptopals.MD4A5Selector55
