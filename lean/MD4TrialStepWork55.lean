import MD4FirstRoundWork55
import MD4PathWork55
import MD4NaitoSearch55

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.MD4TrialStepWork55

open MD4StepWork55 MD4ModificationCore
abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def bitEdit (state : MD4.State) (word : Word) (bit : BitVec 5) : Report Word :=
  let output := forwardFirst state[0] state[1] state[2] state[3] word 19
  let delta : Word := (1 : Word) <<< bit.toNat
  ⟨if output.getLsbD (bit + 19).toNat then word - delta else word + delta, 1, 0⟩

theorem bit_edit_result (state : MD4.State) (word : Word) (bit : BitVec 5) :
    (bitEdit state word bit).value = MD4NaitoThird55.incrementalStep state word bit := rfl

theorem bit_edit_forward (state : MD4.State) (word : Word) (bit : BitVec 5) :
    (bitEdit state word bit).forward = 1 := rfl

theorem bit_edit_inverse (state : MD4.State) (word : Word) (bit : BitVec 5) :
    (bitEdit state word bit).inverse = 0 := rfl

def edits (state : MD4.State) : List (BitVec 5) → Word → Report Word
  | [], word => pure word
  | bit :: rest, word => bind (bitEdit state word bit) (fun next => edits state rest next)

theorem edits_result (state : MD4.State) (bits : List (BitVec 5)) (word : Word) :
    (edits state bits word).value = MD4NaitoThird55.incrementalWord state bits word := by
  induction bits generalizing word with
  | nil => rfl
  | cons bit rest ih =>
      simp only [edits, bind_value, ih, bit_edit_result, MD4NaitoThird55.incrementalWord]

theorem edits_forward (state : MD4.State) (bits : List (BitVec 5)) (word : Word) :
    (edits state bits word).forward = bits.length := by
  induction bits generalizing word with
  | nil => rfl
  | cons bit rest ih =>
      simp only [edits, bind_forward, bit_edit_forward, ih, List.length_cons, Nat.add_comm]

theorem edits_inverse (state : MD4.State) (bits : List (BitVec 5)) (word : Word) :
    (edits state bits word).inverse = 0 := by
  induction bits generalizing word with
  | nil => rfl
  | cons bit rest ih => simp only [edits, bind_inverse, bit_edit_inverse, ih, Nat.zero_add]

def candidate (block : Block) (bits : List (BitVec 5)) : Report Block :=
  let before := MD4FirstRoundWork55.firstPrefix MD4.initial block 11
  let changedWord := edits before.value bits block[11]
  let changed := rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩ changedWord.value
  let target := MD4FirstRoundWork55.firstPrefix MD4.initial block 16
  let repaired := MD4FirstRoundWork55.force MD4.initial changed ⟨15, by decide⟩ target.value[1]
  ⟨repaired.value, before.forward + changedWord.forward + target.forward + repaired.forward,
    before.inverse + changedWord.inverse + target.inverse + repaired.inverse⟩

theorem candidate_result (block : Block) (bits : List (BitVec 5)) :
    (candidate block bits).value = MD4NaitoThird55.naitoIncrementalCandidate block bits := by
  simp only [candidate, MD4FirstRoundWork55.force_result, MD4FirstRoundWork55.prefix_result,
    edits_result, MD4NaitoThird55.naitoIncrementalCandidate]

theorem candidate_forward (block : Block) (bits : List (BitVec 5)) :
    (candidate block bits).forward = 42 + bits.length := by
  simp only [candidate, MD4FirstRoundWork55.prefix_forward, edits_forward, MD4FirstRoundWork55.force_forward]
  omega

theorem candidate_inverse (block : Block) (bits : List (BitVec 5)) :
    (candidate block bits).inverse = 1 := by
  simp only [candidate, MD4FirstRoundWork55.prefix_inverse, edits_inverse,
    MD4FirstRoundWork55.force_inverse, Nat.zero_add]

theorem candidate_unit_price (block : Block) (bits : List (BitVec 5)) :
    price 1 1 (candidate block bits) = 43 + bits.length := by
  simp only [price, candidate_forward, candidate_inverse, Nat.one_mul]
  omega

def trial (block : Block) (index : Nat) : Report Block :=
  candidate block (MD4NaitoSearch55.selectedInputBits index)

theorem trial_result (block : Block) (index : Nat) :
    (trial block index).value = MD4NaitoSearch55.trial block index := candidate_result _ _

theorem trial_unit_price (block : Block) (index : Nat) :
    price 1 1 (trial block index) = 43 + (MD4NaitoSearch55.selectedInputBits index).length :=
  candidate_unit_price _ _

def tailBit (block : Block) (index : Nat) : Report Bool :=
  MD4BooleanWork55.test (MD4PathWork55.word block index) (fun value => value.getLsbD 31)

theorem tail_bit_result (block : Block) (index : Nat) :
    (tailBit block index).value = (MD4Path55.stepWord block index).getLsbD 31 := by
  simp only [tailBit, MD4BooleanWork55.test_result, MD4PathWork55.word_result]

def tail (block : Block) : Report Bool :=
  MD4VerifierControlWork55.conjoin (tailBit block 35) (fun _ => tailBit block 36)

theorem tail_result (block : Block) : (tail block).value = MD4NaitoSearch55.tailAccepted block := by
  simp only [tail, MD4VerifierControlWork55.conjoin_result, tail_bit_result, MD4NaitoSearch55.tailAccepted]

theorem tail_forward (block : Block) : (tail block).forward ≤ 73 :=
  MD4VerifierControlWork55.conjoin_forward _ _ 36 37
    (MD4PathWork55.word_forward block 35) (MD4PathWork55.word_forward block 36)

theorem tail_inverse (block : Block) : (tail block).inverse ≤ 0 :=
  MD4VerifierControlWork55.conjoin_inverse _ _ 0 0
    (MD4PathWork55.word_inverse block 35) (MD4PathWork55.word_inverse block 36)

theorem tail_unit_price (block : Block) : price 1 1 (tail block) ≤ 73 := by
  have bound := Nat.add_le_add (tail_forward block) (tail_inverse block)
  simpa only [price, Nat.one_mul, Nat.add_zero] using bound

end Cryptopals.MD4TrialStepWork55
