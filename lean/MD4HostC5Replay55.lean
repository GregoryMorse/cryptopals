import MD4C5LowTo28
import MD4C5M14Tail55
import MD4B5FirstRoundBridge55

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Actual post-edit rejection checks in the Python/C# c5 branches.
The checked mathematical stages include the pre-edit selector guards;
the hosts also replay outputs after the edit. These replay checks follow
from the arithmetic theorems, for arbitrary guarded blocks. -/
namespace Cryptopals.MD4HostC5Replay55

open MD4ModificationCore MD4SecondRound55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def first (block : Block) (step : Nat) : Word :=
  (firstRoundPrefix MD4.initial block (step+1))[1]

def second (block : Block) (step : Nat) : Word := (secondPrefix block (step+1))[1]

theorem second_prefix_shift (block : Block) (step : Nat) :
    secondPrefix block (step+1)=MD4StateShift55.shiftState (secondPrefix block step) (secondPrefix block (step+1))[1] :=
  MD4StateShift55.round_step_is_shift (secondPrefix block step) block 1 step

theorem previous_second_from_two (before after : Block)
    (same : secondPrefix after 2=secondPrefix before 2) : second after 0=second before 0 := by
  change (secondPrefix after 1)[1]=(secondPrefix before 1)[1]
  have previous := congrArg (fun state : MD4.State => state[2]) same
  rw [second_prefix_shift after 1,second_prefix_shift before 1] at previous
  have get2 (state : MD4.State) (output : Word) : (MD4StateShift55.shiftState state output)[2]=state[1] := by
    simp [MD4StateShift55.shiftState]
  simpa only [get2] using previous

def lowReplay (before after : Block) (bit : BitVec 5) : Prop :=
  first after 5 ^^^ first before 5=MD4C5M5Correction55.stateMask bit ∧
  first after 6=first before 6 ∧ first after 7=first before 7 ∧
  first after 8=first before 8 ∧ first after 9=first before 9 ∧
  second after 0=second before 0 ∧ second after 1=second before 1

instance (before after : Block) (bit : BitVec 5) : Decidable (lowReplay before after bit) := by
  unfold lowReplay
  infer_instance

theorem low_replay_from_guard (block : Block) (bit : BitVec 5)
    (ready : MD4C5LowLoop55.guards block bit) :
    lowReplay block (MD4C5M6Fallback55.correction block bit) bit := by
  have zeros := (MD4C5LowTo28.low_guard_iff_first_round_outputs block bit).mp ready
  have d2 := MD4C5M6Fallback55.correction_d2_exact_bit block bit zeros.1
  have d2Xor : first (MD4C5M6Fallback55.correction block bit) 5 ^^^ first block 5=
      MD4C5M5Correction55.stateMask bit := by
    change (firstRoundPrefix MD4.initial (MD4C5M6Fallback55.correction block bit) 6)[1] ^^^
      (firstRoundPrefix MD4.initial block 6)[1]=_
    rw [d2,MD4C6Bit32Correction55.add_disjoint_eq_xor _ _ zeros.1]
    rw [BitVec.xor_comm _ (MD4C5M5Correction55.stateMask bit)]
    simp only [BitVec.xor_assoc,BitVec.xor_self,BitVec.xor_zero]
  have replay := MD4C5M6Fallback55.correction_replays_other_first_round_outputs block bit ready
  have through := MD4C5M6Fallback55.correction_preserves_through_d5 block bit ready
  have a5 := previous_second_from_two block (MD4C5M6Fallback55.correction block bit) through
  exact ⟨d2Xor,replay ⟨6,by decide⟩ (by decide),replay ⟨7,by decide⟩ (by decide),
    replay ⟨8,by decide⟩ (by decide),replay ⟨9,by decide⟩ (by decide),a5,
    congrArg (fun state : MD4.State => state[1]) through⟩

def host25 (block : Block) : Option Block :=
  if MD4C5LowLoop55.target block 25 then some block
  else if MD4C5LowLoop55.guards block ((9 : BitVec 5)) then
    let changed := MD4C5M6Fallback55.correction block ((9 : BitVec 5))
    if lowReplay block changed ((9 : BitVec 5)) ∧ MD4C5LowLoop55.target changed 25 then some changed else none
  else none

def host26 (block : Block) : Option Block :=
  if MD4C5LowLoop55.target block 26 then some block
  else if MD4C5LowLoop55.guards block ((10 : BitVec 5)) then
    let changed := MD4C5M6Fallback55.correction block ((10 : BitVec 5))
    if lowReplay block changed ((10 : BitVec 5)) ∧ MD4C5LowLoop55.target changed 26 then some changed else none
  else none

theorem host25_eq_checked (block : Block) : host25 block=MD4C5LowLoop55.correct25Checked block := by
  by_cases met : MD4C5LowLoop55.target block 25
  · simp [host25,MD4C5LowLoop55.correct25Checked,met]
  · by_cases ready : MD4C5LowLoop55.guards block ((9 : BitVec 5))
    · have target := MD4C5M6Fallback55.correction_meets_c5_bit25 block ready met
      have replay := low_replay_from_guard block ((9 : BitVec 5)) ready
      simp only [host25,MD4C5LowLoop55.correct25Checked,met,ready,ite_false,ite_true]
      split
      · rfl
      · rename_i rejected; exact False.elim (rejected ⟨replay,target⟩)
    · simp only [host25,MD4C5LowLoop55.correct25Checked,met,ready,ite_false]

theorem host26_eq_checked (block : Block) : host26 block=MD4C5LowLoop55.correct26Checked block := by
  by_cases met : MD4C5LowLoop55.target block 26
  · simp [host26,MD4C5LowLoop55.correct26Checked,met]
  · by_cases ready : MD4C5LowLoop55.guards block ((10 : BitVec 5))
    · have target := MD4C5M6Fallback55.correction_meets_c5_bit26 block ready met
      have replay := low_replay_from_guard block ((10 : BitVec 5)) ready
      simp only [host26,MD4C5LowLoop55.correct26Checked,met,ready,ite_false,ite_true]
      split
      · rfl
      · rename_i rejected; exact False.elim (rejected ⟨replay,target⟩)
    · simp only [host26,MD4C5LowLoop55.correct26Checked,met,ready,ite_false]

def m8Replay (before after : Block) (bit : BitVec 5) : Prop :=
  first after 8 ^^^ first before 8=((1:Word) <<< (bit+3).toNat) ∧
  first after 9=first before 9 ∧ first after 10=first before 10 ∧
  first after 11=first before 11 ∧ first after 12=first before 12 ∧
  second after 0=second before 0 ∧ second after 1=second before 1

instance (before after : Block) (bit : BitVec 5) : Decidable (m8Replay before after bit) := by
  unfold m8Replay
  infer_instance

theorem m8_replay_unconditional (block : Block) (bit : BitVec 5) :
    m8Replay block (MD4C5M8Correction55.corrected block bit) bit := by
  have a3 := MD4C5M8Correction55.corrected_a3_exact_bit block bit
  have replay := MD4C5M8Correction55.corrected_replays_other_first_round_output block bit
  have through := MD4C5M8Correction55.corrected_preserves_through_d5 block bit
  refine ⟨?_,replay ⟨9,by decide⟩ (by decide),replay ⟨10,by decide⟩ (by decide),
    replay ⟨11,by decide⟩ (by decide),replay ⟨12,by decide⟩ (by decide),?_,?_⟩
  · change (firstRoundPrefix MD4.initial (MD4C5M8Correction55.corrected block bit) 9)[1] ^^^
      (firstRoundPrefix MD4.initial block 9)[1]=_
    rw [a3]
    rw [BitVec.xor_comm _ ((1:Word) <<< (bit+3).toNat)]
    simp only [BitVec.xor_assoc,BitVec.xor_self,BitVec.xor_zero]
  · exact previous_second_from_two block (MD4C5M8Correction55.corrected block bit) through
  · exact congrArg (fun state : MD4.State => state[1]) through

def host29 (block : Block) : Option Block :=
  if MD4C5M8Loop55.bit29Met block then some block else
    let changed := MD4C5M8Correction55.corrected block ((20 : BitVec 5))
    if m8Replay block changed ((20 : BitVec 5)) ∧ MD4C5M8Loop55.bit29Met changed then some changed else none

def host30 (block : Block) : Option Block :=
  if MD4C5M8Loop55.bit30Set block then some block else
    let changed := MD4C5M8Correction55.corrected block ((21 : BitVec 5))
    if m8Replay block changed ((21 : BitVec 5)) ∧ MD4C5M8Loop55.bit30Set changed then some changed else none

theorem host29_eq_model (block : Block) : host29 block=some (MD4C5M8Loop55.correct29IfNeeded block) := by
  by_cases met : MD4C5M8Loop55.bit29Met block
  · simp [host29,MD4C5M8Loop55.correct29IfNeeded,met]
  · have target : MD4C5M8Loop55.bit29Met (MD4C5M8Correction55.corrected block ((20 : BitVec 5))) := by
      simpa only [MD4C5M8Loop55.correct29IfNeeded,met,ite_false] using MD4C5M8Loop55.correct29_meets_target block
    simp only [host29,MD4C5M8Loop55.correct29IfNeeded,met,ite_false]
    exact ite_eq_left ⟨m8_replay_unconditional block ((20 : BitVec 5)),target⟩

theorem host30_eq_model (block : Block) : host30 block=some (MD4C5M8Loop55.correct30IfNeeded block) := by
  by_cases met : MD4C5M8Loop55.bit30Set block
  · simp [host30,MD4C5M8Loop55.correct30IfNeeded,met]
  · have target : MD4C5M8Loop55.bit30Set (MD4C5M8Correction55.corrected block ((21 : BitVec 5))) := by
      simpa only [MD4C5M8Loop55.correct30IfNeeded,met,ite_false] using MD4C5M8Loop55.correct30_sets_bit block
    simp only [host30,MD4C5M8Loop55.correct30IfNeeded,met,ite_false]
    exact ite_eq_left ⟨m8_replay_unconditional block ((21 : BitVec 5)),target⟩

def m14Replay (before after : Block) : Prop :=
  first after 15=first before 15 ∧ second after 0=second before 0 ∧ second after 1=second before 1

instance (before after : Block) : Decidable (m14Replay before after) := by
  unfold m14Replay
  infer_instance

theorem m14_bit28_replay (block : Block) (ready : MD4C5Bit29Correction55.prepared block) :
    m14Replay block (MD4C5Bit29Correction55.correction block) := by
  have trace := MD4C5Bit29Correction55.correction_trace block ready
  exact ⟨trace.1,trace.2.1,trace.2.2.1⟩

theorem m14_bit31_replay (block : Block) (ready : MD4C5Bit32Correction55.table3PreparedBlock block) :
    m14Replay block (MD4C5Bit32Correction55.table3Correction block) := by
  have trace := MD4C5Bit32Correction55.correction_trace block ready
  exact ⟨trace.1,trace.2.1,trace.2.2.1⟩

def host28 (block : Block) : Option Block :=
  if MD4C5LowLoop55.target block 28 then some block
  else if MD4C5Bit29Correction55.prepared block then
    let changed := MD4C5Bit29Correction55.correction block
    if m14Replay block changed ∧ MD4C5LowLoop55.target changed 28 then some changed else none
  else none

def host31 (block : Block) : Option Block :=
  if MD4C5M14Tail55.bit31Met block then some block
  else if MD4C5Bit32Correction55.table3PreparedBlock block then
    let changed := MD4C5Bit32Correction55.table3Correction block
    if m14Replay block changed ∧ MD4C5M14Tail55.bit31Met changed then some changed else none
  else none

theorem host28_eq_checked (block : Block) : host28 block=MD4C5LowTo28.correct28Checked block := by
  by_cases met : MD4C5LowLoop55.target block 28
  · simp [host28,MD4C5LowTo28.correct28Checked,met]
  · by_cases ready : MD4C5Bit29Correction55.prepared block
    · have target := MD4C5Bit29Correction55.correction_meets_c5_bit29 block ready met
      simp only [host28,MD4C5LowTo28.correct28Checked,met,ready,ite_false,ite_true]
      exact ite_eq_left ⟨m14_bit28_replay block ready,target⟩
    · simp [host28,MD4C5LowTo28.correct28Checked,met,ready]

theorem host31_eq_checked (block : Block) : host31 block=MD4C5M14Tail55.correct31Checked block := by
  by_cases met : MD4C5M14Tail55.bit31Met block
  · simp [host31,MD4C5M14Tail55.correct31Checked,met]
  · by_cases ready : MD4C5Bit32Correction55.table3PreparedBlock block
    · have target := MD4C5Bit32Correction55.correction_meets_c5_bit32 block ready met
      simp only [host31,MD4C5M14Tail55.correct31Checked,met,ready,ite_false,ite_true]
      exact ite_eq_left ⟨m14_bit31_replay block ready,target⟩
    · simp [host31,MD4C5M14Tail55.correct31Checked,met,ready]

end Cryptopals.MD4HostC5Replay55
