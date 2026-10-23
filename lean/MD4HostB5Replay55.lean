import MD4HostC5Replay55
import MD4B5Ordered55

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The literal b5 replay checks after the m10/m11 edits. Full first/second
register equality discharges each cached-output comparison; an exact bit
flip discharges the host's explicit nonzero-XOR mask check. -/
namespace Cryptopals.MD4HostB5Replay55

open MD4ModificationCore MD4SecondRound55 MD4HostC5Replay55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def tailReplay (before after : Block) : Prop :=
  firstRoundPrefix MD4.initial after 16=firstRoundPrefix MD4.initial before 16 ∧
    secondPrefix after 3=secondPrefix before 3

instance (before after : Block) : Decidable (tailReplay before after) := by
  unfold tailReplay
  infer_instance

theorem tail_replay_from_rejoined_states (before after : Block)
    (firstState : firstRoundPrefix MD4.initial after 16=firstRoundPrefix MD4.initial before 16)
    (secondState : secondPrefix after 3=secondPrefix before 3) : tailReplay before after :=
  ⟨firstState,secondState⟩

theorem bit_flip_mask_nonzero (before after : Word) (index : Nat) (within : index<32)
    (flipped : after.getLsbD index= !before.getLsbD index) :
    (before ^^^ after) &&& ((1:Word) <<< index)≠0 := by
  intro zero
  have observed := congrArg (fun value : Word => value.getLsbD index) zero
  simp only [BitVec.getLsbD_and,BitVec.getLsbD_xor] at observed
  have set : (((1:Word) <<< index).getLsbD index)=true := by
    simp [within]
  rw [set,Bool.and_true,flipped] at observed
  rw [Bool.xor_not_self] at observed
  have zeroBit : (0:Word).getLsbD index=false := by simp
  rw [zeroBit] at observed
  exact Bool.false_ne_true observed.symm

theorem b3_replayed28 (block : Block) (ready : MD4B5M10Bit28Correction55.m10Guards28 block) :
    first (MD4B5M10Bit28Correction55.m10Correction28 block) 11=first block 11 := by
  change (firstRoundPrefix MD4.initial _ 12)[1]=(firstRoundPrefix MD4.initial block 12)[1]
  rw [← MD4B5FirstRoundBridge55.local_b3_trace,← MD4B5FirstRoundBridge55.local_b3_trace,
    MD4B5M10Bit28Correction55.m10_correction28_preserves_prefix10]
  rw [MD4B5M10Bit28Correction55.m10_correction28_word block ⟨10,by decide⟩,
    MD4B5M10Bit28Correction55.m10_correction28_word block ⟨11,by decide⟩]
  simp only [MD4B5M10Correction55.localB3,MD4B5M10Correction55.localC3]
  let state := firstRoundPrefix MD4.initial block 10
  change forwardFirst state[3] (forwardFirst state[0] state[1] state[2] state[3]
    (block[10]+((1:Word) <<< 4)) 11) state[1] state[2] block[11] 19=_
  rw [MD4B5M10Bit28Correction55.c3_increment_from_m10_bit28 _ _ _ _ _ ready.1]
  exact MD4B5M10Bit28Correction55.b3_shielded_bit28 _ _ _ _ _ ready.1 ready.2.1

theorem b3_replayed31 (block : Block) (ready : MD4B5M10Correction55.m10Guards block) :
    first (MD4B5M10Correction55.m10Correction block) 11=first block 11 := by
  change (firstRoundPrefix MD4.initial _ 12)[1]=(firstRoundPrefix MD4.initial block 12)[1]
  rw [← MD4B5FirstRoundBridge55.local_b3_trace,← MD4B5FirstRoundBridge55.local_b3_trace,
    MD4B5M10Correction55.m10_correction_preserves_prefix10]
  rw [MD4B5M10Correction55.m10_correction_word block ⟨10,by decide⟩,
    MD4B5M10Correction55.m10_correction_word block ⟨11,by decide⟩]
  simp only [MD4B5M10Correction55.localB3,MD4B5M10Correction55.localC3]
  let state := firstRoundPrefix MD4.initial block 10
  change forwardFirst state[3] (forwardFirst state[0] state[1] state[2] state[3]
    (block[10]+((1:Word) <<< 7)) 11) state[1] state[2] block[11] 19=_
  rw [MD4B5M10Correction55.c3_increment_from_m10 _ _ _ _ _ ready.1]
  exact MD4B5M10Correction55.b3_shielded _ _ _ _ _ ready.1 ready.2.1

def post28 (before after : Block) : Prop := tailReplay before after ∧ first after 11=first before 11 ∧
  (second before 3 ^^^ second after 3) &&& ((1:Word) <<< 28)≠0
def post29 (before after : Block) : Prop := tailReplay before after ∧
  first after 11=first before 11+((1:Word) <<< 16) ∧
  (second before 3 ^^^ second after 3) &&& ((1:Word) <<< 29)≠0
def post31 (before after : Block) : Prop := tailReplay before after ∧ first after 11=first before 11 ∧
  (second before 3 ^^^ second after 3) &&& ((1:Word) <<< 31)≠0

instance (before after : Block) : Decidable (post28 before after) := by unfold post28; infer_instance
instance (before after : Block) : Decidable (post29 before after) := by unfold post29; infer_instance
instance (before after : Block) : Decidable (post31 before after) := by unfold post31; infer_instance

theorem post28_from_guard (block : Block) (ready : MD4B5M10Bit28Correction55.m10Guards28 block) :
    post28 block (MD4B5M10Bit28Correction55.m10Correction28 block) := by
  refine ⟨tail_replay_from_rejoined_states _ _
    (MD4B5M10Bit28Correction55.m10_correction28_rejoins_first_round block ready)
    (MD4B5Ordered55.correction28_preserves_c5 block ready),b3_replayed28 block ready,?_⟩
  exact bit_flip_mask_nonzero _ _ 28 (by decide)
    (MD4B5M10Bit28Correction55.m10_correction28_flips_b5_bit28 block ready)

theorem post29_from_guard (block : Block) (ready : MD4B5M11Production55.m11Guards block) :
    post29 block (MD4B5M11Production55.m11Correction block) := by
  refine ⟨tail_replay_from_rejoined_states _ _
    (MD4B5M11Production55.m11_correction_rejoins_first_round block ready)
    (MD4B5Ordered55.correction29_preserves_c5 block ready),
    MD4B5Ordered55.correction29_b3_trace block ready,?_⟩
  exact bit_flip_mask_nonzero _ _ 29 (by decide)
    (MD4B5M11Production55.m11_correction_flips_b5_bit29 block ready)

theorem post31_from_guard (block : Block) (ready : MD4B5M10Correction55.m10Guards block) :
    post31 block (MD4B5M10Correction55.m10Correction block) := by
  refine ⟨tail_replay_from_rejoined_states _ _
    (MD4B5M10Correction55.m10_correction_rejoins_first_round block ready)
    (MD4B5Ordered55.correction31_preserves_c5 block ready),b3_replayed31 block ready,?_⟩
  exact bit_flip_mask_nonzero _ _ 31 (by decide)
    (MD4B5M10Correction55.m10_correction_flips_b5_high_bit block ready)

def host28 (block : Block) : Option Block :=
  if MD4B5Ordered55.b5Bit28Met block then some block
  else if MD4B5M10Bit28Correction55.m10Guards28 block then
    let changed := MD4B5M10Bit28Correction55.m10Correction28 block
    if post28 block changed then some changed else none
  else none

def host29 (block : Block) : Option Block :=
  if MD4B5Ordered55.b5Bit29Met block then some block
  else if MD4B5M11Production55.m11Guards block then
    let changed := MD4B5M11Production55.m11Correction block
    if post29 block changed then some changed else none
  else none

def host31 (block : Block) : Option Block :=
  if MD4B5Ordered55.b5Bit31Met block then some block
  else if MD4B5M10Correction55.m10Guards block then
    let changed := MD4B5M10Correction55.m10Correction block
    if post31 block changed then some changed else none
  else none

theorem host28_eq_checked (block : Block) : host28 block=MD4B5Ordered55.correct28Checked block := by
  by_cases met : MD4B5Ordered55.b5Bit28Met block
  · simp [host28,MD4B5Ordered55.correct28Checked,met]
  · by_cases ready : MD4B5M10Bit28Correction55.m10Guards28 block
    · simp [host28,MD4B5Ordered55.correct28Checked,met,ready,post28_from_guard block ready]
    · simp [host28,MD4B5Ordered55.correct28Checked,met,ready]

theorem host29_eq_checked (block : Block) : host29 block=MD4B5Ordered55.correct29Checked block := by
  by_cases met : MD4B5Ordered55.b5Bit29Met block
  · simp [host29,MD4B5Ordered55.correct29Checked,met]
  · by_cases ready : MD4B5M11Production55.m11Guards block
    · simp [host29,MD4B5Ordered55.correct29Checked,met,ready,post29_from_guard block ready]
    · simp [host29,MD4B5Ordered55.correct29Checked,met,ready]

theorem host31_eq_checked (block : Block) : host31 block=MD4B5Ordered55.correct31Checked block := by
  by_cases met : MD4B5Ordered55.b5Bit31Met block
  · simp [host31,MD4B5Ordered55.correct31Checked,met]
  · by_cases ready : MD4B5M10Correction55.m10Guards block
    · simp [host31,MD4B5Ordered55.correct31Checked,met,ready,post31_from_guard block ready]
    · simp [host31,MD4B5Ordered55.correct31Checked,met,ready]

end Cryptopals.MD4HostB5Replay55
