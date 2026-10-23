import MD4HostC5Replay55

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! The production d5 bit-18 branch includes both selector and replay
rejections. Its guarded postconditions are mathematical consequences,
not empirical acceptance assumptions. -/
namespace Cryptopals.MD4HostD5Replay55

open MD4ModificationCore MD4SecondRound55 MD4HostC5Replay55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def post (before after : Block) : Prop :=
  first after 1 ^^^ first before 1=MD4D5M1Correction55.mask ∧
  MD4D5M1Correction55.replayed before ∧ second after 0=second before 0 ∧
  (second before 1 ^^^ second after 1) &&& ((1:Word) <<< 18)≠0 ∧
  MD4D5HighLoop55.bit18TargetMet after

instance (before after : Block) : Decidable (post before after) := by
  unfold post MD4D5M1Correction55.replayed
  infer_instance

instance (block : Block) : Decidable (MD4D5M1Correction55.selectorGuards block) := by
  unfold MD4D5M1Correction55.selectorGuards
  infer_instance

theorem post_from_guard (block : Block) (ready : MD4D5M1Correction55.selectorGuards block)
    (missing : ¬MD4D5HighLoop55.bit18TargetMet block) :
    post block (MD4D5M1Correction55.correction block) := by
  have joined := MD4D5M1Correction55.correction_rejoins_first_round_of_guards block ready
  have flipped := MD4D5M1Correction55.correction_d5_bit_flips block joined
  have d1 := MD4D5M1Correction55.correction_d1_exact_bit block
  refine ⟨?_,MD4D5M1Correction55.selector_guards_imply_replayed block ready,
    congrArg (fun state : MD4.State => state[1]) (MD4D5M1Correction55.correction_preserves_a5 block joined),?_,
    MD4D5M1Correction55.correction_meets_d5_bit18_of_guards block ready missing⟩
  · change (firstRoundPrefix MD4.initial (MD4D5M1Correction55.correction block) 2)[1] ^^^
      (firstRoundPrefix MD4.initial block 2)[1]=_
    rw [d1]
    rw [BitVec.xor_comm _ MD4D5M1Correction55.mask]
    simp only [BitVec.xor_assoc,BitVec.xor_self,BitVec.xor_zero]
  · intro zero
    have observed := congrArg (fun value : Word => value.getLsbD 18) zero
    simp only [BitVec.getLsbD_and,BitVec.getLsbD_xor,second] at observed
    have set : (((1:Word) <<< 18).getLsbD 18)=true := by decide
    rw [set,Bool.and_true,flipped] at observed
    have booleanFlip (value : Bool) : (value ^^ !value)=true := by cases value <;> rfl
    rw [booleanFlip] at observed
    exact Bool.false_ne_true observed.symm

def hostBit18 (block : Block) : Option Block :=
  if MD4D5HighLoop55.bit18TargetMet block then some block
  else if MD4D5M1Correction55.selectorGuards block then
    let changed := MD4D5M1Correction55.correction block
    if post block changed then some changed else none
  else none

theorem host_bit18_eq_model_of_guard (block : Block) (ready : MD4D5M1Correction55.selectorGuards block) :
    hostBit18 block=some (MD4D5HighLoop55.correctBit18IfNeeded block) := by
  by_cases met : MD4D5HighLoop55.bit18TargetMet block
  · simp [hostBit18,MD4D5HighLoop55.correctBit18IfNeeded,met]
  · simp [hostBit18,MD4D5HighLoop55.correctBit18IfNeeded,met,ready,post_from_guard block ready met]

theorem host_bit18_rejects_iff (block : Block) :
    hostBit18 block=none ↔ ¬MD4D5HighLoop55.bit18TargetMet block ∧ ¬MD4D5M1Correction55.selectorGuards block := by
  by_cases met : MD4D5HighLoop55.bit18TargetMet block
  · simp [hostBit18,met]
  · by_cases ready : MD4D5M1Correction55.selectorGuards block
    · simp [hostBit18,met,ready,post_from_guard block ready met]
    · simp [hostBit18,met,ready]

end Cryptopals.MD4HostD5Replay55
