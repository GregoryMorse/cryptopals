import MD4D6SignedBit55

set_option autoImplicit false

namespace Cryptopals.MD4D6Ordered55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def d6Bit28Met (block : Block) : Prop :=
  (secondPrefix block 6)[1].getLsbD 28 =
    (secondPrefix block 4)[1].getLsbD 28

instance (block : Block) : Decidable (d6Bit28Met block) := by
  unfold d6Bit28Met
  infer_instance

def b2Shield (block : Block) : Prop :=
  (firstRoundPrefix Cryptopals.MD4.initial block 8)[1].getLsbD 30 = true

instance (block : Block) : Decidable (b2Shield block) := by
  unfold b2Shield
  infer_instance

/-- The production d6 source branch skips an already-correct bit, repairs
    it with the signed m5/m6/m7/m9 path when b2 shields a3, or rejects. -/
def correctD6Checked (block : Block) : Option Block :=
  if d6Bit28Met block then some block
  else if b2Shield block then
    some (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block)
  else none

def hostD6Step (block : Block) : Block :=
  if d6Bit28Met block then block
  else Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block

theorem checked_eq_host_of_shield (block : Block)
    (shield : b2Shield block) :
    correctD6Checked block = some (hostD6Step block) := by
  by_cases met : d6Bit28Met block
  · simp [correctD6Checked, hostD6Step, met]
  · simp [correctD6Checked, hostD6Step, met, shield]

private theorem b5_of_a6_state (block : Block) :
    (secondPrefix block 5)[2] = (secondPrefix block 4)[1] := by
  change (Cryptopals.MD4.roundStep (secondPrefix block 4) 1 4 block)[2] = _
  rw [Cryptopals.MD4StateShift55.round_step_is_shift]
  have shifted (state : Cryptopals.MD4.State) (output : Word) :
      (Cryptopals.MD4StateShift55.shiftState state output)[2] = state[1] := by
    rfl
  exact shifted _ _

theorem signed_candidate_meets_d6_target (block : Block)
    (shield : b2Shield block) (missing : ¬ d6Bit28Met block) :
    d6Bit28Met
      (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block) := by
  have earlier :=
    (Cryptopals.MD4D6Correction55.naito_signed_d6_preserves_a6
      block shield).2.2
  have b5same : (secondPrefix
      (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block) 4)[1] =
      (secondPrefix block 4)[1] := by
    calc
      _ = (secondPrefix
          (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block) 5)[2] :=
        (b5_of_a6_state _).symm
      _ = (secondPrefix block 5)[2] :=
        congrArg (fun state : Cryptopals.MD4.State => state[2]) earlier
      _ = _ := b5_of_a6_state block
  unfold d6Bit28Met at missing ⊢
  rw [Cryptopals.MD4D6SignedBit55.signed_candidate_flips_d6_bit
    block shield, b5same]
  cases current : (secondPrefix block 6)[1].getLsbD 28 <;>
    cases reference : (secondPrefix block 4)[1].getLsbD 28 <;>
    simp_all

theorem checked_accepts_shielded (block : Block) (shield : b2Shield block) :
    ∃ final, correctD6Checked block = some final := by
  by_cases met : d6Bit28Met block
  · exact ⟨block, by simp [correctD6Checked, met]⟩
  · exact ⟨Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block,
      by simp [correctD6Checked, met, shield]⟩

theorem checked_meets_d6_target (block final : Block)
    (accepted : correctD6Checked block = some final) :
    d6Bit28Met final := by
  unfold correctD6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; exact met
  · cases accepted; exact signed_candidate_meets_d6_target block shield met

theorem checked_preserves_through_a6 (block final : Block)
    (accepted : correctD6Checked block = some final) :
    secondPrefix final 5 = secondPrefix block 5 := by
  unfold correctD6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; rfl
  · cases accepted
    exact (Cryptopals.MD4D6Correction55.naito_signed_d6_preserves_a6
      block shield).2.2

theorem checked_preserves_through_c5 (block final : Block)
    (accepted : correctD6Checked block = some final) :
    secondPrefix final 3 = secondPrefix block 3 := by
  unfold correctD6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; rfl
  · cases accepted
    exact Cryptopals.MD4D6Correction55.naito_signed_d6_preserves_c5
      block shield

theorem checked_preserves_first_round (block final : Block)
    (accepted : correctD6Checked block = some final) :
    firstRoundPrefix Cryptopals.MD4.initial final 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  unfold correctD6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; rfl
  · cases accepted
    exact (Cryptopals.MD4D6Correction55.naito_signed_d6_preserves_a6
      block shield).2.1

theorem checked_preserves_a6_targets (block final : Block)
    (accepted : correctD6Checked block = some final)
    (targets : Cryptopals.MD4A6Ordered55.allA6Targets block) :
    Cryptopals.MD4A6Ordered55.allA6Targets final := by
  unfold Cryptopals.MD4A6Ordered55.allA6Targets
    Cryptopals.MD4A6Ordered55.a6BitMet at targets ⊢
  rw [checked_preserves_through_a6 block final accepted]
  exact targets

theorem ready_run_d6 (block : Block) (shield : b2Shield block)
    (a6Targets : Cryptopals.MD4A6Ordered55.allA6Targets block) :
    ∃ final, correctD6Checked block = some final ∧
      d6Bit28Met final ∧
      Cryptopals.MD4A6Ordered55.allA6Targets final := by
  obtain ⟨final, accepted⟩ := checked_accepts_shielded block shield
  exact ⟨final, accepted, checked_meets_d6_target block final accepted,
    checked_preserves_a6_targets block final accepted a6Targets⟩

end Cryptopals.MD4D6Ordered55
