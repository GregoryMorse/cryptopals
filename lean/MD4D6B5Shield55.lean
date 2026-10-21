import MD4D6C5Shield55

set_option autoImplicit false

namespace Cryptopals.MD4D6B5Shield55

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private def b2Word (block : Block) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 8)[1]

private theorem b2_of_same_prefix10 (before after : Block)
    (same : firstRoundPrefix Cryptopals.MD4.initial after 10 =
      firstRoundPrefix Cryptopals.MD4.initial before 10) :
    b2Word after = b2Word before := by
  calc
    b2Word after = (firstRoundPrefix Cryptopals.MD4.initial after 10)[3] :=
      (Cryptopals.MD4D6C5Shield55.b2_of_prefix10 after).symm
    _ = (firstRoundPrefix Cryptopals.MD4.initial before 10)[3] :=
      congrArg (fun state : Cryptopals.MD4.State => state[3]) same
    _ = b2Word before :=
      Cryptopals.MD4D6C5Shield55.b2_of_prefix10 before

theorem b5_correction28_preserves_b2 (block : Block) :
    b2Word (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block) =
      b2Word block := by
  exact b2_of_same_prefix10 block _
    (Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_preserves_prefix10 block)

theorem b5_correction29_preserves_b2 (block : Block) :
    b2Word (Cryptopals.MD4B5M11Production55.m11Correction block) =
      b2Word block := by
  exact b2_of_same_prefix10 block _
    (Cryptopals.MD4B5M11Production55.m11_correction_preserves_prefix10 block)

theorem b5_correction31_preserves_b2 (block : Block) :
    b2Word (Cryptopals.MD4B5M10Correction55.m10Correction block) =
      b2Word block := by
  exact b2_of_same_prefix10 block _
    (Cryptopals.MD4B5M10Correction55.m10_correction_preserves_prefix10 block)

theorem b5_checked28_preserves_b2 (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct28Checked block =
      some final) : b2Word final = b2Word block := by
  unfold Cryptopals.MD4B5Ordered55.correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted; exact b5_correction28_preserves_b2 block

theorem b5_checked29_preserves_b2 (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct29Checked block =
      some final) : b2Word final = b2Word block := by
  unfold Cryptopals.MD4B5Ordered55.correct29Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted; exact b5_correction29_preserves_b2 block

theorem b5_checked31_preserves_b2 (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct31Checked block =
      some final) : b2Word final = b2Word block := by
  unfold Cryptopals.MD4B5Ordered55.correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted; exact b5_correction31_preserves_b2 block

theorem b5_stages_preserve_b2 (block after28 after29 final : Block)
    (first : Cryptopals.MD4B5Ordered55.correct28Checked block = some after28)
    (second : Cryptopals.MD4B5Ordered55.correct29Checked after28 = some after29)
    (third : Cryptopals.MD4B5Ordered55.correct31Checked after29 = some final) :
    b2Word final = b2Word block := by
  calc
    b2Word final = b2Word after29 := b5_checked31_preserves_b2 after29 final third
    _ = b2Word after28 := b5_checked29_preserves_b2 after28 after29 second
    _ = b2Word block := b5_checked28_preserves_b2 block after28 first

theorem source_through_b5_a6_d6_shields (block : Block) :
    ∃ prepared final,
      Cryptopals.MD4B5Ordered55.runB5Checked prepared = some final ∧
      Cryptopals.MD4A6Ordered55.allA6Shields final ∧
      Cryptopals.MD4D6Ordered55.b2Shield final := by
  obtain ⟨prepared, a6Shields, d6Shield, guards⟩ :=
    Cryptopals.MD4D6C5Shield55.source_through_c5_a6_d6_shields block
  obtain ⟨after28, after29, final, first, second, third⟩ :=
    Cryptopals.MD4B5Ordered55.ready_b5_stages prepared guards
  have sameB1 := Cryptopals.MD4A6B5Shield55.b5_stages_preserve_b1
    prepared after28 after29 final first second third
  have sameB2 := b5_stages_preserve_b2
    prepared after28 after29 final first second third
  refine ⟨prepared, final,
    Cryptopals.MD4B5Ordered55.run_b5_of_stages
      prepared after28 after29 final first second third, ?_, ?_⟩
  · unfold Cryptopals.MD4A6Ordered55.allA6Shields
      Cryptopals.MD4A6Ordered55.b1Shield at a6Shields ⊢
    rw [show (firstRoundPrefix Cryptopals.MD4.initial final 4)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial prepared 4)[1] from sameB1]
    exact a6Shields
  · unfold Cryptopals.MD4D6Ordered55.b2Shield at d6Shield ⊢
    change (b2Word final).getLsbD 30 = true
    rw [sameB2]
    exact d6Shield

end Cryptopals.MD4D6B5Shield55
