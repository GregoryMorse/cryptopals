import MD4A6C5Shield55

set_option autoImplicit false

namespace Cryptopals.MD4A6B5Shield55

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private def b1Word (block : Block) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 4)[1]

theorem b5_correction28_preserves_b1 (block : Block) :
    b1Word (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block) =
      b1Word block := by
  unfold Cryptopals.MD4B5M10Bit28Correction55.m10Correction28
  change (firstRoundPrefix Cryptopals.MD4.initial _ 4)[1] = _
  rw [prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _ 4 (by decide)]
  rw [prefix_rewrite_preserves_before _ _ ⟨12, by decide⟩ _ 4 (by decide)]
  exact congrArg (fun state : Cryptopals.MD4.State => state[1])
    (prefix_rewrite_preserves_before _ _ ⟨10, by decide⟩ _ 4 (by decide))

theorem b5_correction29_preserves_b1 (block : Block) :
    b1Word (Cryptopals.MD4B5M11Production55.m11Correction block) =
      b1Word block := by
  unfold Cryptopals.MD4B5M11Production55.m11Correction
  change (firstRoundPrefix Cryptopals.MD4.initial _ 4)[1] = _
  rw [prefix_rewrite_preserves_before _ _ ⟨15, by decide⟩ _ 4 (by decide)]
  rw [prefix_rewrite_preserves_before _ _ ⟨12, by decide⟩ _ 4 (by decide)]
  exact congrArg (fun state : Cryptopals.MD4.State => state[1])
    (prefix_rewrite_preserves_before _ _ ⟨11, by decide⟩ _ 4 (by decide))

theorem b5_correction31_preserves_b1 (block : Block) :
    b1Word (Cryptopals.MD4B5M10Correction55.m10Correction block) =
      b1Word block := by
  unfold Cryptopals.MD4B5M10Correction55.m10Correction
  change (firstRoundPrefix Cryptopals.MD4.initial _ 4)[1] = _
  rw [prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _ 4 (by decide)]
  rw [prefix_rewrite_preserves_before _ _ ⟨12, by decide⟩ _ 4 (by decide)]
  exact congrArg (fun state : Cryptopals.MD4.State => state[1])
    (prefix_rewrite_preserves_before _ _ ⟨10, by decide⟩ _ 4 (by decide))

theorem b5_checked28_preserves_b1 (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct28Checked block =
      some final) : b1Word final = b1Word block := by
  unfold Cryptopals.MD4B5Ordered55.correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted; exact b5_correction28_preserves_b1 block

theorem b5_checked29_preserves_b1 (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct29Checked block =
      some final) : b1Word final = b1Word block := by
  unfold Cryptopals.MD4B5Ordered55.correct29Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted; exact b5_correction29_preserves_b1 block

theorem b5_checked31_preserves_b1 (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct31Checked block =
      some final) : b1Word final = b1Word block := by
  unfold Cryptopals.MD4B5Ordered55.correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted; exact b5_correction31_preserves_b1 block

theorem b5_stages_preserve_b1 (block after28 after29 final : Block)
    (first : Cryptopals.MD4B5Ordered55.correct28Checked block = some after28)
    (second : Cryptopals.MD4B5Ordered55.correct29Checked after28 = some after29)
    (third : Cryptopals.MD4B5Ordered55.correct31Checked after29 = some final) :
    b1Word final = b1Word block := by
  calc
    b1Word final = b1Word after29 := b5_checked31_preserves_b1 after29 final third
    _ = b1Word after28 := b5_checked29_preserves_b1 after28 after29 second
    _ = b1Word block := b5_checked28_preserves_b1 block after28 first

theorem source_through_b5_a6_shields (block : Block) :
    ∃ prepared final,
      Cryptopals.MD4B5Ordered55.runB5Checked prepared = some final ∧
      Cryptopals.MD4A6Ordered55.allA6Shields final := by
  obtain ⟨prepared, shields, guards⟩ :=
    Cryptopals.MD4A6C5Shield55.source_through_c5_a6_shields block
  obtain ⟨after28, after29, final, first, second, third⟩ :=
    Cryptopals.MD4B5Ordered55.ready_b5_stages prepared guards
  have same := b5_stages_preserve_b1 prepared after28 after29 final
    first second third
  refine ⟨prepared, final,
    Cryptopals.MD4B5Ordered55.run_b5_of_stages
      prepared after28 after29 final first second third, ?_⟩
  unfold Cryptopals.MD4A6Ordered55.allA6Shields
    Cryptopals.MD4A6Ordered55.b1Shield at shields ⊢
  rw [show (firstRoundPrefix Cryptopals.MD4.initial final 4)[1] =
    (firstRoundPrefix Cryptopals.MD4.initial prepared 4)[1] from same]
  exact shields

end Cryptopals.MD4A6B5Shield55
