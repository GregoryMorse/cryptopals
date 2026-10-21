import MD4C6HighC555
import MD4B5OrderedCompletion55

set_option autoImplicit false

namespace Cryptopals.MD4C6HighB555

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private theorem early_of_m10_bit28 (block : Block) (count : Nat)
    (within : count ≤ 10) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block) count =
    firstRoundPrefix Cryptopals.MD4.initial block count := by
  unfold Cryptopals.MD4B5M10Bit28Correction55.m10Correction28
  rw [prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _ count
    (by simpa using Nat.le_trans within (by decide : 10 ≤ 14))]
  rw [prefix_rewrite_preserves_before _ _ ⟨12, by decide⟩ _ count
    (by simpa using Nat.le_trans within (by decide : 10 ≤ 12))]
  exact prefix_rewrite_preserves_before _ _ ⟨10, by decide⟩ _ count within

private theorem early_of_m11 (block : Block) (count : Nat)
    (within : count ≤ 10) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4B5M11Production55.m11Correction block) count =
    firstRoundPrefix Cryptopals.MD4.initial block count := by
  unfold Cryptopals.MD4B5M11Production55.m11Correction
  rw [prefix_rewrite_preserves_before _ _ ⟨15, by decide⟩ _ count
    (by simpa using Nat.le_trans within (by decide : 10 ≤ 15))]
  rw [prefix_rewrite_preserves_before _ _ ⟨12, by decide⟩ _ count
    (by simpa using Nat.le_trans within (by decide : 10 ≤ 12))]
  exact prefix_rewrite_preserves_before _ _ ⟨11, by decide⟩ _ count
    (by simpa using Nat.le_trans within (by decide : 10 ≤ 11))

private theorem early_of_m10_bit31 (block : Block) (count : Nat)
    (within : count ≤ 10) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4B5M10Correction55.m10Correction block) count =
    firstRoundPrefix Cryptopals.MD4.initial block count := by
  unfold Cryptopals.MD4B5M10Correction55.m10Correction
  rw [prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _ count
    (by simpa using Nat.le_trans within (by decide : 10 ≤ 14))]
  rw [prefix_rewrite_preserves_before _ _ ⟨12, by decide⟩ _ count
    (by simpa using Nat.le_trans within (by decide : 10 ≤ 12))]
  exact prefix_rewrite_preserves_before _ _ ⟨10, by decide⟩ _ count within

private theorem high_ready_of_early (before after : Block)
    (early : ∀ count, count ≤ 9 →
      firstRoundPrefix Cryptopals.MD4.initial after count =
      firstRoundPrefix Cryptopals.MD4.initial before count)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady before) :
    Cryptopals.MD4C6HighOrdered55.highReady after := by
  apply (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round after).2
  obtain ⟨c2, d2, b2, a3⟩ :=
    (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round before).1 ready
  rw [early 5 (by decide), early 6 (by decide),
    early 7 (by decide), early 8 (by decide), early 9 (by decide)]
  exact ⟨c2, d2, b2, a3⟩

theorem bit28_correction_preserves_high_ready (block : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block) := by
  exact high_ready_of_early block _
    (fun count within => early_of_m10_bit28 block count (by omega)) ready

theorem bit29_correction_preserves_high_ready (block : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4B5M11Production55.m11Correction block) := by
  exact high_ready_of_early block _
    (fun count within => early_of_m11 block count (by omega)) ready

theorem bit31_correction_preserves_high_ready (block : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4B5M10Correction55.m10Correction block) := by
  exact high_ready_of_early block _
    (fun count within => early_of_m10_bit31 block count (by omega)) ready

theorem checked28_preserves_high_ready (block final : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block)
    (accepted : Cryptopals.MD4B5Ordered55.correct28Checked block =
      some final) :
    Cryptopals.MD4C6HighOrdered55.highReady final := by
  unfold Cryptopals.MD4B5Ordered55.correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; exact ready
  · cases accepted; exact bit28_correction_preserves_high_ready block ready

theorem checked29_preserves_high_ready (block final : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block)
    (accepted : Cryptopals.MD4B5Ordered55.correct29Checked block =
      some final) :
    Cryptopals.MD4C6HighOrdered55.highReady final := by
  unfold Cryptopals.MD4B5Ordered55.correct29Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; exact ready
  · cases accepted; exact bit29_correction_preserves_high_ready block ready

theorem checked31_preserves_high_ready (block final : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block)
    (accepted : Cryptopals.MD4B5Ordered55.correct31Checked block =
      some final) :
    Cryptopals.MD4C6HighOrdered55.highReady final := by
  unfold Cryptopals.MD4B5Ordered55.correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; exact ready
  · cases accepted; exact bit31_correction_preserves_high_ready block ready

theorem ready_b5_preserves_high_ready (block : Block)
    (guards : Cryptopals.MD4B5GuardTransport55.allGuards block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    ∃ final,
      Cryptopals.MD4B5Ordered55.runB5Checked block = some final ∧
      Cryptopals.MD4C6HighOrdered55.highReady final := by
  obtain ⟨after28, after29, final, first, second, third⟩ :=
    Cryptopals.MD4B5Ordered55.ready_b5_stages block guards
  have high28 := checked28_preserves_high_ready block after28 ready first
  have high29 := checked29_preserves_high_ready after28 after29 high28 second
  have high31 := checked31_preserves_high_ready after29 final high29 third
  exact ⟨final,
    Cryptopals.MD4B5Ordered55.run_b5_of_stages block after28 after29
      final first second third,
    high31⟩

end Cryptopals.MD4C6HighB555
