import MD4C6ShieldC555
import MD4B5Ordered55

set_option autoImplicit false

namespace Cryptopals.MD4C6ShieldB555

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private def b3Word (block : Block) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]

theorem checked28_preserves_b3 (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct28Checked block = some final) :
    b3Word final = b3Word block := by
  unfold Cryptopals.MD4B5Ordered55.correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted
    exact Cryptopals.MD4B5Ordered55.correction28_b3_trace block guards

/-- The guarded m11 edit adds only bit 16 to b3. Since that bit was clear,
    neither of the later c6 selector bits at 26 and 27 can change. -/
theorem correction29_preserves_low_shield (block : Block) (bit : BitVec 5)
    (valid : bit = 28#5 ∨ bit = 29#5)
    (guards : Cryptopals.MD4B5M11Production55.m11Guards block) :
    b3Word (Cryptopals.MD4B5M11Production55.m11Correction block) &&&
        ((1 : Word) <<< (bit - 2).toNat) =
      b3Word block &&& ((1 : Word) <<< (bit - 2).toNat) := by
  let b3 := b3Word block
  let mask : Word := (1 : Word) <<< (bit - 2).toNat
  have zero : b3 &&& Cryptopals.MD4B5BitCorrection55.mask16 = 0 := by
    have h := guards.1
    rw [Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace] at h
    exact h
  have disjoint : mask &&& Cryptopals.MD4B5BitCorrection55.mask16 = 0 := by
    rcases valid with rfl | rfl <;> decide +kernel
  dsimp only [b3Word]
  rw [Cryptopals.MD4B5Ordered55.correction29_b3_trace block guards]
  change (b3 + Cryptopals.MD4B5BitCorrection55.mask16) &&& mask =
    b3 &&& mask
  rw [Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor b3
    Cryptopals.MD4B5BitCorrection55.mask16 zero]
  rw [BitVec.and_comm (b3 ^^^ Cryptopals.MD4B5BitCorrection55.mask16) mask,
    Cryptopals.MD4NaitoThird55.mask_and_xor_distrib, disjoint]
  simpa using BitVec.and_comm mask b3

theorem checked29_preserves_low_shield (block final : Block)
    (bit : BitVec 5) (valid : bit = 28#5 ∨ bit = 29#5)
    (accepted : Cryptopals.MD4B5Ordered55.correct29Checked block = some final) :
    b3Word final &&& ((1 : Word) <<< (bit - 2).toNat) =
      b3Word block &&& ((1 : Word) <<< (bit - 2).toNat) := by
  unfold Cryptopals.MD4B5Ordered55.correct29Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted
    exact correction29_preserves_low_shield block bit valid guards

theorem correction31_preserves_b3 (block : Block)
    (guards : Cryptopals.MD4B5M10Correction55.m10Guards block) :
    b3Word (Cryptopals.MD4B5M10Correction55.m10Correction block) =
      b3Word block := by
  have prior :=
    Cryptopals.MD4B5M10Correction55.m10_correction_preserves_prefix10 block
  have w10 :
      (Cryptopals.MD4B5M10Correction55.m10Correction block)[10] =
        block[10] + ((1 : Word) <<< 7) := by
    simpa using Cryptopals.MD4B5M10Correction55.m10_correction_word
      block ⟨10, by decide⟩
  have w11 :
      (Cryptopals.MD4B5M10Correction55.m10Correction block)[11] =
        block[11] := by
    simpa using Cryptopals.MD4B5M10Correction55.m10_correction_word
      block ⟨11, by decide⟩
  unfold Cryptopals.MD4B5M10Correction55.m10Guards at guards
  obtain ⟨c3Zero, equal, _, _⟩ := guards
  unfold b3Word
  rw [← Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
    ← Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
    prior, w10, w11]
  simp only [Cryptopals.MD4B5M10Correction55.localB3,
    Cryptopals.MD4B5M10Correction55.localC3]
  rw [Cryptopals.MD4B5M10Correction55.c3_increment_from_m10
    _ _ _ _ block[10] c3Zero]
  exact Cryptopals.MD4B5M10Correction55.b3_shielded
    _ _ _ _ _ c3Zero equal

theorem checked31_preserves_b3 (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct31Checked block = some final) :
    b3Word final = b3Word block := by
  unfold Cryptopals.MD4B5Ordered55.correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted; exact correction31_preserves_b3 block guards

theorem b5_stages_preserve_c6_shields (block after28 after29 final : Block)
    (first : Cryptopals.MD4B5Ordered55.correct28Checked block = some after28)
    (second : Cryptopals.MD4B5Ordered55.correct29Checked after28 = some after29)
    (third : Cryptopals.MD4B5Ordered55.correct31Checked after29 = some final)
    (shields : Cryptopals.MD4C6Ordered55.allC6LowShields block) :
    Cryptopals.MD4C6Ordered55.allC6LowShields final := by
  have kept (bit : BitVec 5) (valid : bit = 28#5 ∨ bit = 29#5)
      (shield : Cryptopals.MD4C6Ordered55.b3Shield block bit) :
      Cryptopals.MD4C6Ordered55.b3Shield final bit := by
    unfold Cryptopals.MD4C6Ordered55.b3Shield at shield ⊢
    change b3Word final &&& ((1 : Word) <<< (bit - 2).toNat) =
      ((1 : Word) <<< (bit - 2).toNat)
    rw [checked31_preserves_b3 after29 final third,
      checked29_preserves_low_shield after28 after29 bit valid second,
      checked28_preserves_b3 block after28 first]
    exact shield
  exact ⟨kept (28#5) (Or.inl rfl) shields.1,
    kept (29#5) (Or.inr rfl) shields.2⟩

end Cryptopals.MD4C6ShieldB555
