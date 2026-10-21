import MD4NaitoSourceShield55

set_option autoImplicit false
set_option maxHeartbeats 1000000

namespace Cryptopals.MD4NaitoSourceShield55

theorem b5_checked28_preserves_free_shields (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct28Checked block = some final)
    (shields : freeShields block) : freeShields final := by
  unfold Cryptopals.MD4B5Ordered55.correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact shields
  · cases accepted
    exact b5_bit28_preserves_free_shields block guards shields

theorem b5_checked29_preserves_free_shields (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct29Checked block = some final)
    (shields : freeShields block) : freeShields final := by
  unfold Cryptopals.MD4B5Ordered55.correct29Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact shields
  · cases accepted
    exact b5_bit29_preserves_free_shields block guards shields

theorem b5_checked31_preserves_free_shields (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct31Checked block = some final)
    (shields : freeShields block) : freeShields final := by
  unfold Cryptopals.MD4B5Ordered55.correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact shields
  · cases accepted
    exact b5_bit31_preserves_free_shields block guards shields

theorem b5_checked_run_preserves_free_shields (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.runB5Checked block = some final)
    (shields : freeShields block) : freeShields final := by
  have trans : ∀ x y z : Block,
      (freeShields y → freeShields x) →
      (freeShields z → freeShields y) →
      (freeShields z → freeShields x) := by
    intro x y z xy yz hz
    exact xy (yz hz)
  have first : ∀ x y : Block,
      Cryptopals.MD4B5Ordered55.correct28Checked x = some y →
      (freeShields x → freeShields y) := by
    intro x y accepted h
    exact b5_checked28_preserves_free_shields x y accepted h
  have second : ∀ x y : Block,
      Cryptopals.MD4B5Ordered55.correct29Checked x = some y →
      (freeShields x → freeShields y) := by
    intro x y accepted h
    exact b5_checked29_preserves_free_shields x y accepted h
  have third : ∀ x y : Block,
      Cryptopals.MD4B5Ordered55.correct31Checked x = some y →
      (freeShields x → freeShields y) := by
    intro x y accepted h
    exact b5_checked31_preserves_free_shields x y accepted h
  have keeps := Cryptopals.MD4B5Ordered55.compose_three_preserves
    Cryptopals.MD4B5Ordered55.correct28Checked
    Cryptopals.MD4B5Ordered55.correct29Checked
    Cryptopals.MD4B5Ordered55.correct31Checked
    (fun after before => freeShields before → freeShields after)
    trans first second third block final accepted
  exact keeps shields

/-- The actual source-ordered c5 and checked b5 stages carry the Naito
    free-bit shields from every starting message into the a6 input. -/
theorem source_through_b5_has_free_shields (initial : Block) :
    ∃ beforeB5 final : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial)
        beforeB5 ∧
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some final ∧
      freeShields final := by
  obtain ⟨beforeB5, ready, _, _, _, _, _, _, _, _, _, stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_c5_next_shields initial
  have beforeShields : freeShields beforeB5 :=
    c5_stages_preserve_free_shields _ beforeB5 stages
      (source_before_c5_has_free_shields initial)
  obtain ⟨after28, after29, final, first, second, third⟩ :=
    Cryptopals.MD4B5Ordered55.ready_b5_stages beforeB5 ready
  have accepted := Cryptopals.MD4B5Ordered55.run_b5_of_stages
    beforeB5 after28 after29 final first second third
  exact ⟨beforeB5, final, stages, accepted,
    b5_checked_run_preserves_free_shields beforeB5 final accepted
      beforeShields⟩

end Cryptopals.MD4NaitoSourceShield55
