import MD4D6Ordered55

set_option autoImplicit false

namespace Cryptopals.MD4D6SourceShield55

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

/-- The exact source target for b2 sets zero-based bit 30 for Naito's
    subsequent signed d6 m5 repair. -/
theorem b2_target_sets_d6_shield (raw c2 : Word) :
    (Cryptopals.MD4FirstLowGuards55.b2Target raw c2).getLsbD 30 = true := by
  simp [Cryptopals.MD4FirstLowGuards55.b2Target,
    Cryptopals.MD4TargetBits55.bit]

theorem first_eight_sets_d6_shield (block : Block) :
    Cryptopals.MD4D6Ordered55.b2Shield
      (Cryptopals.MD4FirstLowGuards55.firstEight block) := by
  unfold Cryptopals.MD4D6Ordered55.b2Shield
    Cryptopals.MD4FirstLowGuards55.firstEight
    Cryptopals.MD4FirstLowGuards55.preparedLow
  rw [force_first_round_step_forces_output]
  exact b2_target_sets_d6_shield _ _

private theorem later_write_keeps_prefix8 (block : Block)
    (step : Fin 16) (target : Word) (later : 8 ≤ step.val) :
    firstRoundPrefix Cryptopals.MD4.initial
      (forceFirstRoundStep Cryptopals.MD4.initial block step target) 8 =
      firstRoundPrefix Cryptopals.MD4.initial block 8 := by
  exact force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 8 (by omega)

theorem first_ten_keeps_d6_shield (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 8 =
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.firstEight block) 8 := by
  unfold Cryptopals.MD4FirstMiddle55.firstTen
    Cryptopals.MD4FirstMiddle55.afterD3
    Cryptopals.MD4FirstMiddle55.afterA3
  rw [later_write_keeps_prefix8 _ ⟨9, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix8 _ ⟨8, by decide⟩ _ (by decide)]

theorem first_thirteen_keeps_d6_shield (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 8 =
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 8 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstThirteen
    Cryptopals.MD4FirstMiddleTail55.afterA4
    Cryptopals.MD4FirstMiddleTail55.afterB3
    Cryptopals.MD4FirstMiddleTail55.afterC3
  rw [later_write_keeps_prefix8 _ ⟨12, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix8 _ ⟨11, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix8 _ ⟨10, by decide⟩ _ (by decide)]

theorem prepared_m14_keeps_d6_shield (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstM14Guards55.preparedM14 block) 8 =
    firstRoundPrefix Cryptopals.MD4.initial block 8 := by
  unfold Cryptopals.MD4FirstM14Guards55.preparedM14
    Cryptopals.MD4FirstM14Guards55.afterC4
    Cryptopals.MD4FirstM14Guards55.afterD4
  rw [later_write_keeps_prefix8 _ ⟨15, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix8 _ ⟨14, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix8 _ ⟨13, by decide⟩ _ (by decide)]

theorem first_round_source_d6_shield (block : Block) :
    Cryptopals.MD4D6Ordered55.b2Shield
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) := by
  have shared : firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 8 =
      firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4FirstLowGuards55.firstEight block) 8 := by
    rw [Cryptopals.MD4FirstMiddleTail55.firstRoundSource,
      prepared_m14_keeps_d6_shield,
      first_thirteen_keeps_d6_shield,
      first_ten_keeps_d6_shield]
  unfold Cryptopals.MD4D6Ordered55.b2Shield
  rw [congrArg (fun state : Cryptopals.MD4.State => state[1]) shared]
  exact first_eight_sets_d6_shield block

end Cryptopals.MD4D6SourceShield55
