import MD4A6Ordered55

set_option autoImplicit false

namespace Cryptopals.MD4A6SourceShield55

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

/-- The first-round source forces exactly the three low b1 bits used by
    the ordered signed a6 stage. -/
theorem b1_target_sets_a6_shield (raw : Word) (index : Nat)
    (selected : index = 0 ∨ index = 1 ∨ index = 3) :
    (Cryptopals.MD4NaitoPrefix55.b1Target raw).getLsbD index = true := by
  change (((raw ||| ((1 : Word) <<< 6)) &&&
      ~~~(((1 : Word) <<< 7) ||| ((1 : Word) <<< 10) |||
        ((1 : Word) <<< 25)) |||
      (((1 : Word) <<< 0) ||| ((1 : Word) <<< 1) |||
        ((1 : Word) <<< 3))) &&&
      ~~~((1 : Word) <<< 13)).getLsbD index = true
  rcases selected with rfl | rfl | rfl
  all_goals simp

theorem prepared_prefix_a6_shield (block : Block) (index : Nat)
    (selected : index = 0 ∨ index = 1 ∨ index = 3) :
    (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) 4)[1].getLsbD
        index = true := by
  unfold Cryptopals.MD4NaitoPrefix55.preparedPrefix
  rw [force_first_round_step_forces_output]
  exact b1_target_sets_a6_shield _ index selected

private theorem later_write_keeps_prefix4 (block : Block)
    (step : Fin 16) (target : Word) (later : 4 ≤ step.val) :
    firstRoundPrefix Cryptopals.MD4.initial
      (forceFirstRoundStep Cryptopals.MD4.initial block step target) 4 =
      firstRoundPrefix Cryptopals.MD4.initial block 4 := by
  exact force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 4 (by omega)

theorem first_eight_keeps_a6_shields (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.firstEight block) 4 =
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) 4 := by
  unfold Cryptopals.MD4FirstLowGuards55.firstEight
    Cryptopals.MD4FirstLowGuards55.preparedLow
    Cryptopals.MD4FirstLowGuards55.afterC2
    Cryptopals.MD4FirstLowGuards55.afterD2
    Cryptopals.MD4FirstLowGuards55.afterA2
  rw [later_write_keeps_prefix4 _ ⟨7, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix4 _ ⟨6, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix4 _ ⟨5, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix4 _ ⟨4, by decide⟩ _ (by decide)]

theorem first_ten_keeps_a6_shields (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 4 =
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.firstEight block) 4 := by
  unfold Cryptopals.MD4FirstMiddle55.firstTen
    Cryptopals.MD4FirstMiddle55.afterD3
    Cryptopals.MD4FirstMiddle55.afterA3
  rw [later_write_keeps_prefix4 _ ⟨9, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix4 _ ⟨8, by decide⟩ _ (by decide)]

theorem first_thirteen_keeps_a6_shields (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 4 =
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 4 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstThirteen
    Cryptopals.MD4FirstMiddleTail55.afterA4
    Cryptopals.MD4FirstMiddleTail55.afterB3
    Cryptopals.MD4FirstMiddleTail55.afterC3
  rw [later_write_keeps_prefix4 _ ⟨12, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix4 _ ⟨11, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix4 _ ⟨10, by decide⟩ _ (by decide)]

theorem prepared_m14_keeps_a6_shields (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstM14Guards55.preparedM14 block) 4 =
    firstRoundPrefix Cryptopals.MD4.initial block 4 := by
  unfold Cryptopals.MD4FirstM14Guards55.preparedM14
    Cryptopals.MD4FirstM14Guards55.afterC4
    Cryptopals.MD4FirstM14Guards55.afterD4
  rw [later_write_keeps_prefix4 _ ⟨15, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix4 _ ⟨14, by decide⟩ _ (by decide)]
  rw [later_write_keeps_prefix4 _ ⟨13, by decide⟩ _ (by decide)]

theorem first_round_source_a6_shields (block : Block) :
    Cryptopals.MD4A6Ordered55.allA6Shields
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) := by
  have shared : firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 4 =
      firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) 4 := by
    rw [Cryptopals.MD4FirstMiddleTail55.firstRoundSource,
      prepared_m14_keeps_a6_shields,
      first_thirteen_keeps_a6_shields,
      first_ten_keeps_a6_shields,
      first_eight_keeps_a6_shields]
  unfold Cryptopals.MD4A6Ordered55.allA6Shields
    Cryptopals.MD4A6Ordered55.b1Shield
  rw [congrArg (fun state : Cryptopals.MD4.State => state[1]) shared]
  exact ⟨prepared_prefix_a6_shield block 0 (Or.inl rfl),
    prepared_prefix_a6_shield block 1 (Or.inr (Or.inl rfl)),
    prepared_prefix_a6_shield block 3 (Or.inr (Or.inr rfl))⟩

end Cryptopals.MD4A6SourceShield55
