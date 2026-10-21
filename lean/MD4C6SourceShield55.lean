import MD4C6OrderedCompletion55
import MD4D6SourceShield55

set_option autoImplicit false

namespace Cryptopals.MD4C6SourceShield55

open Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

theorem b3_target_sets_c6_shield (raw c3 : Word) (bit : BitVec 5)
    (valid : bit = 28#5 ∨ bit = 29#5) :
    Cryptopals.MD4FirstMiddleTail55.b3Target raw c3 &&&
      ((1 : Word) <<< (bit - 2).toNat) =
        ((1 : Word) <<< (bit - 2).toNat) := by
  let mask : Word := (1 : Word) <<< (bit - 2).toNat
  have subset : Cryptopals.MD4FirstMiddleTail55.b3MultiSet &&& mask = mask := by
    rcases valid with rfl | rfl <;> decide +kernel
  have full := Cryptopals.MD4FirstMiddleTail55.b3_target_multi_set raw c3
  have filtered := congrArg (fun word : Word => word &&& mask) full
  simpa only [BitVec.and_assoc, subset] using filtered

theorem first_thirteen_sets_c6_shields (block : Block) :
    Cryptopals.MD4C6Ordered55.allC6LowShields
      (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) := by
  have path := Cryptopals.MD4FirstMiddleTail55.first_thirteen_b3_path block
  have multi :
      (firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 12)[1] &&&
        Cryptopals.MD4FirstMiddleTail55.b3MultiSet =
          Cryptopals.MD4FirstMiddleTail55.b3MultiSet := path.2.1
  have each (bit : BitVec 5) (valid : bit = 28#5 ∨ bit = 29#5) :
      Cryptopals.MD4C6Ordered55.b3Shield
        (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) bit := by
    let mask : Word := (1 : Word) <<< (bit - 2).toNat
    have subset : Cryptopals.MD4FirstMiddleTail55.b3MultiSet &&& mask = mask := by
      rcases valid with rfl | rfl <;> decide +kernel
    have filtered := congrArg (fun word : Word => word &&& mask) multi
    unfold Cryptopals.MD4C6Ordered55.b3Shield
    simpa only [BitVec.and_assoc, subset] using filtered
  exact ⟨each (28#5) (Or.inl rfl), each (29#5) (Or.inr rfl)⟩

theorem prepared_m14_keeps_b3 (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstM14Guards55.preparedM14 block) 12 =
      firstRoundPrefix Cryptopals.MD4.initial block 12 := by
  unfold Cryptopals.MD4FirstM14Guards55.preparedM14
    Cryptopals.MD4FirstM14Guards55.afterC4
    Cryptopals.MD4FirstM14Guards55.afterD4
  rw [force_first_round_step_preserves_prefix Cryptopals.MD4.initial
    _ ⟨15, by decide⟩ _ 12 (by decide)]
  rw [force_first_round_step_preserves_prefix Cryptopals.MD4.initial
    _ ⟨14, by decide⟩ _ 12 (by decide)]
  rw [force_first_round_step_preserves_prefix Cryptopals.MD4.initial
    _ ⟨13, by decide⟩ _ 12 (by decide)]

theorem first_round_source_c6_shields (block : Block) :
    Cryptopals.MD4C6Ordered55.allC6LowShields
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) := by
  have shared : firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 12 =
      firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 12 := by
    rw [Cryptopals.MD4FirstMiddleTail55.firstRoundSource,
      prepared_m14_keeps_b3]
  unfold Cryptopals.MD4C6Ordered55.allC6LowShields
    Cryptopals.MD4C6Ordered55.b3Shield
  rw [congrArg (fun state : Cryptopals.MD4.State => state[1]) shared]
  exact first_thirteen_sets_c6_shields block

end Cryptopals.MD4C6SourceShield55
