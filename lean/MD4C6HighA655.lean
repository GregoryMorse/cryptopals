import MD4C6HighB555
import MD4A6Ordered55

set_option autoImplicit false

namespace Cryptopals.MD4C6HighA655

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4StateShift55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private theorem candidate_keeps_later (block : Block) (bit : BitVec 5)
    (count : Nat) (fromSix : 6 ≤ count) (within : count ≤ 16)
    (shield : Cryptopals.MD4A6Ordered55.b1Shield block bit) :
    firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit)
        count =
    firstRoundPrefix Cryptopals.MD4.initial block count := by
  have stable :=
    (Cryptopals.MD4A6Correction55.naito_signed_a6_preserves_b5
      block bit shield).1
  have joined := Cryptopals.MD4A6Correction55.repair_m1_rejoins_at_d2
    block (Cryptopals.MD4A6Correction55.signedM1 block bit) stable
  have laterWords : ∀ step : Fin 16, 6 ≤ step.val →
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit)[step.val] =
        block[step.val] := by
    intro step after
    exact Cryptopals.MD4A6Correction55.repair_m1_keeps_other_word
      block (Cryptopals.MD4A6Correction55.signedM1 block bit) step
      (by omega)
  simpa only [Nat.add_sub_of_le fromSix] using
    (first_round_rejoin_continues_from Cryptopals.MD4.initial
    (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit)
    block 6 (count - 6) (by omega) joined laterWords)

theorem signed_a6_preserves_high_ready (block : Block) (bit : BitVec 5)
    (shield : Cryptopals.MD4A6Ordered55.b1Shield block bit)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit) := by
  apply (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round _).2
  obtain ⟨c2, d2, b2, a3⟩ :=
    (Cryptopals.MD4C6HighSource55.high_ready_iff_first_round block).1 ready
  have stable :=
    (Cryptopals.MD4A6Correction55.naito_signed_a6_preserves_b5
      block bit shield).1
  have sameA2 := Cryptopals.MD4A6Correction55.repair_m1_keeps_a2
    block (Cryptopals.MD4A6Correction55.signedM1 block bit) stable
  rw [show (firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit)
      5)[1] = (firstRoundPrefix Cryptopals.MD4.initial block 5)[1]
      from sameA2]
  rw [candidate_keeps_later block bit 6 (by decide) (by decide) shield,
    candidate_keeps_later block bit 7 (by decide) (by decide) shield,
    candidate_keeps_later block bit 8 (by decide) (by decide) shield,
    candidate_keeps_later block bit 9 (by decide) (by decide) shield]
  exact ⟨c2, d2, b2, a3⟩

theorem checked_a6_preserves_high_ready (block final : Block)
    (bit : BitVec 5) (wanted : Bool)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block)
    (accepted : Cryptopals.MD4A6Ordered55.correctA6Checked block bit
      wanted = some final) :
    Cryptopals.MD4C6HighOrdered55.highReady final := by
  unfold Cryptopals.MD4A6Ordered55.correctA6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; exact ready
  · cases accepted; exact signed_a6_preserves_high_ready block bit shield ready

theorem ready_a6_preserves_high_ready (block : Block)
    (shields : Cryptopals.MD4A6Ordered55.allA6Shields block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block) :
    ∃ final,
      Cryptopals.MD4A6Ordered55.runA6Checked block = some final ∧
      Cryptopals.MD4C6HighOrdered55.highReady final := by
  obtain ⟨after25, first⟩ :=
    Cryptopals.MD4A6Ordered55.checked_accepts_shielded
      block (25#5) true shields.1
  have shield26 := Cryptopals.MD4A6Ordered55.checked_preserves_shield
    block after25 (25#5) true (26#5) shields.2.1 first
  have shield28After25 := Cryptopals.MD4A6Ordered55.checked_preserves_shield
    block after25 (25#5) true (28#5) shields.2.2 first
  obtain ⟨after26, second⟩ :=
    Cryptopals.MD4A6Ordered55.checked_accepts_shielded
      after25 (26#5) false shield26
  have shield28 := Cryptopals.MD4A6Ordered55.checked_preserves_shield
    after25 after26 (26#5) false (28#5) shield28After25 second
  obtain ⟨final, third⟩ :=
    Cryptopals.MD4A6Ordered55.checked_accepts_shielded
      after26 (28#5) true shield28
  have high25 := checked_a6_preserves_high_ready block after25
    (25#5) true ready first
  have high26 := checked_a6_preserves_high_ready after25 after26
    (26#5) false high25 second
  have high28 := checked_a6_preserves_high_ready after26 final
    (28#5) true high26 third
  exact ⟨final,
    Cryptopals.MD4B5Ordered55.compose_three_accepts
      (fun current => Cryptopals.MD4A6Ordered55.correctA6Checked
        current (25#5) true)
      (fun current => Cryptopals.MD4A6Ordered55.correctA6Checked
        current (26#5) false)
      (fun current => Cryptopals.MD4A6Ordered55.correctA6Checked
        current (28#5) true)
      block after25 after26 final first second third,
    high28⟩

end Cryptopals.MD4C6HighA655
