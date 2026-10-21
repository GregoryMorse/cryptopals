import MD4A6ShieldTransport55

set_option autoImplicit false

namespace Cryptopals.MD4A6C5Shield55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4GeneralRepair55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private def b1Word (block : Block) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 4)[1]

private theorem b1_of_prefix5 (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial block 5)[2] = b1Word block := by
  rw [Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
    Cryptopals.MD4.initial block 4]
  have shifted (state : Cryptopals.MD4.State) (output : Word) :
      (Cryptopals.MD4StateShift55.shiftState state output)[2] = state[1] := by
    rfl
  exact shifted _ _

private theorem same_b1_of_prefix5 (before after : Block)
    (same : firstRoundPrefix Cryptopals.MD4.initial after 5 =
      firstRoundPrefix Cryptopals.MD4.initial before 5) :
    b1Word after = b1Word before := by
  calc
    b1Word after = (firstRoundPrefix Cryptopals.MD4.initial after 5)[2] :=
      (b1_of_prefix5 after).symm
    _ = (firstRoundPrefix Cryptopals.MD4.initial before 5)[2] :=
      congrArg (fun state : Cryptopals.MD4.State => state[2]) same
    _ = b1Word before := b1_of_prefix5 before

theorem low_correction_preserves_b1 (block : Block) (bit : BitVec 5) :
    b1Word (Cryptopals.MD4C5M6Fallback55.correction block bit) =
      b1Word block := by
  exact same_b1_of_prefix5 block _
    (Cryptopals.MD4C5M6Fallback55.correction_prefix5 block bit)

theorem checked25_preserves_b1 (block final : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct25Checked block =
      some final) : b1Word final = b1Word block := by
  unfold Cryptopals.MD4C5LowLoop55.correct25Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted; exact low_correction_preserves_b1 block (9#5)

theorem checked26_preserves_b1 (block final : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct26Checked block =
      some final) : b1Word final = b1Word block := by
  unfold Cryptopals.MD4C5LowLoop55.correct26Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted; exact low_correction_preserves_b1 block (10#5)

theorem checked28_preserves_b1 (block final : Block)
    (accepted : Cryptopals.MD4C5LowTo28.correct28Checked block =
      some final) : b1Word final = b1Word block := by
  unfold Cryptopals.MD4C5LowTo28.correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (show firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4C5Bit29Correction55.correction block) 4 =
          firstRoundPrefix Cryptopals.MD4.initial block 4 by
        exact prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _
          4 (by decide))

private theorem repair_following_keeps_early_prefix
    (block : Block) (start : Fin 12) (targets : Fin 16 → Word)
    (count early : Nat) (within : count ≤ 4) (earlyBound : early ≤ start.val) :
    firstRoundPrefix Cryptopals.MD4.initial
      (repairFollowing Cryptopals.MD4.initial block start targets count) early =
        firstRoundPrefix Cryptopals.MD4.initial block early := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [repair_succ Cryptopals.MD4.initial block start targets count
        (by omega)]
      rw [force_first_round_step_preserves_prefix _ _ _ _ early
        (by simpa using (show early ≤ start.val + 1 + count by omega))]
      exact ih (by omega)

private theorem modify_and_repair_keeps_early_prefix
    (block : Block) (start : Fin 12) (newWord : Word)
    (early : Nat) (earlyBound : early ≤ start.val) :
    firstRoundPrefix Cryptopals.MD4.initial
      (modifyAndRepair Cryptopals.MD4.initial block start newWord) early =
      firstRoundPrefix Cryptopals.MD4.initial block early := by
  unfold modifyAndRepair
  rw [repair_following_keeps_early_prefix _ start _ 4 early
    (by decide) earlyBound]
  exact prefix_rewrite_preserves_before _ _ ⟨start.val, by omega⟩ _
    early earlyBound

theorem signed_m8_preserves_b1 (block : Block) (bit : BitVec 5) :
    b1Word (Cryptopals.MD4C5M8Correction55.corrected block bit) =
      b1Word block := by
  exact congrArg (fun state : Cryptopals.MD4.State => state[1])
    (modify_and_repair_keeps_early_prefix block ⟨8, by decide⟩
      (Cryptopals.MD4C5M8Correction55.signedM8 block bit) 4 (by decide))

private theorem correct29_preserves_b1 (block : Block) :
    b1Word (Cryptopals.MD4C5M8Loop55.correct29IfNeeded block) =
      b1Word block := by
  by_cases met : Cryptopals.MD4C5M8Loop55.bit29Met block
  · simp [Cryptopals.MD4C5M8Loop55.correct29IfNeeded, met]
  · simpa only [Cryptopals.MD4C5M8Loop55.correct29IfNeeded,
      met, ↓reduceIte] using signed_m8_preserves_b1 block (20 : BitVec 5)

private theorem correct30_preserves_b1 (block : Block) :
    b1Word (Cryptopals.MD4C5M8Loop55.correct30IfNeeded block) =
      b1Word block := by
  by_cases met : Cryptopals.MD4C5M8Loop55.bit30Set block
  · simp [Cryptopals.MD4C5M8Loop55.correct30IfNeeded, met]
  · simpa only [Cryptopals.MD4C5M8Loop55.correct30IfNeeded,
      met, ↓reduceIte] using signed_m8_preserves_b1 block (21 : BitVec 5)

theorem signed_tail_preserves_b1 (block : Block) :
    b1Word (Cryptopals.MD4C5M8Loop55.runSignedM8Tail block) =
      b1Word block := by
  rw [Cryptopals.MD4C5M8Loop55.runSignedM8Tail,
    correct30_preserves_b1, correct29_preserves_b1]

theorem checked31_preserves_b1 (block final : Block)
    (accepted : Cryptopals.MD4C5M14Tail55.correct31Checked block =
      some final) : b1Word final = b1Word block := by
  unfold Cryptopals.MD4C5M14Tail55.correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (show firstRoundPrefix Cryptopals.MD4.initial
          (Cryptopals.MD4C5Bit32Correction55.table3Correction block) 4 =
          firstRoundPrefix Cryptopals.MD4.initial block 4 by
        exact prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _
          4 (by decide))

/-- Every accepted branch in the five-target source-order c5 stage leaves
    the earlier first-round b1 output unchanged. -/
theorem c5_stages_preserve_b1 (block after25 after26 after28 final : Block)
    (first : Cryptopals.MD4C5LowLoop55.correct25Checked block = some after25)
    (second : Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26)
    (third : Cryptopals.MD4C5LowTo28.correct28Checked after26 = some after28)
    (fourth : Cryptopals.MD4C5M14Tail55.correct31Checked
      (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28) = some final) :
    b1Word final = b1Word block := by
  calc
    b1Word final = b1Word
        (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28) :=
      checked31_preserves_b1 _ final fourth
    _ = b1Word after28 := signed_tail_preserves_b1 after28
    _ = b1Word after26 := checked28_preserves_b1 after26 after28 third
    _ = b1Word after25 := checked26_preserves_b1 after25 after26 second
    _ = b1Word block := checked25_preserves_b1 block after25 first

theorem ready_c5_preserves_b1 (block : Block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (shields31 : Cryptopals.MD4C5M14Tail55.selectorShields block) :
    ∃ final,
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final ∧
      b1Word final = b1Word block := by
  obtain ⟨after25, after26, after28, final,
      first, second, third, fourth,
      target25, target26, target28, target29, target31⟩ :=
    Cryptopals.MD4C5LowTo28.initially_ready_complete_c5_stage block
      ready25 ready26 ready28 shields31
  exact ⟨final, target25, target26, target28, target29, target31,
    c5_stages_preserve_b1 block after25 after26 after28 final
      first second third fourth⟩

theorem ready_c5_preserves_b1_and_b5_guards (block : Block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (shields31 : Cryptopals.MD4C5M14Tail55.selectorShields block)
    (readyB5 : Cryptopals.MD4B5GuardTransport55.allGuards block) :
    ∃ final, b1Word final = b1Word block ∧
      Cryptopals.MD4B5GuardTransport55.allGuards final := by
  obtain ⟨after25, after26, after28, final,
      first, second, third, fourth, _, _, _, _, _⟩ :=
    Cryptopals.MD4C5LowTo28.initially_ready_complete_c5_stage block
      ready25 ready26 ready28 shields31
  have afterLow := Cryptopals.MD4B5GuardTransport55.c5_accepted_low_stage_preserves_all_guards
    block after25 after26 readyB5 first second
  have after28Ready := Cryptopals.MD4B5GuardTransport55.c5_checked28_preserves_all_guards
    after26 after28 afterLow third
  have afterTail := Cryptopals.MD4B5GuardTransport55.c5_signed_tail_preserves_all_guards
    after28 after28Ready
  exact ⟨final,
    c5_stages_preserve_b1 block after25 after26 after28 final
      first second third fourth,
    Cryptopals.MD4B5GuardTransport55.c5_checked31_preserves_all_guards
      _ final afterTail fourth⟩

/-- The actual first-round, a5, d5 and checked c5 source sequence leaves
    the a6 b1 shields intact while preparing all three b5 selector guards. -/
theorem source_through_c5_a6_shields (block : Block) :
    ∃ final,
      Cryptopals.MD4A6Ordered55.allA6Shields final ∧
      Cryptopals.MD4B5GuardTransport55.allGuards final := by
  let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource block
  let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
  let afterD5 := Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5
  obtain ⟨d5Ready, low25, low26, firstCore⟩ :=
    Cryptopals.MD4FirstMiddleTail55.full_first_round_guards block
  have prepared : Cryptopals.MD4A5Selector55.preparedForD5 afterA5 :=
    Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared first d5Ready
  have postCore : Cryptopals.MD4FirstM14Guards55.selectorCore afterD5 :=
    Cryptopals.MD4FirstM14Guards55.d5_loop_preserves_selector_core
      afterA5 prepared.1
      (Cryptopals.MD4A5FullLoop55.run_a5_preserves_selector_core
        first firstCore)
  have a5Matches : Cryptopals.MD4C5Bit32Correction55.a5Word afterD5 &&&
      Cryptopals.MD4FirstM14Guards55.selectorMask =
      Cryptopals.MD4C5Bit32Correction55.b4Word afterD5 &&&
        Cryptopals.MD4FirstM14Guards55.selectorMask :=
    Cryptopals.MD4A5FullLoop55.d5_after_a5_matches_b4_selector
      first prepared.1
  obtain ⟨ready28, shields31⟩ :=
    Cryptopals.MD4FirstM14Guards55.m14_guards_of_selector_core
      afterD5 postCore a5Matches
  have lowAfter (bit : BitVec 5)
      (ready : Cryptopals.MD4C5LowLoop55.guards first bit) :
      Cryptopals.MD4C5LowLoop55.guards afterD5 bit :=
    Cryptopals.MD4C5LowTo28.complete_d5_preserves_low_guard
      afterA5 bit prepared.1
      (Cryptopals.MD4A5FullLoop55.run_a5_preserves_low_guard
        first bit ready)
  obtain ⟨final, sameB1, b5Guards⟩ :=
    ready_c5_preserves_b1_and_b5_guards afterD5
      (lowAfter (9#5) low25) (lowAfter (10#5) low26)
      ready28 shields31
      (Cryptopals.MD4B5GuardTransport55.source_after_a5_d5_all_guards block)
  have shields := Cryptopals.MD4A6ShieldTransport55.source_after_a5_d5_a6_shields block
  refine ⟨final, ?_, b5Guards⟩
  unfold Cryptopals.MD4A6Ordered55.allA6Shields
    Cryptopals.MD4A6Ordered55.b1Shield at shields ⊢
  rw [show (firstRoundPrefix Cryptopals.MD4.initial final 4)[1] =
    (firstRoundPrefix Cryptopals.MD4.initial afterD5 4)[1] from sameB1]
  exact shields

end Cryptopals.MD4A6C5Shield55
