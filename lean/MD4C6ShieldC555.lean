import MD4C6ShieldA5D555
import MD4D6C5Shield55

set_option autoImplicit false

namespace Cryptopals.MD4C6ShieldC555

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4GeneralRepair55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private def b3Word (block : Block) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]

/-- Two following MD4 steps move the old b register to the fourth register. -/
private theorem b3_of_prefix14 (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial block 14)[3] = b3Word block := by
  have shift3 (state : Cryptopals.MD4.State) (output : Word) :
      (Cryptopals.MD4StateShift55.shiftState state output)[3] = state[2] := by
    rfl
  have shift2 (state : Cryptopals.MD4.State) (output : Word) :
      (Cryptopals.MD4StateShift55.shiftState state output)[2] = state[1] := by
    rfl
  calc
    (firstRoundPrefix Cryptopals.MD4.initial block 14)[3] =
        (firstRoundPrefix Cryptopals.MD4.initial block 13)[2] := by
      rw [Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial block 13]
      exact shift3 _ _
    _ = b3Word block := by
      rw [Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
        Cryptopals.MD4.initial block 12]
      exact shift2 _ _

private theorem b3_of_same_prefix14 (before after : Block)
    (same : firstRoundPrefix Cryptopals.MD4.initial after 14 =
      firstRoundPrefix Cryptopals.MD4.initial before 14) :
    b3Word after = b3Word before := by
  calc
    b3Word after = (firstRoundPrefix Cryptopals.MD4.initial after 14)[3] :=
      (b3_of_prefix14 after).symm
    _ = (firstRoundPrefix Cryptopals.MD4.initial before 14)[3] :=
      congrArg (fun state : Cryptopals.MD4.State => state[3]) same
    _ = b3Word before := b3_of_prefix14 before

theorem checked25_preserves_b3 (block final : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct25Checked block = some final) :
    b3Word final = b3Word block := by
  unfold Cryptopals.MD4C5LowLoop55.correct25Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted
    exact b3_of_same_prefix14 block _
      (Cryptopals.MD4C5M6Fallback55.correction_rejoins_prefix14
        block (9#5) guards)

theorem checked26_preserves_b3 (block final : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct26Checked block = some final) :
    b3Word final = b3Word block := by
  unfold Cryptopals.MD4C5LowLoop55.correct26Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted
    exact b3_of_same_prefix14 block _
      (Cryptopals.MD4C5M6Fallback55.correction_rejoins_prefix14
        block (10#5) guards)

theorem checked28_preserves_b3 (block final : Block)
    (accepted : Cryptopals.MD4C5LowTo28.correct28Checked block = some final) :
    b3Word final = b3Word block := by
  unfold Cryptopals.MD4C5LowTo28.correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted
    exact b3_of_same_prefix14 block _
      (Cryptopals.MD4C5Bit29Correction55.correction_rejoins_prefix14 block)

theorem signed_m8_preserves_b3 (block : Block) (bit : BitVec 5) :
    b3Word (Cryptopals.MD4C5M8Correction55.corrected block bit) =
      b3Word block := by
  exact b3_of_same_prefix14 block _
    (modify_and_repair_preserves_later_first_round
      Cryptopals.MD4.initial block ⟨8, by decide⟩
      (Cryptopals.MD4C5M8Correction55.signedM8 block bit)
      14 ⟨by decide, by decide⟩)

private theorem correct29_preserves_b3 (block : Block) :
    b3Word (Cryptopals.MD4C5M8Loop55.correct29IfNeeded block) =
      b3Word block := by
  by_cases met : Cryptopals.MD4C5M8Loop55.bit29Met block
  · simp [Cryptopals.MD4C5M8Loop55.correct29IfNeeded, met]
  · simpa only [Cryptopals.MD4C5M8Loop55.correct29IfNeeded,
      met, ↓reduceIte] using signed_m8_preserves_b3 block (20 : BitVec 5)

private theorem correct30_preserves_b3 (block : Block) :
    b3Word (Cryptopals.MD4C5M8Loop55.correct30IfNeeded block) =
      b3Word block := by
  by_cases met : Cryptopals.MD4C5M8Loop55.bit30Set block
  · simp [Cryptopals.MD4C5M8Loop55.correct30IfNeeded, met]
  · simpa only [Cryptopals.MD4C5M8Loop55.correct30IfNeeded,
      met, ↓reduceIte] using signed_m8_preserves_b3 block (21 : BitVec 5)

theorem signed_tail_preserves_b3 (block : Block) :
    b3Word (Cryptopals.MD4C5M8Loop55.runSignedM8Tail block) =
      b3Word block := by
  rw [Cryptopals.MD4C5M8Loop55.runSignedM8Tail,
    correct30_preserves_b3, correct29_preserves_b3]

theorem checked31_preserves_b3 (block final : Block)
    (accepted : Cryptopals.MD4C5M14Tail55.correct31Checked block = some final) :
    b3Word final = b3Word block := by
  unfold Cryptopals.MD4C5M14Tail55.correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted; rfl
  · cases accepted
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (prefix_rewrite_preserves_before _ _ ⟨14, by decide⟩ _ 12 (by decide))

theorem c5_stages_preserve_b3 (block after25 after26 after28 final : Block)
    (first : Cryptopals.MD4C5LowLoop55.correct25Checked block = some after25)
    (second : Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26)
    (third : Cryptopals.MD4C5LowTo28.correct28Checked after26 = some after28)
    (fourth : Cryptopals.MD4C5M14Tail55.correct31Checked
      (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28) = some final) :
    b3Word final = b3Word block := by
  calc
    b3Word final = b3Word
        (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28) :=
      checked31_preserves_b3 _ final fourth
    _ = b3Word after28 := signed_tail_preserves_b3 after28
    _ = b3Word after26 := checked28_preserves_b3 after26 after28 third
    _ = b3Word after25 := checked26_preserves_b3 after25 after26 second
    _ = b3Word block := checked25_preserves_b3 block after25 first

/-- A ready source-order c5 stage retains the two b3 selector bits required
    by the later c6 low-bit repairs, while meeting all five c5 targets. -/
theorem ready_c5_preserves_c6_shields (block : Block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (shields31 : Cryptopals.MD4C5M14Tail55.selectorShields block)
    (c6Shields : Cryptopals.MD4C6Ordered55.allC6LowShields block) :
    ∃ final,
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final ∧
      Cryptopals.MD4C6Ordered55.allC6LowShields final := by
  obtain ⟨after25, after26, after28, final,
    first, second, third, fourth, target25, target26, target28,
    target29, target31⟩ :=
      Cryptopals.MD4C5LowTo28.initially_ready_complete_c5_stage
        block ready25 ready26 ready28 shields31
  have same := c5_stages_preserve_b3 block after25 after26 after28 final
    first second third fourth
  have still : Cryptopals.MD4C6Ordered55.allC6LowShields final := by
    unfold Cryptopals.MD4C6Ordered55.allC6LowShields
      Cryptopals.MD4C6Ordered55.b3Shield at c6Shields ⊢
    rw [show (firstRoundPrefix Cryptopals.MD4.initial final 12)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] from same]
    exact c6Shields
  exact ⟨final, target25, target26, target28, target29, target31, still⟩

/-- The actual first-round/a5/d5/c5 source route preserves the low-c6
    selector guards for every initial message block. -/
theorem source_through_c5_c6_shields (block : Block) :
    ∃ final, Cryptopals.MD4C6Ordered55.allC6LowShields final ∧
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final := by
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
  obtain ⟨final, target25, target26, target28, target29, target31,
      c6Shields⟩ :=
    ready_c5_preserves_c6_shields afterD5
      (lowAfter (9#5) low25) (lowAfter (10#5) low26)
      ready28 shields31
      (Cryptopals.MD4C6ShieldA5D555.source_after_a5_d5_c6_shields block)
  exact ⟨final, c6Shields, target25, target26, target28, target29,
    target31⟩

end Cryptopals.MD4C6ShieldC555
