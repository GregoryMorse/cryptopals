import MD4C6ShieldA6D655
import MD4D6C5Shield55
import MD4D6B5Shield55
import MD4C6HighD655

set_option autoImplicit false

namespace Cryptopals.MD4C6ShieldSource55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def beforeC5Source (block : Block) : Block :=
  Cryptopals.MD4D5HighLoop55.runCompleteD5
    (Cryptopals.MD4A5FullLoop55.runA5
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block))

/-- A certificate for the exact checked c5 branch sequence. -/
def c5Stages (block final : Block) : Prop :=
  ∃ after25 after26 after28,
    Cryptopals.MD4C5LowLoop55.correct25Checked block = some after25 ∧
    Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26 ∧
    Cryptopals.MD4C5LowTo28.correct28Checked after26 = some after28 ∧
    Cryptopals.MD4C5M14Tail55.correct31Checked
      (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28) = some final

theorem c5_stages_unique (block firstFinal secondFinal : Block)
    (first : c5Stages block firstFinal)
    (second : c5Stages block secondFinal) :
    firstFinal = secondFinal := by
  obtain ⟨first25, first26, first28, h25, h26, h28, h31⟩ := first
  obtain ⟨second25, second26, second28, g25, g26, g28, g31⟩ := second
  have same25 : first25 = second25 := Option.some.inj (h25.symm.trans g25)
  subst second25
  have same26 : first26 = second26 := Option.some.inj (h26.symm.trans g26)
  subst second26
  have same28 : first28 = second28 := Option.some.inj (h28.symm.trans g28)
  subst second28
  exact Option.some.inj (h31.symm.trans g31)

/-- Each accepted c5 branch keeps the five d5 conditions established by
    the preceding signed d5 loop, including the signed m8 tail and Table 3. -/
theorem c5_stages_preserve_d5_targets (block final : Block)
    (ready : Cryptopals.MD4C5LowTo28.d5Targets block)
    (stages : c5Stages block final) :
    Cryptopals.MD4C5LowTo28.d5Targets final := by
  obtain ⟨after25, after26, after28, first, second, third, fourth⟩ := stages
  have after25Ready := Cryptopals.MD4C5LowTo28.checked25_preserves_d5_targets
    block after25 ready first
  have after26Ready := Cryptopals.MD4C5LowTo28.checked26_preserves_d5_targets
    after25 after26 after25Ready second
  have after28Ready := Cryptopals.MD4C5LowTo28.checked28_preserves_d5_targets
    after26 after28 after26Ready third
  have afterM8 : Cryptopals.MD4C5LowTo28.d5Targets
      (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28) :=
    ⟨Cryptopals.MD4C5M8Loop55.signed_tail_preserves_d5_bit18_target
        after28 after28Ready.1,
      fun index valid =>
        Cryptopals.MD4C5M8Loop55.signed_tail_preserves_d5_high_target
          after28 index (after28Ready.2 index valid)⟩
  exact ⟨Cryptopals.MD4C5M14Tail55.checked31_preserves_d5_bit18_target
      _ final afterM8.1 fourth,
    fun index valid =>
      Cryptopals.MD4C5M14Tail55.checked31_preserves_d5_high_target
        _ final index (afterM8.2 index valid) fourth⟩

theorem ready_c5_preserves_next_shields (block : Block)
    (ready25 : Cryptopals.MD4C5LowLoop55.guards block (9#5))
    (ready26 : Cryptopals.MD4C5LowLoop55.guards block (10#5))
    (ready28 : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (shields31 : Cryptopals.MD4C5M14Tail55.selectorShields block)
    (readyB5 : Cryptopals.MD4B5GuardTransport55.allGuards block)
    (a6Shields : Cryptopals.MD4A6Ordered55.allA6Shields block)
    (d6Shield : Cryptopals.MD4D6Ordered55.b2Shield block)
    (c6Shields : Cryptopals.MD4C6Ordered55.allC6LowShields block)
    (highReady : Cryptopals.MD4C6HighOrdered55.highReady block) :
    ∃ final,
      Cryptopals.MD4B5GuardTransport55.allGuards final ∧
      Cryptopals.MD4A6Ordered55.allA6Shields final ∧
      Cryptopals.MD4D6Ordered55.b2Shield final ∧
      Cryptopals.MD4C6Ordered55.allC6LowShields final ∧
      Cryptopals.MD4C6HighOrdered55.highReady final ∧
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final ∧
      c5Stages block final := by
  obtain ⟨after25, after26, after28, final,
    first, second, third, fourth, target25, target26, target28,
    target29, target31⟩ :=
      Cryptopals.MD4C5LowTo28.initially_ready_complete_c5_stage block
        ready25 ready26 ready28 shields31
  have afterLow :=
    Cryptopals.MD4B5GuardTransport55.c5_accepted_low_stage_preserves_all_guards
      block after25 after26 readyB5 first second
  have after28Ready :=
    Cryptopals.MD4B5GuardTransport55.c5_checked28_preserves_all_guards
      after26 after28 afterLow third
  have afterTail :=
    Cryptopals.MD4B5GuardTransport55.c5_signed_tail_preserves_all_guards
      after28 after28Ready
  have b5Ready :=
    Cryptopals.MD4B5GuardTransport55.c5_checked31_preserves_all_guards
      _ final afterTail fourth
  have sameB1 := Cryptopals.MD4A6C5Shield55.c5_stages_preserve_b1
    block after25 after26 after28 final first second third fourth
  have sameB2 := Cryptopals.MD4D6C5Shield55.c5_stages_preserve_b2
    block after25 after26 after28 final first second third fourth
  have sameB3 := Cryptopals.MD4C6ShieldC555.c5_stages_preserve_b3
    block after25 after26 after28 final first second third fourth
  have a6Ready : Cryptopals.MD4A6Ordered55.allA6Shields final := by
    unfold Cryptopals.MD4A6Ordered55.allA6Shields
      Cryptopals.MD4A6Ordered55.b1Shield at a6Shields ⊢
    rw [show (firstRoundPrefix Cryptopals.MD4.initial final 4)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] from sameB1]
    exact a6Shields
  have d6Ready : Cryptopals.MD4D6Ordered55.b2Shield final := by
    unfold Cryptopals.MD4D6Ordered55.b2Shield at d6Shield ⊢
    rw [show (firstRoundPrefix Cryptopals.MD4.initial final 8)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 8)[1] from sameB2]
    exact d6Shield
  have c6Ready : Cryptopals.MD4C6Ordered55.allC6LowShields final := by
    unfold Cryptopals.MD4C6Ordered55.allC6LowShields
      Cryptopals.MD4C6Ordered55.b3Shield at c6Shields ⊢
    rw [show (firstRoundPrefix Cryptopals.MD4.initial final 12)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] from sameB3]
    exact c6Shields
  have high25 := Cryptopals.MD4C6HighC555.checked25_preserves_high_ready
    block after25 highReady first
  have high26 := Cryptopals.MD4C6HighC555.checked26_preserves_high_ready
    after25 after26 high25 second
  have high28 := Cryptopals.MD4C6HighC555.checked28_preserves_high_ready
    after26 after28 high26 third
  have highTail := Cryptopals.MD4C6HighC555.signed_tail_preserves_high_ready
    after28 high28
  have highFinal := Cryptopals.MD4C6HighC555.checked31_preserves_high_ready
    _ final highTail fourth
  exact ⟨final, b5Ready, a6Ready, d6Ready, c6Ready, highFinal,
    target25, target26, target28, target29, target31,
    ⟨after25, after26, after28, first, second, third, fourth⟩⟩

theorem source_through_c5_next_shields (block : Block) :
    ∃ final,
      Cryptopals.MD4B5GuardTransport55.allGuards final ∧
      Cryptopals.MD4A6Ordered55.allA6Shields final ∧
      Cryptopals.MD4D6Ordered55.b2Shield final ∧
      Cryptopals.MD4C6Ordered55.allC6LowShields final ∧
      Cryptopals.MD4C6HighOrdered55.highReady final ∧
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final ∧
      c5Stages (beforeC5Source block) final := by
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
  exact ready_c5_preserves_next_shields afterD5
    (lowAfter (9#5) low25) (lowAfter (10#5) low26)
    ready28 shields31
    (Cryptopals.MD4B5GuardTransport55.source_after_a5_d5_all_guards block)
    (Cryptopals.MD4A6ShieldTransport55.source_after_a5_d5_a6_shields block)
    (Cryptopals.MD4D6ShieldTransport55.source_after_a5_d5_d6_shield block)
    (Cryptopals.MD4C6ShieldA5D555.source_after_a5_d5_c6_shields block)
    (Cryptopals.MD4C6HighSource55.source_after_a5_d5_high_ready block)

/-- The exact checked c5 output reached from any initial message retains
    the d5 targets. -/
theorem source_through_c5_d5_targets (initial : Block) :
    ∃ afterC5 : Block,
      c5Stages (beforeC5Source initial) afterC5 ∧
      Cryptopals.MD4C5LowTo28.d5Targets afterC5 := by
  let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial
  let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
  have firstReady :=
    (Cryptopals.MD4FirstMiddleTail55.full_first_round_guards initial).1
  have afterA5Ready :=
    Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared first firstReady
  have beforeC5Ready : Cryptopals.MD4C5LowTo28.d5Targets
      (beforeC5Source initial) := by
    exact Cryptopals.MD4D5HighLoop55.complete_d5_loop_meets_targets
      afterA5 afterA5Ready.1
  obtain ⟨afterC5, _, _, _, _, _, _, _, _, _, _, stages⟩ :=
    source_through_c5_next_shields initial
  exact ⟨afterC5, stages,
    c5_stages_preserve_d5_targets (beforeC5Source initial)
      afterC5 beforeC5Ready stages⟩

theorem source_through_b5_high_ready (block : Block) :
    ∃ beforeB5 final,
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some final ∧
      Cryptopals.MD4A6Ordered55.allA6Shields beforeB5 ∧
      Cryptopals.MD4D6Ordered55.b2Shield beforeB5 ∧
      Cryptopals.MD4C6Ordered55.allC6LowShields beforeB5 ∧
      Cryptopals.MD4C6HighOrdered55.highReady final := by
  obtain ⟨beforeB5, b5Guards, a6Shields, d6Shield, c6Shields,
      highReady, _, _, _, _, _, _⟩ := source_through_c5_next_shields block
  obtain ⟨final, ranB5, highFinal⟩ :=
    Cryptopals.MD4C6HighB555.ready_b5_preserves_high_ready
      beforeB5 b5Guards highReady
  exact ⟨beforeB5, final, ranB5, a6Shields, d6Shield,
    c6Shields, highFinal⟩

theorem source_through_d6_c6_low_shields_with_guards (block : Block) :
    ∃ beforeB5 beforeA6 beforeD6 final,
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 = some final ∧
      Cryptopals.MD4A6Ordered55.allA6Shields beforeA6 ∧
      Cryptopals.MD4D6Ordered55.b2Shield beforeD6 ∧
      Cryptopals.MD4C6Ordered55.allC6LowShields final ∧
      Cryptopals.MD4D6Ordered55.d6Bit28Met final ∧
      Cryptopals.MD4A6Ordered55.allA6Targets final ∧
      Cryptopals.MD4C6HighOrdered55.highReady final ∧
      c5Stages (beforeC5Source block) beforeB5 := by
  obtain ⟨beforeB5, b5Guards, a6Shields, d6Shield, c6Shields,
      highBeforeB5, _, _, _, _, _, ranC5⟩ :=
    source_through_c5_next_shields block
  obtain ⟨after28, after29, beforeA6, first, second, third⟩ :=
    Cryptopals.MD4B5Ordered55.ready_b5_stages beforeB5 b5Guards
  have ranB5 := Cryptopals.MD4B5Ordered55.run_b5_of_stages
    beforeB5 after28 after29 beforeA6 first second third
  have highAfter28 := Cryptopals.MD4C6HighB555.checked28_preserves_high_ready
    beforeB5 after28 highBeforeB5 first
  have highAfter29 := Cryptopals.MD4C6HighB555.checked29_preserves_high_ready
    after28 after29 highAfter28 second
  have highBeforeA6 := Cryptopals.MD4C6HighB555.checked31_preserves_high_ready
    after29 beforeA6 highAfter29 third
  have c6AfterB5 := Cryptopals.MD4C6ShieldB555.b5_stages_preserve_c6_shields
    beforeB5 after28 after29 beforeA6 first second third c6Shields
  have sameB1 := Cryptopals.MD4A6B5Shield55.b5_stages_preserve_b1
    beforeB5 after28 after29 beforeA6 first second third
  have sameB2 := Cryptopals.MD4D6B5Shield55.b5_stages_preserve_b2
    beforeB5 after28 after29 beforeA6 first second third
  have a6Ready : Cryptopals.MD4A6Ordered55.allA6Shields beforeA6 := by
    unfold Cryptopals.MD4A6Ordered55.allA6Shields
      Cryptopals.MD4A6Ordered55.b1Shield at a6Shields ⊢
    rw [show (firstRoundPrefix Cryptopals.MD4.initial beforeA6 4)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial beforeB5 4)[1] from sameB1]
    exact a6Shields
  have d6Ready : Cryptopals.MD4D6Ordered55.b2Shield beforeA6 := by
    unfold Cryptopals.MD4D6Ordered55.b2Shield at d6Shield ⊢
    rw [show (firstRoundPrefix Cryptopals.MD4.initial beforeA6 8)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial beforeB5 8)[1] from sameB2]
    exact d6Shield
  obtain ⟨beforeD6, ranA6, a6Targets, _⟩ :=
    Cryptopals.MD4A6Ordered55.ready_run_a6 beforeA6 a6Ready
  have highBeforeD6 : Cryptopals.MD4C6HighOrdered55.highReady
      beforeD6 := by
    obtain ⟨another, ranAnother, highAnother⟩ :=
      Cryptopals.MD4C6HighA655.ready_a6_preserves_high_ready
        beforeA6 a6Ready highBeforeA6
    rw [ranA6] at ranAnother
    cases ranAnother
    exact highAnother
  have stillD6 : Cryptopals.MD4D6Ordered55.b2Shield beforeD6 := by
    unfold Cryptopals.MD4D6Ordered55.b2Shield at d6Ready ⊢
    rw [show (firstRoundPrefix Cryptopals.MD4.initial beforeD6 8)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial beforeA6 8)[1] from
      Cryptopals.MD4D6A6Shield55.run_a6_preserves_b2
        beforeA6 beforeD6 ranA6]
    exact d6Ready
  obtain ⟨final, ranD6, d6Target, a6Still⟩ :=
    Cryptopals.MD4D6Ordered55.ready_run_d6 beforeD6 stillD6 a6Targets
  have highFinal := Cryptopals.MD4C6HighD655.checked_d6_preserves_high_ready
    beforeD6 final highBeforeD6 ranD6
  have c6Still := Cryptopals.MD4C6ShieldA6D655.a6_d6_preserve_c6_shields
    beforeA6 beforeD6 final ranA6 ranD6 c6AfterB5
  exact ⟨beforeB5, beforeA6, beforeD6, final,
    ranB5, ranA6, ranD6, a6Ready, stillD6, c6Still, d6Target, a6Still,
    highFinal, ranC5⟩

theorem source_through_d6_c6_low_shields (block : Block) :
    ∃ beforeB5 beforeA6 beforeD6 final,
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 = some final ∧
      Cryptopals.MD4C6Ordered55.allC6LowShields final ∧
      Cryptopals.MD4D6Ordered55.d6Bit28Met final ∧
      Cryptopals.MD4A6Ordered55.allA6Targets final ∧
      Cryptopals.MD4C6HighOrdered55.highReady final ∧
      c5Stages (beforeC5Source block) beforeB5 := by
  obtain ⟨beforeB5, beforeA6, beforeD6, final,
    ranB5, ranA6, ranD6, _, _, low, d6, a6, high, c5⟩ :=
    source_through_d6_c6_low_shields_with_guards block
  exact ⟨beforeB5, beforeA6, beforeD6, final,
    ranB5, ranA6, ranD6, low, d6, a6, high, c5⟩

/-- Every initial message block reaches both checked low-c6 corrections after
    the source-ordered c5, b5, a6, and d6 stages. -/
theorem source_through_c6_low (block : Block) :
    ∃ beforeB5 beforeA6 beforeD6 beforeC6 final,
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 = some beforeC6 ∧
      Cryptopals.MD4C6Ordered55.runC6LowChecked beforeC6 = some final ∧
      Cryptopals.MD4C6Ordered55.allC6LowTargets final ∧
      secondPrefix final 6 = secondPrefix beforeC6 6 := by
  obtain ⟨beforeB5, beforeA6, beforeD6, beforeC6,
      ranB5, ranA6, ranD6, shields, _, _, _, _⟩ :=
    source_through_d6_c6_low_shields block
  obtain ⟨final, ranC6, targets, samePrefix⟩ :=
    Cryptopals.MD4C6Ordered55.ready_run_c6_low beforeC6 shields
  exact ⟨beforeB5, beforeA6, beforeD6, beforeC6, final,
    ranB5, ranA6, ranD6, ranC6, targets, samePrefix⟩

/-- Every starting block reaches the three checked c6 equality targets
    through the same source-ordered c5, b5, a6, and d6 execution. -/
theorem source_through_complete_c6 (block : Block) :
    ∃ beforeB5 beforeA6 beforeD6 beforeC6 beforeHigh final,
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 = some beforeC6 ∧
      Cryptopals.MD4C6Ordered55.runC6LowChecked beforeC6 = some beforeHigh ∧
      Cryptopals.MD4C6HighOrdered55.correctHighChecked beforeHigh =
        some final ∧
      Cryptopals.MD4C6Ordered55.allC6LowTargets final ∧
      Cryptopals.MD4C6Ordered55.c6BitMet final (31#5) false ∧
      secondPrefix final 6 = secondPrefix beforeC6 6 ∧
      c5Stages (beforeC5Source block) beforeB5 := by
  obtain ⟨beforeB5, beforeA6, beforeD6, beforeC6,
    ranB5, ranA6, ranD6, shields, _, _, highReady, ranC5⟩ :=
    source_through_d6_c6_low_shields block
  obtain ⟨beforeHigh, final, ranLow, ranHigh,
    lowTargets, highTarget, samePrefix⟩ :=
    Cryptopals.MD4C6HighSource55.ready_run_complete_c6
      beforeC6 shields highReady
  exact ⟨beforeB5, beforeA6, beforeD6, beforeC6, beforeHigh, final,
    ranB5, ranA6, ranD6, ranLow, ranHigh,
    lowTargets, highTarget, samePrefix, ranC5⟩

end Cryptopals.MD4C6ShieldSource55
