import MD4B5Ordered55

set_option autoImplicit false

namespace Cryptopals.MD4B5Ordered55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55

def composeThree {α : Type} (first second third : α → Option α)
    (input : α) : Option α :=
  (first input).bind fun afterFirst =>
    (second afterFirst).bind fun afterSecond =>
      third afterSecond

theorem compose_three_accepts {α : Type}
    (first second third : α → Option α) (input afterFirst afterSecond final : α)
    (acceptedFirst : first input = some afterFirst)
    (acceptedSecond : second afterFirst = some afterSecond)
    (acceptedThird : third afterSecond = some final) :
    composeThree first second third input = some final := by
  simp [composeThree, acceptedFirst, acceptedSecond, acceptedThird]

/-- Execute the source branches in their actual order. Every branch sees the
    block produced by the preceding branch. -/
def runB5Checked (block : Block) : Option Block :=
  composeThree correct28Checked correct29Checked correct31Checked block

/-- Generic composition of three checked, invariant-preserving stages. -/
theorem compose_three_preserves {α : Type} (first second third : α → Option α)
    (relation : α → α → Prop)
    (transitive : ∀ x y z, relation x y → relation y z → relation x z)
    (firstKeeps : ∀ x y, first x = some y → relation y x)
    (secondKeeps : ∀ x y, second x = some y → relation y x)
    (thirdKeeps : ∀ x y, third x = some y → relation y x)
    (initial final : α)
    (accepted : composeThree first second third initial = some final) :
    relation final initial := by
  unfold composeThree at accepted
  cases firstResult : first initial with
  | none => simp [firstResult] at accepted
  | some afterFirst =>
      cases secondResult : second afterFirst with
      | none => simp [firstResult, secondResult] at accepted
      | some afterSecond =>
          have thirdResult : third afterSecond = some final := by
            simpa [firstResult, secondResult] using accepted
          exact transitive final afterSecond initial
            (thirdKeeps afterSecond final thirdResult)
            (transitive afterSecond afterFirst initial
              (secondKeeps afterFirst afterSecond secondResult)
              (firstKeeps initial afterFirst firstResult))

/-- Every accepted b5 branch preserves the entire prefix through c5, so
    all five already-established c5 path bits survive the composed run. -/
theorem run_b5_preserves_through_c5 (block final : Block)
    (accepted : runB5Checked block = some final) :
    secondPrefix final 3 = secondPrefix block 3 := by
  exact compose_three_preserves correct28Checked correct29Checked correct31Checked
    (fun after before => secondPrefix after 3 = secondPrefix before 3)
    (fun _ _ _ first second => first.trans second)
    correct28_checked_preserves_through_c5
    correct29_checked_preserves_through_c5
    correct31_checked_preserves_through_c5 block final accepted

theorem correct28_checked_preserves_first_round (block final : Block)
    (accepted : correct28Checked block = some final) :
    firstRoundPrefix Cryptopals.MD4.initial final 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  unfold correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    rfl
  · cases accepted
    exact Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_rejoins_first_round
      block guards

theorem correct29_checked_preserves_first_round (block final : Block)
    (accepted : correct29Checked block = some final) :
    firstRoundPrefix Cryptopals.MD4.initial final 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  unfold correct29Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    rfl
  · cases accepted
    exact Cryptopals.MD4B5M11Production55.m11_correction_rejoins_first_round
      block guards

theorem correct31_checked_preserves_first_round (block final : Block)
    (accepted : correct31Checked block = some final) :
    firstRoundPrefix Cryptopals.MD4.initial final 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  unfold correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    rfl
  · cases accepted
    exact Cryptopals.MD4B5M10Correction55.m10_correction_rejoins_first_round
      block guards

theorem run_b5_preserves_first_round (block final : Block)
    (accepted : runB5Checked block = some final) :
    firstRoundPrefix Cryptopals.MD4.initial final 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  exact compose_three_preserves correct28Checked correct29Checked correct31Checked
    (fun after before => firstRoundPrefix Cryptopals.MD4.initial after 16 =
      firstRoundPrefix Cryptopals.MD4.initial before 16)
    (fun _ _ _ first second => first.trans second)
    correct28_checked_preserves_first_round
    correct29_checked_preserves_first_round
    correct31_checked_preserves_first_round block final accepted

theorem run_b5_of_stages (block after28 after29 final : Block)
    (first : correct28Checked block = some after28)
    (second : correct29Checked after28 = some after29)
    (third : correct31Checked after29 = some final) :
    runB5Checked block = some final := by
  exact compose_three_accepts correct28Checked correct29Checked correct31Checked
    block after28 after29 final first second third

theorem ready_b5_stages (block : Block)
    (ready : Cryptopals.MD4B5GuardTransport55.allGuards block) :
    ∃ after28 after29 final,
      correct28Checked block = some after28 ∧
      correct29Checked after28 = some after29 ∧
      correct31Checked after29 = some final := by
  obtain ⟨after28, first⟩ := correct28_accepts_ready block ready.1
  obtain ⟨guards29, guards31⟩ :=
    correct28_checked_preserves_later_guards block after28 ready first
  obtain ⟨after29, second⟩ := correct29_accepts_ready after28 guards29
  have high := correct29_checked_preserves_high_guard after28 after29
    guards29 guards31 second
  obtain ⟨final, third⟩ := correct31_accepts_ready after29 high
  exact ⟨after28, after29, final, first, second, third⟩

theorem b5_targets_of_stages (block after28 after29 final : Block)
    (first : correct28Checked block = some after28)
    (second : correct29Checked after28 = some after29)
    (third : correct31Checked after29 = some final) :
    b5Bit28Met final ∧ b5Bit29Met final ∧ b5Bit31Met final ∧
      secondPrefix final 3 = secondPrefix block 3 := by
  have through28 := correct28_checked_preserves_through_c5 block after28 first
  have through29 := correct29_checked_preserves_through_c5 after28 after29 second
  have through31 := correct31_checked_preserves_through_c5 after29 final third
  have target28 : b5Bit28Met final := by
    unfold b5Bit28Met
    rw [correct31_checked_preserves_lower_bits after29 final third 28 (Or.inl rfl),
      congrArg (fun state : Cryptopals.MD4.State => state[1]) through31]
    exact correct29_checked_preserves_bit28_target after28 after29
      (correct28_checked_meets_target block after28 first) second
  have target29 : b5Bit29Met final := by
    unfold b5Bit29Met
    rw [correct31_checked_preserves_lower_bits after29 final third 29 (Or.inr rfl)]
    exact correct29_checked_meets_target after28 after29 second
  exact ⟨target28, target29,
    correct31_checked_meets_target after29 final third,
    through31.trans (through29.trans through28)⟩

theorem ready_run_b5 (block : Block)
    (ready : Cryptopals.MD4B5GuardTransport55.allGuards block) :
    ∃ final, runB5Checked block = some final ∧
      b5Bit28Met final ∧ b5Bit29Met final ∧ b5Bit31Met final ∧
      secondPrefix final 3 = secondPrefix block 3 := by
  obtain ⟨after28, after29, final, first, second, third⟩ :=
    ready_b5_stages block ready
  exact ⟨final, run_b5_of_stages block after28 after29 final first second third,
    b5_targets_of_stages block after28 after29 final first second third⟩

theorem c5_targets_of_same_through_c5 (before after : Block)
    (shared : secondPrefix after 3 = secondPrefix before 3)
    (index : Nat)
    (met : Cryptopals.MD4C5LowLoop55.target before index) :
    Cryptopals.MD4C5LowLoop55.target after index := by
  have d5 (block : Block) : (secondPrefix block 3)[2] =
      (secondPrefix block 2)[1] := by
    change (Cryptopals.MD4.roundStep (secondPrefix block 2) 1 2 block)[2] = _
    rw [Cryptopals.MD4StateShift55.round_step_is_shift]
    have shifted (state : Cryptopals.MD4.State) (output : Word) :
        (Cryptopals.MD4StateShift55.shiftState state output)[2] =
          state[1] := by rfl
    exact shifted _ _
  unfold Cryptopals.MD4C5LowLoop55.target at met ⊢
  have prev : (secondPrefix after 2)[1] = (secondPrefix before 2)[1] := by
    calc
      _ = (secondPrefix after 3)[2] := (d5 after).symm
      _ = (secondPrefix before 3)[2] :=
        congrArg (fun state : Cryptopals.MD4.State => state[2]) shared
      _ = _ := d5 before
  rw [congrArg (fun state : Cryptopals.MD4.State => state[1]) shared, prev]
  exact met

/-- From the exact first-round source and the checked a5, d5, c5 and b5
    stages, obtain all eight second-round target bits at once. This theorem
    certifies target correctness and guard propagation; later path steps and
    the collision probability require further independent obligations. -/
theorem source_through_b5_has_targets (block : Block) :
    ∃ final,
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final ∧
      b5Bit28Met final ∧ b5Bit29Met final ∧ b5Bit31Met final := by
  obtain ⟨afterC5, c25, c26, c28, c29, c31, ready⟩ :=
    Cryptopals.MD4B5GuardTransport55.source_through_c5_has_b5_guards block
  obtain ⟨final, _, b28, b29, b31, shared⟩ := ready_run_b5 afterC5 ready
  exact ⟨final,
    c5_targets_of_same_through_c5 afterC5 final shared 25 c25,
    c5_targets_of_same_through_c5 afterC5 final shared 26 c26,
    c5_targets_of_same_through_c5 afterC5 final shared 28 c28,
    c5_targets_of_same_through_c5 afterC5 final shared 29 c29,
    c5_targets_of_same_through_c5 afterC5 final shared 31 c31,
    b28, b29, b31⟩

theorem source_through_b5_checked (block : Block) :
    ∃ prepared final, runB5Checked prepared = some final ∧
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final ∧
      b5Bit28Met final ∧ b5Bit29Met final ∧ b5Bit31Met final := by
  obtain ⟨prepared, c25, c26, c28, c29, c31, ready⟩ :=
    Cryptopals.MD4B5GuardTransport55.source_through_c5_has_b5_guards block
  obtain ⟨final, ran, b28, b29, b31, shared⟩ := ready_run_b5 prepared ready
  exact ⟨prepared, final, ran,
    c5_targets_of_same_through_c5 prepared final shared 25 c25,
    c5_targets_of_same_through_c5 prepared final shared 26 c26,
    c5_targets_of_same_through_c5 prepared final shared 28 c28,
    c5_targets_of_same_through_c5 prepared final shared 29 c29,
    c5_targets_of_same_through_c5 prepared final shared 31 c31,
    b28, b29, b31⟩

end Cryptopals.MD4B5Ordered55
