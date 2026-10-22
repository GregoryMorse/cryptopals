import MD4ExecutableSource55

set_option autoImplicit false

namespace Cryptopals.MD4SourceStageTrace55

abbrev Block := Vector (BitVec 32) 16

/-- The eight observable source boundaries, with no additional choices or
    repair operations beyond `MD4ExecutableSource55.sourceProgram`. -/
structure Stages where
  firstRound : Block
  afterA5 : Block
  beforeC5 : Block
  afterC5Bit25 : Block
  afterC5Bit26 : Block
  afterC5Bit28 : Block
  afterC5Bit29 : Block
  afterC5Bit30 : Block
  afterC5 : Block
  afterB5Bit28 : Block
  afterB5Bit29 : Block
  afterB5 : Block
  afterA6 : Block
  afterD6 : Block
  afterC6 : Block

def run (initial : Block) : Option Stages := do
  let firstRound := Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial
  let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 firstRound
  let beforeC5 := Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5
  let after25 ← Cryptopals.MD4C5LowLoop55.correct25Checked beforeC5
  let after26 ← Cryptopals.MD4C5LowLoop55.correct26Checked after25
  let after28 ← Cryptopals.MD4C5LowTo28.correct28Checked after26
  let after29 := Cryptopals.MD4C5M8Loop55.correct29IfNeeded after28
  let after30 := Cryptopals.MD4C5M8Loop55.correct30IfNeeded after29
  let afterC5 ← Cryptopals.MD4C5M14Tail55.correct31Checked
    after30
  let afterB5Bit28 ← Cryptopals.MD4B5Ordered55.correct28Checked afterC5
  let afterB5Bit29 ← Cryptopals.MD4B5Ordered55.correct29Checked afterB5Bit28
  let afterB5 ← Cryptopals.MD4B5Ordered55.correct31Checked afterB5Bit29
  let afterA6 ← Cryptopals.MD4A6Ordered55.runA6Checked afterB5
  let afterD6 ← Cryptopals.MD4D6Ordered55.correctD6Checked afterA6
  let beforeHigh ← Cryptopals.MD4C6Ordered55.runC6LowChecked afterD6
  let afterC6 ← Cryptopals.MD4C6HighOrdered55.correctHighChecked beforeHigh
  return ⟨firstRound, afterA5, beforeC5, after25, after26,
    after28, after29, after30, afterC5, afterB5Bit28,
    afterB5Bit29, afterB5,
    afterA6, afterD6, afterC6⟩

/-- Stage instrumentation cannot alter the modifier result or its rejection
    behavior, for any of the `2^512` starting blocks. -/
theorem run_final_eq_source (initial : Block) :
    (run initial).map Stages.afterC6 =
      Cryptopals.MD4ExecutableSource55.sourceProgram initial := by
  simp [run, Cryptopals.MD4ExecutableSource55.sourceProgram,
    Cryptopals.MD4C6ShieldSource55.beforeC5Source, Option.map_eq_bind,
    Option.bind_assoc, Cryptopals.MD4C5M8Loop55.runSignedM8Tail,
    Cryptopals.MD4B5Ordered55.runB5Checked,
    Cryptopals.MD4B5Ordered55.composeThree]

/-- All checked stage guards succeed for an arbitrary starting block. In
    particular, the trace can never hide a rejected source prefix. -/
theorem run_exists (initial : Block) : ∃ stages, run initial = some stages := by
  obtain ⟨prepared, source, _, _⟩ :=
    Cryptopals.MD4ExecutableSource55.source_program_succeeds_with_path_and_shields
      initial
  cases observed : run initial with
  | none =>
      have same := run_final_eq_source initial
      rw [observed] at same
      simp [source] at same
  | some stages => exact ⟨stages, rfl⟩

/-- The observable correction trace followed by the actual finite selector
    is extensionally identical to the executable one-attempt model. -/
def attemptViaTrace (initial : Block) : Option (Nat × Block) :=
  (run initial).bind fun stages =>
    Cryptopals.MD4NaitoSearch55.checkedSelection stages.afterC6

theorem attempt_via_trace_eq_source (initial : Block) :
    attemptViaTrace initial =
      (Cryptopals.MD4ExecutableSource55.sourceProgram initial).bind
        Cryptopals.MD4NaitoSearch55.checkedSelection := by
  unfold attemptViaTrace
  rw [← run_final_eq_source initial]
  cases run initial <;> rfl

end Cryptopals.MD4SourceStageTrace55
