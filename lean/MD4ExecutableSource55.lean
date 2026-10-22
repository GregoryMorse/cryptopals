import MD4NaitoSourceFinalShield55

set_option autoImplicit false

namespace Cryptopals.MD4ExecutableSource55

abbrev Block := Vector (BitVec 32) 16

/-- The corrected source's deterministic, checked branch sequence as an
    executable Option-valued function on an initial sixteen-word block. -/
def sourceProgram (initial : Block) : Option Block :=
  (Cryptopals.MD4C5LowLoop55.correct25Checked
    (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial)).bind fun after25 =>
  (Cryptopals.MD4C5LowLoop55.correct26Checked after25).bind fun after26 =>
  (Cryptopals.MD4C5LowTo28.correct28Checked after26).bind fun after28 =>
  (Cryptopals.MD4C5M14Tail55.correct31Checked
    (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28)).bind fun beforeB5 =>
  (Cryptopals.MD4B5Ordered55.runB5Checked beforeB5).bind fun beforeA6 =>
  (Cryptopals.MD4A6Ordered55.runA6Checked beforeA6).bind fun beforeD6 =>
  (Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6).bind fun beforeC6 =>
  (Cryptopals.MD4C6Ordered55.runC6LowChecked beforeC6).bind fun beforeHigh =>
  Cryptopals.MD4C6HighOrdered55.correctHighChecked beforeHigh

/-- The active host's late modifier does not reject on the prepared shields;
    it executes the same A6, D6, low-C6, and high-C6 skip/repair branches. -/
def hostLate (block : Block) : Block :=
  let afterA6 := Cryptopals.MD4A6Ordered55.hostA6Run block
  let afterD6 := Cryptopals.MD4D6Ordered55.hostD6Step afterA6
  let afterLow := Cryptopals.MD4C6Ordered55.hostC6LowRun afterD6
  Cryptopals.MD4C6HighOrdered55.hostC6HighStep afterLow

def checkedLate (block : Block) : Option Block :=
  (Cryptopals.MD4A6Ordered55.runA6Checked block).bind fun afterA6 =>
  (Cryptopals.MD4D6Ordered55.correctD6Checked afterA6).bind fun afterD6 =>
  (Cryptopals.MD4C6Ordered55.runC6LowChecked afterD6).bind fun afterLow =>
  Cryptopals.MD4C6HighOrdered55.correctHighChecked afterLow

/-- Guard erasure for the entire late sequence, with each shield stated at
    the precise intermediate block on which its host branch executes. -/
theorem checked_late_eq_host (block : Block)
    (a6 : Cryptopals.MD4A6Ordered55.allA6Shields block)
    (d6 : Cryptopals.MD4D6Ordered55.b2Shield
      (Cryptopals.MD4A6Ordered55.hostA6Run block))
    (low : Cryptopals.MD4C6Ordered55.allC6LowShields
      (Cryptopals.MD4D6Ordered55.hostD6Step
        (Cryptopals.MD4A6Ordered55.hostA6Run block)))
    (high : Cryptopals.MD4C6HighOrdered55.highReady
      (Cryptopals.MD4C6Ordered55.hostC6LowRun
        (Cryptopals.MD4D6Ordered55.hostD6Step
          (Cryptopals.MD4A6Ordered55.hostA6Run block)))) :
    checkedLate block = some (hostLate block) := by
  unfold checkedLate
  rw [Cryptopals.MD4A6Ordered55.checked_run_eq_host_of_shields block a6]
  rw [Option.bind_some]
  rw [Cryptopals.MD4D6Ordered55.checked_eq_host_of_shield _ d6]
  rw [Option.bind_some]
  rw [Cryptopals.MD4C6Ordered55.checked_run_eq_host_of_shields _ low]
  rw [Option.bind_some]
  rw [Cryptopals.MD4C6HighOrdered55.checked_eq_host_of_ready _ high]
  rfl

theorem source_program_of_stages (initial beforeB5 beforeA6 beforeD6
    beforeC6 beforeHigh final : Block)
    (c5 : Cryptopals.MD4C6ShieldSource55.c5Stages
      (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) beforeB5)
    (b5 : Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6)
    (a6 : Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6)
    (d6 : Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 = some beforeC6)
    (c6low : Cryptopals.MD4C6Ordered55.runC6LowChecked beforeC6 = some beforeHigh)
    (c6high : Cryptopals.MD4C6HighOrdered55.correctHighChecked beforeHigh =
      some final) :
    sourceProgram initial = some final := by
  obtain ⟨after25, after26, after28, h25, h26, h28, h31⟩ := c5
  unfold sourceProgram
  rw [h25]
  rw [Option.bind_some]
  rw [h26]
  rw [Option.bind_some, h28, Option.bind_some, h31,
    Option.bind_some, b5, Option.bind_some, a6,
    Option.bind_some, d6, Option.bind_some, c6low,
    Option.bind_some, c6high]

/-- The executable source never takes a failed checked branch; its result
    satisfies the first 124 Wang/Naito conditions and the free-bit shields. -/
theorem source_program_succeeds_with_path_and_shields (initial : Block) :
    ∃ prepared : Block,
      sourceProgram initial = some prepared ∧
      (Cryptopals.MD4Path55.allConditions.take 124).all
        (Cryptopals.MD4Path55.holds prepared) = true ∧
      Cryptopals.MD4NaitoSourceShield55.freeShields prepared := by
  obtain ⟨shieldB5, shieldA6, shieldD6, shieldC6, shieldHigh, shieldFinal,
    shieldC5, shieldRunB5, shieldRunA6, shieldRunD6, shieldRunLow,
    shieldRunHigh, shields⟩ :=
    Cryptopals.MD4NaitoSourceShield55.source_through_complete_c6_has_free_shields
      initial
  obtain ⟨pathB5, pathA6, pathD6, pathC6, pathHigh, pathFinal,
    pathC5, pathRunB5, pathRunA6, pathRunD6, pathRunLow,
    pathRunHigh, path⟩ :=
    Cryptopals.MD4PathBridge55.source_checked_chain_reaches_first_124_path_conditions
      initial
  have shieldRun := source_program_of_stages initial shieldB5 shieldA6
    shieldD6 shieldC6 shieldHigh shieldFinal shieldC5 shieldRunB5
    shieldRunA6 shieldRunD6 shieldRunLow shieldRunHigh
  have pathRun := source_program_of_stages initial pathB5 pathA6
    pathD6 pathC6 pathHigh pathFinal pathC5 pathRunB5
    pathRunA6 pathRunD6 pathRunLow pathRunHigh
  have same : shieldFinal = pathFinal := Option.some.inj
    (shieldRun.symm.trans pathRun)
  subst pathFinal
  exact ⟨shieldFinal, shieldRun, path, shields⟩

end Cryptopals.MD4ExecutableSource55
