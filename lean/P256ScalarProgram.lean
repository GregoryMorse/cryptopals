import P256ScalarMachine

set_option autoImplicit false

/-! Exact caller point-register instructions from the pinned Go wrapper. -/
namespace Cryptopals.P256ScalarProgram

open P256ScalarMachine

def sourceSha256 : String := "3e39cf063f2ff5e0b50491b5f6ade95ba6bf410b285d23a01528bf3229aae068"

def initialProgram : List Instruction := [
  .select 0 -- source line 515
]

def program : List Instruction := [
  .double 0 0, -- source line 520
  .double 0 0, -- source line 521
  .double 0 0, -- source line 522
  .double 0 0, -- source line 523
  .double 0 0, -- source line 524
  .select 1, -- source line 534
  .negate 1, -- source line 535
  .add 2 0 1, -- source line 536
  .move 2 2 0 .magnitude, -- source line 537
  .move 0 2 1 .zero -- source line 538
]

def finalProgram : List Instruction := [
  .double 0 0, -- source line 542
  .double 0 0, -- source line 543
  .double 0 0, -- source line 544
  .double 0 0, -- source line 545
  .double 0 0, -- source line 546
  .select 1, -- source line 551
  .negate 1, -- source line 552
  .add 2 0 1, -- source line 553
  .move 2 2 0 .magnitude, -- source line 554
  .move 0 2 1 .zero -- source line 555
]

theorem final_same : finalProgram = program := rfl

theorem source_lengths : initialProgram.length = 1 ∧ program.length = 10 := by decide

end Cryptopals.P256ScalarProgram
